//! Läsbara namn på enheter.
//!
//! `getnameinfo` är rätt väg på macOS: resolvern frågar både DNS (routerns
//! PTR-poster för DHCP-klienter) och mDNSResponder, så Bonjour-namn som
//! `Apple-TV.local` kommer med på köpet utan en egen mDNS-implementation.
//!
//! `NI_NAMEREQD` är avgörande — utan den returnerar anropet IP-adressen som
//! sträng när inget namn finns, och varje enhet skulle få ett "namn" som bara
//! är dess egen adress.

use std::net::Ipv4Addr;
use std::time::Duration;

/// Uppslagningen kan hänga när ingen resolver svarar. Trådarna är därför
/// många och budgeten hård — namn är trevligt, aldrig värt att vänta på.
const THREADS: usize = 24;

pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    // `sin_len` finns bara i BSD-arvet, alltså macOS. Linux saknar fältet.
    #[cfg(target_os = "macos")]
    {
        sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    }
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr.s_addr = u32::from(ip).to_be();

    let mut host = [0 as libc::c_char; libc::NI_MAXHOST as usize];

    let rc = unsafe {
        libc::getnameinfo(
            &sa as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if rc != 0 {
        return None;
    }

    let name = unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }
        .to_string_lossy()
        .trim_end_matches('.')
        .to_string();

    if name.is_empty() || name.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    Some(name)
}

/// Namn för flera adresser parallellt. Returnerar bara de som fick ett namn.
pub fn resolve_many(ips: &[Ipv4Addr], budget: Duration) -> Vec<(Ipv4Addr, String)> {
    if ips.is_empty() {
        return Vec::new();
    }
    let deadline = std::time::Instant::now() + budget;
    let chunk = ips.len().div_ceil(THREADS).max(1);
    let mut out = Vec::new();

    std::thread::scope(|scope| {
        let handles: Vec<_> = ips
            .chunks(chunk)
            .map(|batch| {
                scope.spawn(move || {
                    batch
                        .iter()
                        .take_while(|_| std::time::Instant::now() < deadline)
                        .filter_map(|ip| reverse_dns(*ip).map(|n| (*ip, n)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();

        for h in handles {
            if let Ok(batch) = h.join() {
                out.extend(batch);
            }
        }
    });

    out
}

/// Kortnamnet som duger i en tabell: `Apple-TV.local` → `Apple-TV`.
pub fn short(name: &str) -> &str {
    for suffix in [".local", ".lan", ".home", ".home.arpa"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            return stripped;
        }
    }
    name.split('.').next().unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortens_common_suffixes() {
        assert_eq!(short("Apple-TV.local"), "Apple-TV");
        assert_eq!(short("skrivare.lan"), "skrivare");
        assert_eq!(short("nas.home.arpa"), "nas");
        assert_eq!(short("Mac-mini"), "Mac-mini");
    }

    #[test]
    fn own_loopback_resolves() {
        // Den enda uppslagning som alltid fungerar, oavsett nät.
        let name = reverse_dns(Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(name.as_deref(), Some("localhost"));
    }
}
