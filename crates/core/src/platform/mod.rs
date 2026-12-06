//! Allt som skiljer sig mellan operativsystemen, samlat på ett ställe.
//!
//! Resten av kärnan — partitionslogiken, ICMP, namnuppslagning, datamodellen —
//! är plattformsoberoende och ska förbli det. Varje modul här exporterar
//! exakt samma funktioner, så anroparen aldrig behöver veta var den kör.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("GS108 Logger stöder macOS och Linux");
