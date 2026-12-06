export type IdentitySource = "Mac" | "IpOnly";

export interface Diagnosis {
  arp_visible: boolean;
  own_macs_visible: boolean;
  icmp_available: boolean;
  bound_if_works: boolean;
  scannable_legs: number;
  identity: IdentitySource;
  notes: string[];
}

export interface Interface {
  name: string;
  index: number;
  mac: string | null;
  mac_redacted: boolean;
  ipv4: string | null;
  netmask: string | null;
  running: boolean;
}

export interface Member {
  key: string;
  mac: string | null;
  ips: string[];
  name: string | null;
  label: string | null;
  port: number | null;
}

export interface Group {
  learned_unix: number;
  switch_iface: string;
  control_iface: string;
  members: Member[];
}

export type MemberState = "Online" | "Offline";

export interface MemberStatus {
  key: string;
  name: string;
  ip: string | null;
  mac: string | null;
  port: number | null;
  state: MemberState;
  rtt_ms: number | null;
  arp_only: boolean;
  uplink: boolean;
}

export type Membership = "Gs108" | "Elsewhere" | "DualHomed" | "Inconclusive";

export interface DeviceVerdict {
  key: string;
  mac: string | null;
  ips: string[];
  on_switch_side: boolean;
  on_control_side: boolean;
  membership: Membership;
  returned_after_restore: boolean | null;
}

/** serde: `"Passed"` eller `{ Failed: { reason } }` */
export type SelfCheck = "Passed" | { Failed: { reason: string } };

export interface PartitionReport {
  switch_iface: string;
  control_iface: string;
  passes: number;
  gateway: string | null;
  self_check: SelfCheck;
  verdicts: DeviceVerdict[];
}

export function selfCheckFailure(check: SelfCheck): string | null {
  return check === "Passed" ? null : check.Failed.reason;
}

export interface Candidate {
  ip: string;
  name: string | null;
}

/** serde: `{ Found: Candidate }` | `"Nothing"` | `{ Ambiguous: Candidate[] }` */
export type Detection =
  | { Found: Candidate }
  | "Nothing"
  | { Ambiguous: Candidate[] };

export interface Observation {
  ip: string;
  mac: string | null;
  name: string | null;
  state: "Online" | "Offline";
  arp_only: boolean;
  icmp_rtt_ms: number | null;
  arp_present: boolean;
}
