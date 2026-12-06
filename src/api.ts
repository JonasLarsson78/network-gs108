import { invoke } from "@tauri-apps/api/core";
import type {
  Detection,
  Observation,
  Diagnosis,
  Group,
  Interface,
  MemberStatus,
  PartitionReport,
} from "./types";

export const api = {
  diagnose: () => invoke<Diagnosis>("diagnose"),
  listInterfaces: () => invoke<Interface[]>("list_interfaces"),
  /** Bara gränssnitt som duger som skanningsben. Urvalet görs i kärnan. */
  legs: () => invoke<Interface[]>("legs"),
  permissionHint: () => invoke<string>("permission_hint"),

  groupLoad: () => invoke<Group | null>("group_load"),
  groupStatus: () => invoke<MemberStatus[]>("group_status"),
  groupForget: () => invoke<void>("group_forget"),

  learnBaseline: (controlIface: string) =>
    invoke<{ discovered: number }>("learn_baseline", { controlIface }),
  learnIsolate: (switchIface: string, controlIface: string, passes: number) =>
    invoke<PartitionReport>("learn_isolate", { switchIface, controlIface, passes }),
  learnRestore: (controlIface: string) =>
    invoke<PartitionReport>("learn_restore", { controlIface }),
  learnCommit: () => invoke<Group>("learn_commit"),
  learnCancel: () => invoke<void>("learn_cancel"),

  cableBaseline: (iface: string) => invoke<{ alive: number }>("cable_baseline", { iface }),
  cableDetect: (iface: string) => invoke<Detection>("cable_detect", { iface }),
  cableConfirm: (iface: string, ip: string, port: number, controlIface: string) =>
    invoke<Group>("cable_confirm", { iface, ip, port, controlIface }),

  candidates: (iface: string) => invoke<Observation[]>("candidates", { iface }),
  groupAssign: (
    ip: string,
    port: number | null,
    name: string | null,
    mac: string | null,
    answered: boolean,
    iface: string,
    controlIface: string,
  ) =>
    invoke<Group>("group_assign", {
      ip,
      port,
      name,
      mac,
      answered,
      iface,
      controlIface,
    }),
  groupLabel: (key: string, label: string | null) =>
    invoke<Group>("group_label", { key, label }),
  groupRemove: (key: string) => invoke<Group>("group_remove", { key }),
};
