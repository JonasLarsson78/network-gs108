import type { Group, Interface } from "./types";

/**
 * Väljer skanningsben ur listan kärnan levererar.
 *
 * Listan är redan filtrerad och sorterad: virtuella gränssnitt är borta, och
 * det ben vars nät innehåller default-gatewayen ligger först. Frontend ska
 * därför inte gissa på namn — de skiljer sig mellan systemen (`en8` på macOS,
 * `enx803f5dd09645` på Linux) och en dockerbrygga ser lika giltig ut som ett
 * nätverkskort.
 *
 * Fallback får aldrig bli tom sträng; det gav felet "hittade inget gränssnitt
 * som heter ".
 */

/** Benet som går till switchen. */
export function switchLeg(legs: Interface[], group?: Group | null): string {
  const saved = group?.switch_iface;
  if (saved && legs.some((l) => l.name === saved)) return saved;
  return legs[0]?.name ?? "";
}

/** Kontrollbenet ska nå resten av nätet, alltså inte vara samma som ovan. */
export function controlLeg(legs: Interface[], group?: Group | null): string {
  const saved = group?.control_iface;
  if (saved && legs.some((l) => l.name === saved)) return saved;

  const chosen = switchLeg(legs, group);
  return legs.find((l) => l.name !== chosen)?.name ?? chosen;
}
