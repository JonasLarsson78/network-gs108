<script setup lang="ts">
import { computed, nextTick, ref } from "vue";
import type { MemberStatus } from "../types";

const PORTS = 8;

const props = defineProps<{ rows: MemberStatus[]; hovered: number | null }>();
const emit = defineEmits<{ hover: [number | null]; rename: [string, string | null] }>();

// Namnbyte sker på plats i tabellen. Utkastet ligger i en lokal ref, så en
// automatisk uppdatering mitt i skrivandet inte raderar det man skriver.
const editingKey = ref<string | null>(null);
const draft = ref("");

async function startEdit(row: MemberStatus) {
  editingKey.value = row.key;
  draft.value = row.name;
  await nextTick();
  // En template-ref inuti v-for blir en array i Vue. Bara ett fält kan vara
  // öppet åt gången, så en direkt sökning är både enklare och säkrare.
  document.querySelector<HTMLInputElement>("input.rename")?.select();
}

function commit(row: MemberStatus) {
  if (editingKey.value !== row.key) return;
  const value = draft.value.trim();
  editingKey.value = null;
  // Oförändrat namn ska inte låsa fast DNS-namnet som egen etikett
  if (value === row.name) return;
  emit("rename", row.key, value === "" ? null : value);
}

function cancel() {
  editingKey.value = null;
}

/** Enheten på varje port, när någon är tilldelad. */
const byPort = computed(() => {
  const map = new Map<number, MemberStatus>();
  for (const r of props.rows) {
    if (r.port !== null) map.set(r.port, r);
  }
  return map;
});

/** Enheter som markerats som switchens men saknar portnummer — typiskt
 *  resultatet av uplink-testet, som inte kan ge någon port. De får inte
 *  tappas bort bara för att de inte passar i portlistan. */
const unplaced = computed(() => props.rows.filter((r) => r.port === null));

/** Sant så snart någon enhet har en läsbar MAC-adress. På macOS utan
 *  Developer ID-signering lämnar systemet inte ut någon alls. */
const anyMac = computed(() => props.rows.some((r) => r.mac !== null));
// Behörighetsväggen finns bara på macOS. På Linux är granntabellen läsbar,
// så saknade adresser betyder något annat och texten vore vilseledande.
const onMac = navigator.userAgent.includes("Mac OS X");

function pill(state: MemberStatus["state"] | "Empty"): string {
  return state === "Online" ? "good" : "neutral";
}

function label(state: MemberStatus["state"] | "Empty"): string {
  return state === "Online" ? "Online" : "Offline";
}

/** Svarstid finns bara när enheten faktiskt svarade. Syns den enbart genom
 *  att besvara ARP sägs det rakt ut — det handlar om mätmetoden, inte om
 *  enhetens skick. */
function rtt(row: MemberStatus | undefined): string {
  if (!row) return "–";
  if (row.rtt_ms !== null) return `${row.rtt_ms.toFixed(1)} ms`;
  return row.arp_only ? "via ARP" : "–";
}
</script>

<template>
  <table>
    <thead>
      <tr>
        <th>Port</th>
        <th>Enhet</th>
        <th>IP-adress</th>
        <th>MAC-adress</th>
        <th>Status</th>
        <th>Svarstid</th>
      </tr>
    </thead>
    <tbody>
      <!-- Alltid åtta rader: tabellen är switchens framsida, inte en lista
           över vad som råkar svara. En tom port är offline. -->
      <tr
        v-for="n in PORTS"
        :key="n"
        :class="{ vacant: !byPort.has(n), hl: props.hovered === n }"
        @mouseenter="emit('hover', n)"
        @mouseleave="emit('hover', null)"
      >
        <td class="num port">{{ n }}</td>
        <td class="name">
          <template v-if="byPort.get(n)">
            <input
              v-if="editingKey === byPort.get(n)!.key"
              v-model="draft"
              class="rename"
              @keyup.enter="commit(byPort.get(n)!)"
              @keyup.esc="cancel"
              @blur="commit(byPort.get(n)!)"
            />
            <button
              v-else
              class="rename-trigger"
              title="Klicka för att byta namn"
              @click="startEdit(byPort.get(n)!)"
            >
              {{ byPort.get(n)!.name }}
            </button>
            <span v-if="byPort.get(n)!.uplink" class="tag">uplink</span>
          </template>
          <template v-else>—</template>
        </td>
        <td class="num">{{ byPort.get(n)?.ip ?? "—" }}</td>
        <td class="num mac">{{ byPort.get(n)?.mac ?? "—" }}</td>
        <td>
          <span class="pill" :class="pill(byPort.get(n)?.state ?? 'Empty')">
            {{ label(byPort.get(n)?.state ?? "Empty") }}
          </span>
        </td>
        <td class="num quiet">{{ rtt(byPort.get(n)) }}</td>
      </tr>

      <tr v-for="r in unplaced" :key="r.key">
        <td class="num port">—</td>
        <td class="name">
          <input
            v-if="editingKey === r.key"
            v-model="draft"
            class="rename"
            @keyup.enter="commit(r)"
            @keyup.esc="cancel"
            @blur="commit(r)"
          />
          <button v-else class="rename-trigger" title="Klicka för att byta namn" @click="startEdit(r)">
            {{ r.name }}
          </button>
        </td>
        <td class="num">{{ r.ip ?? "—" }}</td>
        <td class="num mac">{{ r.mac ?? "—" }}</td>
        <td><span class="pill" :class="pill(r.state)">{{ label(r.state) }}</span></td>
        <td class="num quiet">{{ rtt(r) }}</td>
      </tr>
    </tbody>
  </table>

  <!-- Åtta tankstreck i rad ser ut som ett fel. Det är det inte — det är
       en behörighet som saknas, och den förklaras en gång. -->
  <p v-if="!anyMac && props.rows.length && onMac" class="foot mac-note">
    macOS lämnar inte ut granntabellen till appen. Din terminal når den — kör
    <code>arp -an &gt; "$HOME/Library/Application Support/GS108Logger/arp-import.txt"</code>
    så läser appen MAC-adresserna därifrån. På Linux fungerar de direkt.
  </p>
</template>
