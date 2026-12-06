<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { api } from "../api";
import { switchLeg, controlLeg } from "../legs";
import type { Group, Interface, Observation } from "../types";

const props = defineProps<{ legs: Interface[]; group: Group | null }>();
const emit = defineEmits<{ saved: [Group]; close: [] }>();

const PORTS = 8;

const iface = ref(switchLeg(props.legs, props.group));
const controlIface = ref(controlLeg(props.legs, props.group));
const rows = ref<Observation[]>([]);
const loading = ref(true);
const error = ref<string | null>(null);
const group = ref<Group | null>(props.group);
const hint = ref("");

/** Port per IP, så listan speglar vad som redan är valt. */
const assigned = computed(() => {
  const map = new Map<string, number | null>();
  for (const m of group.value?.members ?? []) {
    for (const ip of m.ips) map.set(ip, m.port);
  }
  return map;
});

const chosen = computed(() => group.value?.members.length ?? 0);

/**
 * Nekad lokalnätsåtkomst ser inte ut som ett fel — den ser ut som ett tomt
 * nätverk. Appen når sig själv och routern (trafik till gatewayen räknas inte
 * som lokalnät) och inget mer. Få svar på ett helt subnät betyder i praktiken
 * alltid det, och då ska appen säga det i stället för att låta en undra.
 */
const looksBlocked = computed(() => !loading.value && rows.value.length <= 2);

function short(name: string | null): string {
  if (!name) return "";
  for (const suffix of [".local", ".lan", ".home", ".home.arpa"]) {
    if (name.endsWith(suffix)) return name.slice(0, -suffix.length);
  }
  return name.split(".")[0] ?? name;
}

onMounted(async () => {
  hint.value = await api.permissionHint().catch(() => "");
  await load();
});

async function load() {
  loading.value = true;
  try {
    rows.value = await api.candidates(iface.value);
  } catch (e) {
    error.value = String(e);
  } finally {
    loading.value = false;
  }
}

async function setPort(row: Observation, value: string) {
  error.value = null;
  try {
    if (value === "") {
      // Tomt val = enheten hör inte till switchen
      const member = group.value?.members.find((m) => m.ips.includes(row.ip));
      if (member) group.value = await api.groupRemove(member.key);
    } else {
      group.value = await api.groupAssign(
        row.ip,
        value === "?" ? null : Number(value),
        row.name,
        row.mac,
        // Svarade den här och nu? Då slipper den ARP-behandlingen senare.
        row.state === "Online" && !row.arp_only,
        iface.value,
        controlIface.value,
      );
    }
    if (group.value) emit("saved", group.value);
  } catch (e) {
    error.value = String(e);
  }
}
</script>

<template>
  <div class="overlay" @click.self="emit('close')">
    <div class="sheet wide-sheet">
      <div class="card-head">
        <h1>Välj vad som sitter i switchen</h1>
        <span class="spacer" />
        <button @click="emit('close')">Klar</button>
      </div>

      <p class="body">
        Titta på switchen och kryssa i. Vet du porten så välj den — annars
        räcker <strong>?</strong>, som betyder "på switchen, okänd port".
      </p>

      <p v-if="error" class="note bad">{{ error }}</p>
      <p v-if="looksBlocked" class="note">
        Bara {{ rows.length }} enheter svarade. Det brukar betyda att appen
        saknar åtkomst till det lokala nätverket. {{ hint }}
      </p>
      <div v-if="loading" class="empty">Söker enheter i nätet…</div>

      <table v-else>
        <thead>
          <tr>
            <th>Port</th>
            <th>Enhet</th>
            <th>IP-adress</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in rows" :key="r.ip" :class="{ picked: assigned.has(r.ip) }">
            <td>
              <select
                class="port"
                :value="
                  assigned.has(r.ip)
                    ? (assigned.get(r.ip) === null ? '?' : String(assigned.get(r.ip)))
                    : ''
                "
                @change="setPort(r, ($event.target as HTMLSelectElement).value)"
              >
                <option value="">–</option>
                <option value="?">?</option>
                <option v-for="n in PORTS" :key="n" :value="String(n)">{{ n }}</option>
              </select>
            </td>
            <td class="name">{{ short(r.name) || "okänd" }}</td>
            <td class="num">{{ r.ip }}</td>
          </tr>
        </tbody>
      </table>

      <p class="foot">
        {{ chosen }} enheter valda. Ändringarna sparas direkt.
      </p>
    </div>
  </div>
</template>
