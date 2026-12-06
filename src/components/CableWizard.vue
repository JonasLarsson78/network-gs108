<script setup lang="ts">
import { computed, ref } from "vue";
import { api } from "../api";
import type { Candidate, Group, Interface } from "../types";

const props = defineProps<{ legs: Interface[]; group: Group | null }>();
const emit = defineEmits<{ saved: [Group]; close: [] }>();

const PORTS = 8;

type Step = "pick" | "baseline" | "unplug" | "detecting" | "replug" | "saved" | "problem";

const step = ref<Step>("pick");
const port = ref<number | null>(null);
const iface = ref(props.group?.switch_iface ?? props.legs.find((l) => l.name === "en8")?.name ?? "");
const controlIface = ref(
  props.group?.control_iface ?? props.legs.find((l) => l.name === "en0")?.name ?? "",
);
const alive = ref(0);
const found = ref<Candidate | null>(null);
const problem = ref<string | null>(null);

/** Portar som redan har en enhet — de behöver inte göras om. */
const known = computed(
  () => new Set((props.group?.members ?? []).map((m) => m.port).filter((p): p is number => p !== null)),
);

async function choose(n: number) {
  port.value = n;
  step.value = "baseline";
  try {
    alive.value = (await api.cableBaseline(iface.value)).alive;
    step.value = "unplug";
  } catch (e) {
    fail(String(e));
  }
}

async function detect() {
  step.value = "detecting";
  try {
    const d = await api.cableDetect(iface.value);
    if (d === "Nothing") {
      return fail(
        "Ingen enhet tystnade. Porten kan vara tom, eller så sitter kabeln kvar.",
      );
    }
    if ("Ambiguous" in d) {
      return fail(
        `${d.Ambiguous.length} enheter tystnade samtidigt (${d.Ambiguous.map((c) => c.ip).join(", ")}). ` +
          "Någon somnade troligen mitt i mätningen. Sätt tillbaka kabeln och försök igen.",
      );
    }
    found.value = d.Found;
    step.value = "replug";
  } catch (e) {
    fail(String(e));
  }
}

async function confirm() {
  if (!found.value || port.value === null) return;
  try {
    // Sparas bara om enheten kom tillbaka — annars stängdes den av
    // i stället för att kopplas ur, och fyndet är värdelöst.
    const g = await api.cableConfirm(iface.value, found.value.ip, port.value, controlIface.value);
    emit("saved", g);
    step.value = "saved";
  } catch (e) {
    fail(String(e));
  }
}

function fail(reason: string) {
  problem.value = reason;
  step.value = "problem";
}

function again() {
  port.value = null;
  found.value = null;
  problem.value = null;
  step.value = "pick";
}
</script>

<template>
  <div class="overlay" @click.self="emit('close')">
    <div class="sheet">
      <div class="card-head">
        <h1>Lär in en port</h1>
        <span class="spacer" />
        <button @click="emit('close')">Stäng</button>
      </div>

      <template v-if="step === 'pick'">
        <p class="body">
          Den skonsamma metoden: bara den enhet vars kabel du drar ur påverkas,
          i några sekunder. Allt annat rör sig inte.
        </p>
        <div class="field">
          <label>Ben till switchen</label>
          <select v-model="iface">
            <option v-for="l in props.legs" :key="l.name" :value="l.name">
              {{ l.name }} — {{ l.ipv4 }}
            </option>
          </select>
        </div>
        <p class="body muted">Vilken port tänker du dra ur?</p>
        <div class="ports">
          <button
            v-for="n in PORTS"
            :key="n"
            :class="{ done: known.has(n) }"
            :disabled="!iface"
            @click="choose(n)"
          >
            {{ n }}
          </button>
        </div>
        <p class="body muted">Markerade portar är redan inlärda.</p>
      </template>

      <template v-else-if="step === 'baseline'">
        <p class="body">Läser av vilka enheter som svarar just nu…</p>
      </template>

      <template v-else-if="step === 'unplug'">
        <p class="body">{{ alive }} enheter svarar.</p>
        <p class="body strong">Dra ur kabeln i port {{ port }}.</p>
        <button class="primary wide" @click="detect">Kabeln är ur</button>
      </template>

      <template v-else-if="step === 'detecting'">
        <p class="body">Letar efter vem som tystnade, tre pass…</p>
      </template>

      <template v-else-if="step === 'replug'">
        <p class="body">
          Port {{ port }}:
          <strong>{{ found?.name ?? found?.ip }}</strong>
          <span v-if="found?.name" class="muted"> ({{ found.ip }})</span>
        </p>
        <p class="body strong">Sätt tillbaka kabeln.</p>
        <button class="primary wide" @click="confirm">Kabeln sitter i</button>
      </template>

      <template v-else-if="step === 'saved'">
        <p class="body">
          Port {{ port }} sparad som
          <strong>{{ found?.name ?? found?.ip }}</strong>.
        </p>
        <button class="primary wide" @click="again">Lär in en till port</button>
        <button class="wide" @click="emit('close')">Klart för nu</button>
      </template>

      <template v-else>
        <p class="note bad">{{ problem }}</p>
        <button class="wide" @click="again">Försök igen</button>
      </template>
    </div>
  </div>
</template>
