<script setup lang="ts">
import { ref } from "vue";
import { api } from "../api";
import type { Interface, PartitionReport } from "../types";
import { selfCheckFailure } from "../types";

const props = defineProps<{ legs: Interface[] }>();
const emit = defineEmits<{ done: []; close: [] }>();

type Step = "intro" | "baseline" | "unplug" | "isolating" | "replug" | "review" | "failed";

const step = ref<Step>("intro");
const switchIface = ref(props.legs.find((l) => l.name === "en8")?.name ?? "");
const controlIface = ref(props.legs.find((l) => l.name === "en0")?.name ?? "");
const discovered = ref(0);
const report = ref<PartitionReport | null>(null);
const failure = ref<string | null>(null);

const onSwitch = () =>
  report.value?.verdicts.filter((v) => v.membership === "Gs108") ?? [];

async function runBaseline() {
  step.value = "baseline";
  try {
    discovered.value = (await api.learnBaseline(controlIface.value)).discovered;
    step.value = "unplug";
  } catch (e) {
    fail(String(e));
  }
}

async function runIsolate() {
  step.value = "isolating";
  try {
    const r = await api.learnIsolate(switchIface.value, controlIface.value, 3);
    report.value = r;
    const reason = selfCheckFailure(r.self_check);
    // Självkontrollen är inte en varning: en underkänd körning sparas aldrig.
    if (reason) return fail(reason);
    step.value = "replug";
  } catch (e) {
    fail(String(e));
  }
}

async function runRestore() {
  try {
    report.value = await api.learnRestore(controlIface.value);
    step.value = "review";
  } catch (e) {
    fail(String(e));
  }
}

async function commit() {
  try {
    await api.learnCommit();
    emit("done");
  } catch (e) {
    fail(String(e));
  }
}

function fail(reason: string) {
  failure.value = reason;
  step.value = "failed";
}

async function cancel() {
  await api.learnCancel();
  emit("close");
}
</script>

<template>
  <div class="overlay" @click.self="cancel">
    <div class="sheet">
      <div class="card-head">
        <h1>Kartlägg GS108</h1>
        <span class="spacer" />
        <button @click="cancel">Avbryt</button>
      </div>

      <template v-if="step === 'intro'">
        <p class="body">
          En GS108 kan inte tillfrågas — den har varken IP eller
          hanteringsgränssnitt. Enda vägen är att isolera den en stund och se
          vilka enheter som bara går att nå genom den.
        </p>
        <p class="body">
          Du behåller internet via Wi-Fi hela tiden. Bara switchens enheter
          tappar nätet, i ungefär tjugo sekunder.
        </p>
        <div class="field">
          <label>Ben till switchen</label>
          <select v-model="switchIface">
            <option v-for="l in props.legs" :key="l.name" :value="l.name">
              {{ l.name }} — {{ l.ipv4 }}
            </option>
          </select>
        </div>
        <div class="field">
          <label>Ben som når resten av nätet</label>
          <select v-model="controlIface">
            <option v-for="l in props.legs" :key="l.name" :value="l.name">
              {{ l.name }} — {{ l.ipv4 }}
            </option>
          </select>
        </div>
        <button
          class="primary wide"
          :disabled="!switchIface || !controlIface || switchIface === controlIface"
          @click="runBaseline"
        >
          Börja
        </button>
      </template>

      <template v-else-if="step === 'baseline'">
        <p class="body">Steg 1 av 4 — läser av nätet som det ser ut nu…</p>
      </template>

      <template v-else-if="step === 'unplug'">
        <p class="body">
          Steg 2 av 4 — {{ discovered }} enheter hittades.
        </p>
        <p class="body strong">
          Dra ur kabeln mellan GS108 och routern.
        </p>
        <button class="primary wide" @click="runIsolate">Kabeln är ur</button>
      </template>

      <template v-else-if="step === 'isolating'">
        <p class="body">Steg 3 av 4 — skannar båda benen parallellt, tre pass…</p>
      </template>

      <template v-else-if="step === 'replug'">
        <p class="body">
          Steg 4 av 4 — {{ onSwitch().length }} enheter gick bara att nå genom
          switchen.
        </p>
        <p class="body strong">Sätt tillbaka kabeln.</p>
        <button class="primary wide" @click="runRestore">Kabeln sitter i</button>
      </template>

      <template v-else-if="step === 'review'">
        <p class="body">
          Dessa enheter bevisades sitta på GS108 och kom tillbaka när kabeln
          sattes i:
        </p>
        <table>
          <tbody>
            <tr v-for="v in onSwitch()" :key="v.key">
              <td class="name">{{ v.ips[0] }}</td>
              <td class="num">{{ v.mac ?? "–" }}</td>
            </tr>
          </tbody>
        </table>
        <p v-if="onSwitch().length === 0" class="body">
          Ingen enhet kunde beläggas. Var någon enhet avstängd eller sovande?
        </p>
        <button class="primary wide" :disabled="onSwitch().length === 0" @click="commit">
          Spara gruppen
        </button>
      </template>

      <template v-else>
        <p class="note bad">{{ failure }}</p>
        <p class="body">
          Ingenting sparades. Sätt tillbaka kabeln om den är ur och försök igen.
        </p>
        <button class="wide" @click="step = 'intro'; failure = null">Försök igen</button>
      </template>
    </div>
  </div>
</template>
