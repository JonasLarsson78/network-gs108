<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { api } from "./api";
import { switchLeg } from "./legs";
import type { Group, Interface, MemberStatus } from "./types";
import StatTiles from "./components/StatTiles.vue";
import MemberTable from "./components/MemberTable.vue";
import SwitchPanel from "./components/SwitchPanel.vue";
import LearnWizard from "./components/LearnWizard.vue";
import CableWizard from "./components/CableWizard.vue";
import ManualPicker from "./components/ManualPicker.vue";

const SWITCH_PORTS = 8;
const REFRESH_MS = 20_000;

const legs = ref<Interface[]>([]);
const group = ref<Group | null>(null);
const members = ref<MemberStatus[]>([]);
const busy = ref(false);
const error = ref<string | null>(null);
const wizardOpen = ref(false);
const cableOpen = ref(false);
const pickerOpen = ref(false);
// Delad hover: panelen och tabellen pekar på samma port
const hoveredPort = ref<number | null>(null);
// Antal enheter i nätet, mätt vid start när ingen kartläggning finns. Utan
// det säger tomma vyn ingenting om huruvida appen ens når nätverket.
const seen = ref<number | null>(null);
// Åtgärdstexten skiljer sig mellan macOS och Linux och kommer från kärnan.
const hint = ref("");

let timer: number | undefined;

// Uplinken sitter i switchen men är routern, inte en av dina enheter
const devices = computed(() => members.value.filter((m) => !m.uplink));
const uplink = computed(() => members.value.find((m) => m.uplink) ?? null);
const online = computed(() => devices.value.filter((m) => m.state === "Online").length);
const learnedAt = computed(() =>
  group.value
    ? new Date(group.value.learned_unix * 1000).toLocaleString("sv-SE", {
        dateStyle: "medium",
        timeStyle: "short",
      })
    : "",
);

onMounted(async () => {
  try {
    legs.value = await api.legs();
    hint.value = await api.permissionHint();
    await reload();
    if (!group.value && selectedLeg()) {
      seen.value = (await api.candidates(selectedLeg()!)).length;
    }
  } catch (e) {
    error.value = String(e);
  }
  timer = window.setInterval(() => {
    if (group.value && !busy.value && !wizardOpen.value && !cableOpen.value && !pickerOpen.value) refresh();
  }, REFRESH_MS);
});

onUnmounted(() => window.clearInterval(timer));

function selectedLeg(): string | null {
  // Kärnan levererar benen bäst först, så det räcker att ta det första.
  return switchLeg(legs.value, group.value) || null;
}

async function reload() {
  group.value = await api.groupLoad();
  if (group.value) await refresh();
}

async function refresh() {
  busy.value = true;
  error.value = null;
  try {
    members.value = await api.groupStatus();
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

async function onLearned() {
  wizardOpen.value = false;
  await reload();
}

async function onRename(key: string, label: string | null) {
  error.value = null;
  try {
    group.value = await api.groupLabel(key, label);
    await refresh();
  } catch (e) {
    error.value = String(e);
  }
}

async function onCableSaved(g: Group) {
  group.value = g;
  await refresh();
}

async function forget() {
  await api.groupForget();
  group.value = null;
  members.value = [];
}
</script>

<template>
  <section class="card">
    <div class="card-head">
      <h1>GS108 Network Monitor</h1>
      <span class="spacer" />
      <span v-if="group" class="badge">Live</span>
      <button v-if="group" :disabled="busy" @click="refresh">
        {{ busy ? "Skannar…" : "Uppdatera" }}
      </button>
    </div>

    <template v-if="group">
      <StatTiles
        :discovered="devices.length"
        :discovered-label="'Enheter på GS108'"
        :online="online"
        :ports="SWITCH_PORTS"
        :uplink-port="uplink?.port ?? null"
        :uplink-online="uplink?.state === 'Online'"
      />

      <p v-if="error" class="note bad">{{ error }}</p>
      <SwitchPanel :rows="members" :hovered="hoveredPort" @hover="hoveredPort = $event" />

      <MemberTable
        :rows="members"
        :hovered="hoveredPort"
        @hover="hoveredPort = $event"
        @rename="onRename"
      />

      <p class="foot">
        Kartlagt {{ learnedAt }} via {{ group.switch_iface }}. Uppdateras var
        {{ REFRESH_MS / 1000 }}:e sekund.
        <button class="link" @click="pickerOpen = true">Ändra manuellt</button>
        <button class="link" @click="cableOpen = true">Lär in fler portar</button>
        <button class="link" @click="wizardOpen = true">Kör om snabbtestet</button>
        <button class="link" @click="forget">Glöm gruppen</button>
      </p>
    </template>

    <!-- Utan en kartläggning vet appen ingenting om switchen. Att visa hela
         nätverket här vore att svara på en annan fråga än den som ställdes. -->
    <template v-else>
      <div class="empty intro">
        <p class="body">Inga enheter kartlagda än.</p>
        <p v-if="seen !== null && seen <= 2" class="note">
          Bara {{ seen }} enheter svarade i nätet. Det brukar betyda att appen
          saknar åtkomst till det lokala nätverket. {{ hint }}
        </p>
        <p v-else-if="seen !== null" class="body muted">
          {{ seen }} enheter svarade i nätet.
        </p>
        <p class="body muted">
          En GS108 kan inte tillfrågas — den saknar både IP och
          hanteringsgränssnitt. Appen tar reda på vad som sitter på den genom
          att isolera switchen i tjugo sekunder och se vad som bara går att nå
          genom den.
        </p>
        <!-- Portvis först: den metoden tar aldrig ner något du inte själv
             just drog ur. Uplink-testet är snabbare men kostar tjugo
             sekunders avbrott för allt på switchen. -->
        <!-- Enklast av allt: switchen står framför dig. Ingen mätning slår
             att se med egna ögon, och namnen är redan upplösta. -->
        <button class="primary" :disabled="!legs.length" @click="pickerOpen = true">
          Välj ur listan
        </button>
        <p class="body muted">
          Titta på switchen och kryssa i vilka enheter som sitter i den.
          Ingen kabel behöver röras.
        </p>

        <button :disabled="!legs.length" @click="cableOpen = true">
          Lär in en kabel i taget
        </button>
        <p class="body muted">
          Vill du ha det bevisat i stället för gissat: dra ur en enhets kabel i
          några sekunder. Bara den enheten påverkas, och du får portnumret.
        </p>

        <button :disabled="legs.length < 2" @click="wizardOpen = true">
          Snabbtest: isolera switchen
        </button>
        <p class="body muted">
          Kartlägger allt i en enda mätning, men varje enhet på switchen
          tappar nätet i tjugo sekunder. MacBooken behåller internet via Wi-Fi.
          <span v-if="legs.length < 2">
            Kräver två ben — är MacBooken dockad och Wi-Fi påslaget?
          </span>
        </p>
      </div>
    </template>
  </section>

  <LearnWizard
    v-if="wizardOpen"
    :legs="legs"
    @done="onLearned"
    @close="wizardOpen = false"
  />

  <ManualPicker
    v-if="pickerOpen"
    :legs="legs"
    :group="group"
    @saved="onCableSaved"
    @close="pickerOpen = false; reload()"
  />

  <CableWizard
    v-if="cableOpen"
    :legs="legs"
    :group="group"
    @saved="onCableSaved"
    @close="cableOpen = false"
  />
</template>
