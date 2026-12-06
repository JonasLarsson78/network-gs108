<script setup lang="ts">
// KPI-rad. Ingen av tilesen är en hero-siffra — det finns bara en sådan per
// vy, och den här vyn leder med panelen och tabellen.
defineProps<{
  discovered: number;
  discoveredLabel: string;
  online: number;
  ports: number;
  uplinkPort: number | null;
  uplinkOnline: boolean;
}>();
</script>

<template>
  <div class="tiles">
    <div class="tile">
      <div class="value">{{ discovered }}</div>
      <div class="label">{{ discoveredLabel }}</div>
    </div>
    <div class="tile">
      <!-- Grönt är statusfärgen för "online", inte dekoration -->
      <div class="value state-good">{{ online }}</div>
      <div class="label">Online nu</div>
    </div>
    <div class="tile">
      <div class="value">{{ ports }}</div>
      <div class="label">Switchportar</div>
    </div>
    <div class="tile">
      <!-- Uplinken är en port i bruk men ingen av enheterna, så den räknas
           inte i den första rutan. Siffran är porten den sitter i. -->
      <div class="value" :class="{ 'state-good': uplinkOnline }">
        {{ uplinkPort ?? "–" }}
      </div>
      <div class="label">Uplink till routern</div>
    </div>
  </div>
</template>
