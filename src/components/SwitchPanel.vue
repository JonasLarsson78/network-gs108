<script setup lang="ts">
import { computed } from "vue";
import type { MemberStatus } from "../types";

const PORTS = 8;

// Geometrin är tagen ur ett foto av den faktiska switchen: en senare GS108
// med GS108-trycket uppe till höger, texten i mitten och portarna i en enda
// obruten rad — inte stockbildens två grupper om fyra.
const STRIP_X = 76;
const STRIP_Y = 27;
const STRIP_H = 50;
const JACK_W = 68;
const JACK_GAP = 5;
const FIRST_X = 78;

const props = defineProps<{ rows: MemberStatus[]; hovered: number | null }>();
const emit = defineEmits<{ hover: [number | null] }>();

const byPort = computed(() => {
  const map = new Map<number, MemberStatus>();
  for (const r of props.rows) if (r.port !== null) map.set(r.port, r);
  return map;
});

function jackX(n: number): number {
  return FIRST_X + (n - 1) * (JACK_W + JACK_GAP);
}

/**
 * En riktig switch lyser på länk. En ohanterad GS108 berättar ingenting, så
 * lamporna visar det appen faktiskt vet: svarar enheten, finns den men tiger,
 * eller är porten tom.
 */
function lamp(n: number): "on" | "off" {
  const member = byPort.value.get(n);
  return member?.state === "Online" ? "on" : "off";
}

const uplinkPort = computed(
  () => props.rows.find((r) => r.uplink)?.port ?? null,
);

function hint(n: number): string {
  const m = byPort.value.get(n);
  if (!m) return `Port ${n}: tom`;
  if (m.uplink) return `Port ${n}: uplink till routern (${m.ip})`;
  const state =
    m.state !== "Online" ? "offline" : m.arp_only ? "online, syns via ARP" : "online";
  return `Port ${n}: ${m.name} (${m.ip ?? "ingen IP"}) — ${state}`;
}
</script>

<template>
  <figure class="panel">
    <svg viewBox="0 0 680 97" role="img" aria-label="GS108 framsida med portstatus">
      <defs>
        <linearGradient id="chassis" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3a4a8c" />
          <stop offset="12%" stop-color="#242d66" />
          <stop offset="70%" stop-color="#1b2456" />
          <stop offset="100%" stop-color="#141b42" />
        </linearGradient>
        <linearGradient id="strip" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#2a2f38" />
          <stop offset="10%" stop-color="#14171d" />
          <stop offset="100%" stop-color="#0b0d11" />
        </linearGradient>
        <linearGradient id="jack" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#0c1015" />
          <stop offset="60%" stop-color="#151a21" />
          <stop offset="100%" stop-color="#080a0e" />
        </linearGradient>
        <radialGradient id="glow">
          <stop offset="0%" stop-color="#a6ff3d" stop-opacity="0.9" />
          <stop offset="100%" stop-color="#a6ff3d" stop-opacity="0" />
        </radialGradient>
      </defs>

      <!-- Chassi -->
      <rect x="0" y="0" width="680" height="97" rx="5" fill="url(#chassis)" />
      <rect x="2" y="1" width="676" height="2" rx="1" fill="#7b8ad4" opacity="0.45" />

      <g fill="#ffffff" font-family="-apple-system, system-ui, sans-serif">
        <text x="12" y="19" font-size="15" font-weight="700" letter-spacing="1.1">NETGEAR</text>

        <!-- Legenden sitter mitt på den här revisionen, inte till höger -->
        <text x="236" y="15" font-size="9" font-weight="700">Both=1000M</text>
        <text x="236" y="26" font-size="9" font-weight="700">100M</text>
        <text x="274" y="26" font-size="9" font-weight="700">10M</text>

        <text x="668" y="17" font-size="14" font-weight="700" text-anchor="end">GS108</text>

        <text x="14" y="39" font-size="8" font-weight="700">On=Link</text>
        <text x="14" y="51" font-size="8" font-weight="700">Blink=ACT</text>
        <text x="38" y="94" font-size="7.5" font-weight="700" text-anchor="middle">Power</text>
      </g>

      <!-- Strömlampa: appen körs, så switchen har ström -->
      <circle cx="38" cy="74" r="10" fill="url(#glow)" />
      <rect x="29" y="69" width="18" height="11" rx="3" fill="#7bf52b" />
      <rect x="29" y="69" width="18" height="4" rx="2" fill="#d4ff9a" opacity="0.6" />

      <!-- Portraden är ett enda hölje, inte åtta fristående uttag -->
      <rect
        :x="STRIP_X"
        :y="STRIP_Y"
        :width="PORTS * JACK_W + (PORTS - 1) * JACK_GAP + 4"
        :height="STRIP_H"
        rx="2"
        fill="url(#strip)"
      />
      <rect
        :x="STRIP_X"
        :y="STRIP_Y"
        :width="PORTS * JACK_W + (PORTS - 1) * JACK_GAP + 4"
        height="1.5"
        fill="#9aa4b8"
        opacity="0.55"
      />

      <g
        v-for="n in PORTS"
        :key="n"
        class="port"
        :class="[lamp(n), { hl: props.hovered === n }]"
      >
        <title>{{ hint(n) }}</title>

        <!-- Två lampor per port, högt upp i höljet -->
        <g v-for="side in [0, 1]" :key="side">
          <circle
            v-if="lamp(n) === 'on'"
            :cx="jackX(n) + (side === 0 ? 11 : JACK_W - 11)"
            :cy="STRIP_Y + 8"
            r="10"
            fill="url(#glow)"
          />
          <rect
            :x="jackX(n) + (side === 0 ? 7 : JACK_W - 17)"
            :y="STRIP_Y + 4"
            width="10"
            height="8"
            rx="1.5"
            class="led"
          />
        </g>

        <!-- RJ45-öppning -->
        <rect
          :x="jackX(n)"
          :y="STRIP_Y + 15"
          :width="JACK_W"
          :height="STRIP_H - 18"
          rx="2"
          fill="url(#jack)"
          stroke="#05070a"
          stroke-width="0.8"
        />
        <rect
          :x="jackX(n) + 5"
          :y="STRIP_Y + 18"
          :width="JACK_W - 10"
          :height="STRIP_H - 34"
          rx="1"
          fill="#04060a"
        />
        <rect
          v-for="c in 8"
          :key="c"
          :x="jackX(n) + 12 + (c - 1) * ((JACK_W - 24) / 8)"
          :y="STRIP_Y + 20"
          width="1.7"
          height="8"
          fill="#c9a227"
          opacity="0.55"
        />
        <!-- Klackens spår, nedtill i mitten -->
        <rect
          :x="jackX(n) + JACK_W / 2 - 7"
          :y="STRIP_Y + STRIP_H - 19"
          width="14"
          height="16"
          rx="1"
          fill="#04060a"
        />

        <text
          :x="jackX(n) + JACK_W / 2"
          :y="STRIP_Y + STRIP_H + 12"
          font-size="8.5"
          font-weight="700"
          :fill="uplinkPort === n ? '#9fb0e8' : '#ffffff'"
          text-anchor="middle"
          font-family="-apple-system, system-ui, sans-serif"
        >
          {{ n }}
        </text>

        <rect
          class="hit"
          :x="jackX(n) - 2"
          :y="STRIP_Y - 1"
          :width="JACK_W + 4"
          :height="STRIP_H + 16"
          rx="3"
          @mouseenter="emit('hover', n)"
          @mouseleave="emit('hover', null)"
        />
      </g>
    </svg>

    <figcaption>
      Lampan lyser när enheten finns på nätet, precis som på switchen: länk,
      inte svar. En enhet som tiger om ICMP men besvarar ARP är strömsatt och
      uppkopplad, och räknas som online. Släckt betyder tom port eller
      ingen kontakt.
    </figcaption>
  </figure>
</template>
