# GS108 Logger — plan

Native macOS-app (Tauri 2 + Vue 3) med ett enda syfte: hålla reda på vilka
enheter som är kopplade till min Netgear GS108, och logga när de kommer och går.

Utanför scope: Wi-Fi-enheter, övriga switchar, VLAN, hela nätverkskartan.
Miljö: macOS 27.2.1, Rust 1.95, Node 24.

---

## 0. Status 2026-12-04 — M0–M3 byggda och mätta

Kärnan finns i `crates/core`, ett valideringsverktyg i `crates/cli` (`gs108`),
och fönsterskalet i `src-tauri` + `src`. 29 enhetstester gröna.

**Bevisat mot verklig hårdvara:**

| Fråga | Svar |
|---|---|
| Väljer macOS dockan av sig självt? | Ja. Obunden socket väljer `192.168.1.212` |
| Styr `IP_BOUND_IF` rutten? | **Ja.** en0 → `.226`, en8 → `.212`, deterministiskt |
| Fungerar ICMP utan root? | Ja. 29 enheter svarade i ett svep på 1,2 s |
| Fungerar UDP-primingen? | Ja, 254 adresser per pass |
| Fångar självkontrollen en felaktig uppställning? | **Ja.** Torrkörning med kabeln i avbröts med rätt orsak: "routern svarar fortfarande på en8" |

M2 — projektets grundbult — håller. Partitionstestet vilar på fast mark.

**Återstår:** själva kabeldragningen. Kör `gs108 learn-port --port N` (skonsamt,
en enhet i taget) eller `gs108 partition` (snabbt, tjugo sekunders avbrott för
hela switchen). Allt runt omkring är mätt och klart.

### Oväntat fynd: behörighetsväggen kring MAC-adresser

macOS lämnar inte ut hårdvaruadresser till den här processen:

```
arp -an   via skalet        → 45 rader
arp -an   via vår binär     → 0 byte, exit 0        (ingen felkod)
sysctl NET_RT_FLAGS/LLINFO  → len=0                 (kärnan, inte verktyget)
ifconfig  via vår binär     → ether 02:00:00:00:00:00
```

Prövat och otillräckligt: ad-hoc-signering, egen app-bundle med
`NSLocalNetworkUsageDescription`, start via LaunchServices. Ingen dialog visas
— nekandet är tyst, precis som avsnitt 8 förutsåg.

Notera att **trafiken går fram**: ICMP-svepet hittade 29 enheter. Det är bara
L2-identiteten som är stängd. Behörigheten ärvs alltså för paket men inte för
MAC-data.

**Konsekvens, inte stoppkloss.** Appen kör i dag på IP-identitet:

- Partitionstestet: **opåverkat.** Det klassar på nåbarhet per ben, inte på MAC
- Portmappning: opåverkad
- Löpande loggning: fungerar, men en DHCP-förnyelse kan få en enhet att se ut
  som ny. Mildras av mDNS-namn (M7)
- Tillverkarnamn via OUI: omöjligt tills MAC är läsbar

`gs108 doctor` mäter varje begränsning explicit och appen visar dem i
sidopanelen, så att en nekad behörighet aldrig kan förväxlas med ett trasigt
nätverk. Full MAC-identitet kräver signering med Developer ID — det hör till
M9, inte hit.

---

## 1. Utgångsläget — två ben i samma subnät

MacBooken sitter på nätet två gånger samtidigt, och det är avgörande för hela
lösningen:

| Gränssnitt | Hårdvara | IP | MAC | Roll |
|---|---|---|---|---|
| `en8` | Targus USB-C DV4K-docka | 192.168.1.212 | `4c:56:df:00:00:01` | kabel → **GS108** |
| `en0` | Wi-Fi | 192.168.1.226 | `5a:00:00:00:00:04` | kabel-oberoende väg ut |

Två observationer ur `networksetup` och routingtabellen:

- **Dockan är primärt gränssnitt.** Service order sätter Targus före Wi-Fi, och
  default-rutten via en8 saknar ifscope-flagga medan en0:s har den. All trafik
  appen skickar lämnar alltså maskinen genom GS108 om vi inte styr den aktivt.
- **en8:s MAC tillhör dockan, inte Macen.** OUI-uppslag kommer visa dockans
  Ethernet-chip, inte Apple. en0:s MAC är dessutom lokalt administrerad
  (`0x5a` har andra biten satt) — macOS privata Wi-Fi-adress. Appen måste känna
  igen båda som "den här maskinen" och inte rapportera dem som mystiska fynd.

---

## 2. Varför det inte finns någon passiv metod

En GS108 utan bokstavssuffix är helt ohanterad: ingen IP, inget webb-UI, ingen
SNMP, inget NSDP. Den är ett passivt L2-ben och syns inte i nätverket.

Förkastade passiva idéer, så att de inte utreds på nytt under bygget:

- **TTL/hop count.** En switch arbetar på lager 2 och minskar inte TTL. En enhet
  bakom GS108 är inte urskiljbar från en direkt i routern.
- **Latens-fingerprint.** Ett switch-hopp kostar mikrosekunder, långt under
  normal ICMP-jitter.
- **ARP/DHCP-data.** Ger MAC och IP, aldrig fysisk topologi.
- **Per-interface-ARP.** `arp -an` visar faktiskt `on en0` / `on en8`, och vissa
  värdar står bara på en8. Det är en frestande men **falsk** signal: båda
  gränssnitten ligger på samma L2-segment, så vilket interface som löste en
  adress styrs av route-scoping och timing, inte av var enheten sitter.
  Får inte användas som topologibevis.

Slutsats: nätverket måste ändras en gång och observeras. Det är den enda vägen,
och appen byggs medvetet runt den.

(Undantag värt 20 rader kod: är switchen i själva verket en GS108**E**/PE svarar
den på NSDP-broadcast. Appen gör en engångskoll och säger till — då blir allt
nedan onödigt.)

---

## 3. Två inlärningsmetoder — den skonsamma är standard

Uplink-testet (avsnitt 3b) svarar på allt i en mätning, men tar ner **varje**
enhet på switchen i tjugo sekunder. Sitter en TV eller konsol där mitt i något
är det inte acceptabelt, och appen leder därför inte med den metoden.

**Standard: en kabel i taget.** Du drar ur *en* enhets kabel i några sekunder.
Bara den enheten påverkas — inget annat i hemmet märker något. Appen tar en
baseline, ser vem som tystnar över tre pass, och sparar fyndet först när
enheten kommit tillbaka med kabeln i. Sju upprepningar i stället för en, men
noll avbrott för något du inte själv just höll i.

Metoden ger dessutom mer än uplink-testet: inte bara *att* enheten sitter på
GS108, utan i **vilken port**.

Tre utfall, alla hanterade:

| Antal som tystnade | Slutsats |
|---|---|
| exakt en | Fyndet. Sparas efter återkomstkontroll |
| ingen | Porten är tom, eller kabeln satt kvar |
| flera | Någon somnade mitt i mätningen. Avbryts, inget sparas |

De två metoderna delar nyckelformat och kan blandas fritt i samma grupp.

---

## 3b. Uplink-testet — snabbvarianten

Tack vare dubbla gränssnitt blir testet ett **positivt bevis** i stället för en
gissning ur frånvaro.

När uplink-kabeln mellan GS108 och routern dras ur händer två saker samtidigt:
switchens länk till Macen är fortfarande uppe (switchen har ström, dockkabeln
sitter i), så en8 har kvar en giltig rutt till 192.168.1.0/24 — men den rutten
leder nu bara till enheterna på GS108. Samtidigt är en0 opåverkat och når hela
resten av nätet.

Appen skannar därför från **båda gränssnitten parallellt** under isoleringen:

```
         en8 (GS108-sidan)        en0 (Wi-Fi)        ⇒ slutsats
svar     ja                       nej                 PÅ GS108
svar     nej                      ja                  någon annanstans
svar     ja                       ja                  ⚠ se nedan
svar     nej                      nej                 sover — gör om
```

```
1. Baseline     Svep från en0, strikt liveness. Ger kandidatlistan
2. Instruktion  "Dra ur kabeln mellan GS108 och routern. Tryck Fortsätt."
3. Partition    3 pass över ~20 s, parallellt bundna till en8 och en0
4. Klassning    Tabellen ovan, per MAC
5. Återställ    "Sätt tillbaka kabeln." Verifiera att alla kommer tillbaka
6. Bekräfta     Lista för granskning, användaren godkänner. Sparas
```

**Testet validerar sig själv.** Svarar många enheter på *båda* gränssnitten var
kabeln aldrig urdragen, eller så är routen inte korrekt bunden — appen avbryter
med den förklaringen i stället för att spara fel data. Enda legitima fallet är en
enhet som själv har både kabel och Wi-Fi, och den flaggas för manuellt beslut.

**Hela testet är ofarligt för dig.** MacBooken behåller internet via Wi-Fi hela
tiden. Bara GS108-enheterna tappar nätet i ~20 sekunder.

### Varför bindningen måste vara explicit
Två gränssnitt på samma subnät betyder att `bind()` till en källadress inte
räcker — macOS route-scoping kan ändå välja det primära benet. Sockets måste
sättas med **`IP_BOUND_IF`** (`setsockopt`, `IPPROTO_IP`, option 25) och
interface-index från `if_nametoindex`. Att routingtabellen redan är full av
`ifscope`-poster bekräftar att det är den mekanism macOS använder.
Detta gäller både UDP-primingen och ICMP-socketen. Utan det är resultatet
icke-deterministiskt, och hela appen vilar på det här steget.

### Kvarstående svaghet
En enhet i djupsömn svarar inte i baseline och klassas aldrig. Motåtgärd: väck
enheterna först, eller kör inlärningen två gånger och slå ihop resultaten.

### Medlemskap är en färskvara
Det finns ingen passiv väg att verifiera medlemskap löpande — genom en
inkopplad uplink nås allt. Dyker en ny kabelansluten MAC upp, föreslår appen att
testet körs om. Den gissar aldrig åt mig.

---

## 4. Löpande loggning

Gruppen är max 7 enheter (8 portar minus uplink), så övervakningen är i praktiken
gratis.

| Pass | Intervall | Omfattning |
|---|---|---|
| Liveness på gruppen | 10 s | ICMP + TCP-fallback, ~7 adresser |
| ARP-läsning | 10 s | för vilande-klassificering |
| Fullt subnetsvep | 5 min | upptäcker nya kandidater |
| Namnupplösning | vid behov | mDNS, NetBIOS 137, reverse DNS |

**Statuslogik — tre tillstånd, inte två.** En Apple TV som svarar på ARP men
inte ICMP sover. Slår man ihop sover/offline får man falsklarm varje natt.

```
ICMP- eller TCP-svar     → online
ARP-post men inget svar  → vilande
varken eller             → offline
```

Nya okända MAC-adresser hamnar i "Oplacerade" med frågan *"Sitter den här på
GS108?"* — besvaras manuellt eller med ett nytt partitionstest.

---

## 5. Arkitektur

```
┌────────────────────────────────────────────┐
│ Vue 3 + TS + Pinia                         │
│  Portvy · Enheter · Tidslinje · Larm       │
│  Inlärningsguide (wizard)                  │
└──────────────┬─────────────────────────────┘
               │ invoke() / events
┌──────────────┴─────────────────────────────┐
│ Rust (tokio)                               │
│  interfaces · scanner · liveness           │
│  partition-engine · identity · alerts      │
│  SQLite (rusqlite, WAL)                    │
└────────────────────────────────────────────┘
```

All nätverkslogik i Rust; frontend får färdiga objekt och gör aldrig egna anrop.
Scannern ska kunna testas helt utan UI.

### Moduler
- `interfaces` — räknar upp gränssnitt, index, IP, MAC; identifierar egna
  adresser; upptäcker dockning/avdockning (en8 kan försvinna)
- `arp_table` — läser kärnans ARP-cache inklusive interface-kolumnen
- `subnet_prime` — UDP-datagram till varje adress i prefixet tvingar
  ARP-resolution; därefter ny ARP-läsning. Full täckning utan root
- `liveness` — ICMP via `SOCK_DGRAM` (ingen root på macOS), TCP-connect
  22/80/443/445/5000/7000 som fallback
- `bound_socket` — `IP_BOUND_IF`-wrapper, grunden för partitionstestet
- `partition` — orkestrerar de sex stegen i avsnitt 3 inkl. självvalidering
- `names` — mDNS/Bonjour, NetBIOS, reverse DNS
- `oui` — tillverkare ur bundlad IEEE-databas, ingen nätverksslagning
- `nsdp_once` — engångskoll ifall switchen är en E/PE-variant

---

## 6. Datamodell (SQLite)

```
devices          id, mac, vendor, label, first_seen, last_seen,
                 membership (gs108|elsewhere|unknown|self), port_no?
device_ips       device_id, ip, last_seen
device_names     device_id, name, source, last_seen
scans            id, started_at, finished_at, kind (routine|partition),
                 interface, ok
sightings        scan_id, device_id, state (online|idle|offline), rtt_ms
partition_runs   id, started_at, result_json, self_check_passed, confirmed_at
events           id, device_id, kind (up|down|new|moved), at
alerts           id, event_id, created_at, acknowledged_at
```

**`scans` är tabellen som gör loggen trovärdig.** Appen körs inte dygnet runt,
så tidslinjen måste skilja *"enheten var nere"* från *"vi tittade inte"*.
Oskannade intervall renderas grå, inte som nedtid. Utan det blir själva
loggningen — appens hela poäng — missvisande.

**Identitet:** `devices.mac` är tom tills appen är signerad (avsnitt 0).
Nyckeln faller tillbaka på IP, och `device_ips` finns just för att en
DHCP-förnyelse inte ska skapa en dubblett när MAC senare blir läsbar.

**Rekommendation:** login-item med menyradsikon, så loggning sker när Macen är
vaken utan att jag behöver tänka på det. Luckorna blir sömn, inte glömska.

---

## 7. Portmappning

Faller ut gratis ur den portvisa inlärningen (avsnitt 3): den som drar ur en
kabel vet vilken port det var, så portnumret sparas direkt med enheten.
Uplink-testet ger ingen portinformation alls.

Tilldelningar markeras som antagna, aldrig verifierade — en GS108 kan inte
bekräfta något.

---

## 8. macOS-fallgropar

- **Behörighetsväggen kring MAC-adresser.** Uppmätt, inte befarad: ARP-tabellen
  lämnas inte ut och egna adresser redigeras till `02:00:00:00:00:00`, helt utan
  felkod. Se avsnitt 0. `diagnostics::run()` mäter varje begränsning vid start
  och appen visar dem, så att ett tyst nekande aldrig ser ut som ett trasigt
  nätverk.
- **Local Network-behörighet för trafiken.** Paketen gick fram i mätningen, men
  behörigheten kan nekas på en annan maskin. Samma diagnos fångar det:
  noll svarande enheter med fungerande bindning pekar hit.
- **Multihoming.** Se `IP_BOUND_IF` ovan. Gäller all utgående skanningstrafik.
- **Dockan kan försvinna.** en8 existerar bara när MacBooken är dockad. Appen
  måste hantera att partitionstestet inte är möjligt och säga varför.
- **Notiser** kräver separat behörighet (`tauri-plugin-notification`).
- **Inget root behövs** för något av ovanstående.
- **Signering.** Ad-hoc räcker privat; distribution kräver notarisering.

---

## 9. Milstolpar

| # | Innehåll | Klart när |
|---|---|---|
| M0 | ✅ Tauri 2 + Vue 3 + TS, diagnospanel, svepvy | bygger och startar |
| M1 | ✅ `interfaces`, `arp`, `subnet_prime`, `liveness`, `oui`, `diagnostics` | 29 tester gröna, svep ger 29 enheter |
| M2 | ✅ `bound` med `IP_BOUND_IF` + `bound-check` | varje ben väljer bevisbart sin egen källadress |
| M3 | 🔶 `partition` kodad och självkontrollen verifierad | återstår: en körning med kabeln faktiskt urdragen |
| M4 | ✅ Båda inlärningsguiderna i Vue + grupp på disk | gruppen sparas och vyn visar bara GS108 |
| M5 | SQLite, scans/sightings, tidslinje med grå luckor | loggen överlever omstart |
| M6 | Trestegs-status + events + native notiser | notis vid up/down, inga nattliga falsklarm |
| M7 | Namnupplösning (mDNS/NetBIOS/PTR) | enheter har namn, inte bara MAC |
| M8 | Per-port-mappning + grafisk portvy | portarna märkta |
| M9 | Ikon, ad-hoc-signering, `.dmg` | installerbar app |

**M2 var projektets grundbult och den höll** (avsnitt 0). Resten är arbete med
känd risk.

---

## 9b. Plattformar

Kärnan kör på macOS och Linux. Allt systemnära ligger i `platform/`, en modul
per OS med identiska signaturer; resten av koden vet inte var den kör.

Linux är i ett avseende den bättre plattformen för den här appen:
behörighetsväggen i avsnitt 0 finns inte där. `/proc/net/arp` är läsbar för
alla, så enheter kan identifieras på MAC i stället för IP. Priset är att
`SO_BINDTODEVICE` kräver CAP_NET_RAW, vilket bara påverkar uplink-testet.

Därför binder svepen numera gränssnitt *om det går* i stället för att kräva
det. Partitionstestet är redan spärrat bakom `diagnostics`, som mäter om
bindningen har effekt — den enda plats där den faktiskt avgör resultatet.

Linux-koden är kompileringskontrollerad (`cargo check --target
x86_64-unknown-linux-gnu`, inklusive testkoden) men inte körd. Att
`/proc`-parsningen och ICMP utan root fungerar måste verifieras på maskinen.

---

## 9c. ARP-närvaro utan granntabell

En enhet kan vara i full drift och ändå tiga: en accesspunkt svarar varken på
ICMP eller har öppna portar. Det enda den inte kan vägra är ARP — utan svar
där går den inte att nå alls. Granntabellen är rätt ställe att läsa det, men
macOS lämnar inte ut den till appen.

Appen mäter därför samma sak indirekt, utan root:

1. En *ansluten* UDP-socket per adress. Första `send()` triggar ARP.
2. Misslyckas uppslagningen rapporterar kärnan `EHOSTDOWN`/`EHOSTUNREACH` på
   en senare `send()` — men först efter sina omförsök.
3. Uteblivet fel när budgeten är slut betyder att adressen gick att lösa.

Uppmätt på det här nätet: tomma adresser rapporteras efter 3,5–4,9 sekunder,
levande aldrig. Budgeten är 6,5 s. `ECONNREFUSED` räknas som levande — bara en
värd som finns skickar ICMP port unreachable.

Det här ersatte den tidigare lösningen, där en lånad ARP-ögonblicksbild fick
gälla som närvaro i tio minuter. Den var bräcklig på två sätt: den åldrades,
och den krävde att någon körde ett kommando i en terminal. Importen finns kvar
men bara som adresskälla för MAC-kolumnen.

Priset är tid: ett fullt svep gick från 3 till 10 sekunder. Därför är
uppdateringsintervallet 20 s i stället för 10.

---

## 10. Kvarvarande beslut

- Menyradsikon med bakgrundsskanning, eller bara när fönstret är öppet?
- Hur länge sparas sightings? (7 enheter × 6/min ⇒ ~3,6 MB/år okomprimerat,
  så att behålla allt är rimligt)
- Grafbibliotek för tidslinjen
- Ska "Oplacerade" enheter notifieras, eller samlas tyst?

---

## 11. Bibliotek att verifiera vid implementation

Versioner kontrolleras vid respektive milstolpe i stället för att låsas nu:
`socket2` + `libc` (för `IP_BOUND_IF`), `tokio`, `rusqlite`, `surge-ping`
(ICMP utan root), `mdns-sd`, `mac_oui` eller bundlad IEEE-CSV,
`tauri-plugin-notification`, `tauri-plugin-store`, `tauri-plugin-autostart`.
