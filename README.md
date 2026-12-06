# GS108 Logger

Native macOS-app som loggar vilka enheter som är kopplade till en ohanterad
Netgear GS108. Se [PLAN.md](PLAN.md) för design och nuläge.

Switchen är en äkta GS108 utan suffix: ohanterad, ingen IP, inget webb-UI,
inget SNMP, inget NSDP (verifierat med `gs108 find-switch`). Den går alltså
inte att fråga. Appen erbjuder tre vägar, enklast först:

**Välj ur listan (enklast).** Du tittar på switchen och kryssar i vilka
enheter som sitter i den. Namnen är redan upplösta via DNS och Bonjour, så
det är bara att känna igen dem. Ingen kabel rörs.

**En kabel i taget.** Vill du ha det bevisat i stället för gissat: dra ur en
enhets kabel i några sekunder. Bara den enheten påverkas, och du får
portnumret på köpet.

**Uplink-testet (snabbt).** Med uplink-kabeln ur når dockans ben (`en8`) bara
switchens enheter medan Wi-Fi (`en0`) når resten, så allt klassas i en enda
mätning — men varje enhet på switchen tappar nätet i tjugo sekunder.

Båda sparar bara ett fynd som kommer tillbaka när kabeln sätts i igen.
Vyn visar därefter **bara** enheterna på GS108, inte hela nätet.

## Delar

| Katalog | Innehåll |
|---|---|
| `crates/core` | All nätverkslogik. Synkron, ingen root, testbar utan UI |
| `crates/cli` | `gs108` — valideringsverktyg mot verklig hårdvara |
| `src-tauri` | Tauri 2-skalet. Gör kärnan till kommandon |
| `src` | Vue 3 + TypeScript |

## Installera

Färdiga filer finns under [Releases](https://github.com/JonasLarsson78/network-gs108/releases).

**macOS** — ladda ner `.dmg`, dra appen till Program. Den är inte signerad med
en Developer ID, så macOS sätter den i karantän. Lyft den en gång:

```sh
xattr -dr com.apple.quarantine "/Applications/GS108 Logger.app"
```

Godkänn den sedan under Systeminställningar → Integritet och säkerhet →
**Lokalt nätverk**. Utan det hittar appen bara din egen dator och routern.

**Linux** — ladda ner `.deb` eller `.AppImage`:

```sh
sudo apt install ./GS108\ Logger_*_amd64.deb
```

## Plattformar

Appen kör på **macOS** och **Linux**. Allt systemnära ligger i
`crates/core/src/platform/`, en modul per OS med samma funktioner:

| | macOS | Linux |
|---|---|---|
| Gränssnitt | `ifconfig -a` | `/sys/class/net` + `getifaddrs` |
| Granntabell | `arp -an` | `/proc/net/arp` |
| Gateway | `netstat -rn` | `/proc/net/route` |
| Benbindning | `IP_BOUND_IF` | `SO_BINDTODEVICE` |
| Datakatalog | `~/Library/Application Support/GS108Logger` | `$XDG_DATA_HOME/gs108-logger` |

Två skillnader är värda att känna till.

**Linux ger MAC-adresser, macOS gör det inte.** macOS döljer granntabellen och
redigerar egna adresser till `02:00:00:00:00:00` för processer utan
Developer ID-signering och godkänd lokalnätsåtkomst — tyst, utan felkod. På
Linux är `/proc/net/arp` läsbar för alla, så enheter får stabil MAC-identitet
och tillverkarnamn i stället för att hänga på sin IP.

**Linux behöver en rättighet för partitionstestet.** `SO_BINDTODEVICE` kräver
`CAP_NET_RAW`:

```sh
sudo setcap cap_net_raw+ep ./target/release/gs108
```

Utan den fungerar allt utom uplink-testet, som är den enda metod som skannar
två ben samtidigt. Svarar inte ICMP utan root behöver även
`net.ipv4.ping_group_range` omfatta din grupp:

```sh
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
```

`gs108 doctor` mäter bådadera och säger vad som saknas.

### Bygga på Ubuntu

```sh
sudo apt install libwebkit2gtk-4.1-dev build-essential curl file \
     libssl-dev libayatana-appindicator3-dev librsvg2-dev
```

`npm run tauri build` ger då `.deb` och AppImage i stället för `.app` och `.dmg`.

## Komma igång

```sh
cargo test                  # 47 enhetstester
cargo build                 # bygger kärna + CLI
npm install
npm run tauri dev           # fönsterappen
```

## CLI

```sh
./target/debug/gs108 doctor               # vad släpper macOS igenom?
./target/debug/gs108 find-switch          # svarar switchen på NSDP?
./target/debug/gs108 learn-port --port 3  # skonsam inlärning, en port
./target/debug/gs108 status               # bara enheterna på GS108
./target/debug/gs108 ifaces               # gränssnitt och skanningsben
./target/debug/gs108 bound-check          # bevisar att IP_BOUND_IF styr rutten
./target/debug/gs108 sweep --iface en8    # hela nätet från ett ben
./target/debug/gs108 partition            # uplink-testet, guidat
./target/debug/gs108 oui-update           # IEEE:s tillverkarregister
```

Kör `doctor` först. macOS begränsar nätverksinsyn tyst, och `doctor` är det
enda stället där begränsningarna syns innan de hinner förvirra.

## Skonsam inlärning, port för port

```sh
./target/debug/gs108 learn-port --port 3
```

1. Baseline över vilka som svarar
2. Du drar ur kabeln i port 3
3. Tre pass letar efter vem som tystnade
4. Du sätter tillbaka kabeln, enheten måste komma tillbaka
5. Port och enhet sparas i gruppen

Bara den enhet du drog ur påverkas. Upprepa för de portar du bryr dig om —
gruppen fylls på efterhand.

## Uplink-testet

```sh
./target/debug/gs108 partition --switch-iface en8 --control-iface en0
```

1. Baseline från Wi-Fi
2. Du drar ur kabeln mellan GS108 och routern
3. Tre pass parallellt på båda benen
4. Klassning + självkontroll
5. Du sätter tillbaka kabeln, enheterna verifieras

MacBooken behåller internet via Wi-Fi hela tiden. Bara switchens enheter
tappar nätet, i ungefär tjugo sekunder.

Testet avbryter sig självt hellre än att spara data som ser trovärdig ut men
är fel: svarar routern på switch-benet, eller svarar många enheter på båda,
satt kabeln i.
