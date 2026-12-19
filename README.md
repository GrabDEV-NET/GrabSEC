# GrabSEC

[![CI](https://github.com/GrabDEV-NET/GrabSEC/actions/workflows/ci.yml/badge.svg)](https://github.com/GrabDEV-NET/GrabSEC/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/tag/GrabDEV-NET/GrabSEC?label=release)](https://github.com/GrabDEV-NET/GrabSEC/tags)

**GrabSEC** ist ein plattformübergreifender, **rein lesender** Host-Sicherheitsscanner für Linux, Windows und BSD. Er kombiniert **statische Analyse** (Hashes, YARA-Regeln, Konfigurations- und Integritätsprüfung) mit **dynamischer Laufzeitanalyse** (Prozesse, Speicher, Sockets, Cross-View-Vergleiche zur Rootkit-Erkennung) und liefert pro Fund Schweregrad, Analysetyp und eine Begründung, als Konsolenausgabe oder als JSON.

> **Status: funktionaler Prototyp (MVP, v0.4.0).** Die Kernfunktionen laufen und sind getestet. Was noch fehlt, steht unter [Grenzen](#ehrlich-über-grenzen) und in der [ROADMAP](ROADMAP.md).
>
> GrabSEC **ergänzt** professionelle Antiviren-, EDR- und Forensik-Lösungen. Es **ersetzt sie nicht**.

---

## Warum Rust?

Rust kompiliert zu einem einzigen, statisch gelinkten Binary ohne Laufzeitumgebung. Das Tool lässt sich also auf ein verdächtiges System kopieren, ohne dort etwas zu installieren. Ein statisches musl-Binary ignoriert außerdem `LD_PRELOAD`-Hooks von Userland-Rootkits. Speichersicherheit ohne Garbage Collector ist bei einem Werkzeug wichtig, das fremde, potenziell bösartige Dateien und Kernel-Datenstrukturen parst. Traits und `cfg`-Attribute trennen die OS-spezifischen Teile zur Compile-Zeit sauber voneinander.

## Funktionsumfang

| Bereich | Modul | Analyse | Linux | Windows | BSD |
|---|---|---|:-:|:-:|:-:|
| Hash-Abgleich (MD5/SHA-1/SHA-256) mit Bedrohungslisten | `hash-scan` | statisch | ✅ | ✅ | ✅ |
| YARA-Regeln (eingebaute Pure-Rust-Engine, Teilmenge) | `yara-scan` | statisch | ✅ | ✅ | ✅ |
| Persistenz: cron, systemd, rc, Shell-Init, `ld.so.preload`, udev, XDG, SSH-Keys / Run-Keys, Dienste, geplante Aufgaben, IFEO, Winlogon / rc.conf, rc.d, periodic | `persistence` | statisch | ✅ | ✅ | ✅ |
| Authenticode- und Katalogsignaturen (WinVerifyTrust, offline) von laufenden Binaries und Autostart-Zielen | `processes`, `persistence` | statisch | – | ✅ | – |
| Integrität gegen eigene Baseline (Inhalt, Rechte, Besitzer, SUID) | `integrity-baseline` | statisch | ✅ | ✅ | ✅ |
| Integrität gegen Paket-Prüfsummen (dpkg) | `linux-pkg-integrity` | statisch | ✅ | – | – |
| Prozesse: gelöschte/fileless Binaries, Ausführung aus Temp, Masquerading, verdächtige Kommandozeilen, Hash-/YARA-Prüfung laufender Binaries (Linux: auch gelöschte und memfd-Binaries) | `processes` | dynamisch | ✅ | ✅ | ✅¹ |
| Netzwerk: Listener, verdächtige Ports, IOC-IPs (auch unbeantwortete Verbindungsversuche), Raw/Packet-Sockets (BPFDoor-Muster), Scannen wie Würmer/Botnets | `network` | dynamisch | ✅ | ✅ | ✅¹ |
| Rootkits: versteckte PIDs (Listing vs. Direktzugriff), `ps` vs. `/proc`, versteckte Kernel-Module (sysfs, kallsyms), Rootkit-Symbole, ftrace-Hooks auf kritische Funktionen, versteckte Ports (netlink vs. `/proc/net`), Artefakte, versteckte Dateien, Kernel-Taint | `linux-rootkit` | dynamisch | ✅ | – | – |
| eBPF: Inventar geladener Programme, riskante Helper (`bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal`), Tracing- und Paketpfad-Programme, vor `bpf(2)` versteckte Programme | `linux-ebpf` | dynamisch | ✅ | – | – |
| Rootkits: versteckte Prozesse (Toolhelp-Snapshot vs. PID-Brute-Force / DKOM) | `windows-rootkit` | dynamisch | – | ✅ | – |
| Rootkits: versteckte Prozesse (`kern.proc` Liste vs. PID-Abfrage vs. `ps`) | `bsd-rootkit` | dynamisch | – | – | ✅² |
| Speicherforensik: memfd/gelöschte/Temp-Mappings, RWX-Regionen, mit `--deep` YARA im Prozessspeicher | `linux-memory` | dynamisch | ✅ | – | – |
| Speicherforensik: private RWX-Regionen (Injection-Indikator) | `windows-memory` | dynamisch | – | ✅ | – |
| SSH-Server-Härtung | `ssh-config` | statisch | ✅ | – | ✅ |
| SUID/SGID (GTFOBins), File Capabilities | `suid` | statisch | ✅ | – | ✅ |
| Konten: weitere UID-0-Konten, leere Passwörter, Rechte von shadow, NOPASSWD-sudo | `accounts` | statisch | ✅ | – | ✅ |
| Kernel-sysctl, Firewall, weltbeschreibbare Pfade | `linux-hardening` | statisch | ✅ | – | – |
| Firewall-Profile, UAC, WDigest, LSA-PPL, SMBv1, RDP/NLA, AutoLogon, Defender-Policies und -Ausnahmen, LLMNR | `windows-hardening` | statisch | – | ✅ | – |
| securelevel, Paketfilter, rc.conf-Dienste | `bsd-hardening` | statisch | – | – | ✅ |

¹ Auf BSD liest GrabSEC Prozesse per `sysctl` (FreeBSD), Sockets per `sockstat`. ² Nur FreeBSD.
Den vollständigen Katalog aller Regel-IDs enthält [docs/FINDINGS.md](docs/FINDINGS.md).

Jeder Fund enthält:

- `rule_id`, eine stabile Kennung wie `LNX-RK-006`
- `severity`: `info` · `low` · `medium` · `high` · `critical`
- `analysis`: **`static`** oder **`dynamic`**
- `category`, `title`, `location`
- `reason`: **warum** der Fund auffällig ist, einschließlich bekannter harmloser Ursachen
- `evidence` (Hashes, PIDs, Kommandozeilen …) und eine `recommendation`

## Projektstruktur

```
GrabSEC/
├── Cargo.toml                  # Workspace (5 Crates), Release-Profil (LTO, strip)
├── .cargo/config.toml          # statisches Linken pro Ziel (+crt-static)
├── crates/
│   ├── grabsec-core/           # Kern: Fundmodell, CheckModule-Trait, Platform-Trait,
│   │   └── src/                #   Engine (Fehler-/Panic-Isolation), Report, Konsole/JSON,
│   │                           #   symlinksicherer Verzeichnis-Walker
│   ├── grabsec-signatures/     # Hashing, Hash-DB, YARA-Subset-Engine (Pure Rust)
│   ├── grabsec-platform/       # Plattformschicht – genau eine Impl. pro Ziel via cfg:
│   │   └── src/
│   │       ├── linux/          #   procfs, netlink sock_diag, Kernel-Module, Persistenz
│   │       ├── windows/        #   ToolHelp, IP Helper, Registry, Tasks, VirtualQueryEx
│   │       ├── bsd/            #   sysctl kern.proc, sockstat, rc.conf
│   │       ├── unix/           #   gemeinsame Unix-Helfer & Persistenz-Kollektoren
│   │       ├── fallback.rs     #   andere OS (z. B. macOS): nur dateibasiert
│   │       └── parsers*.rs     #   reine Parser, auf jedem CI-Host getestet
│   ├── grabsec-checks/         # Prüfmodule
│   │   └── src/
│   │       ├── common/         #   portabel (nutzen nur den Platform-Trait)
│   │       ├── unix/ linux/ windows/ bsd/   # OS-spezifisch, per cfg eingebunden
│   │       ├── patterns.rs     #   Kommandozeilen-Heuristiken
│   │       ├── resources.rs    #   Signaturen/IOCs laden (eingebettet + Benutzer)
│   │       └── registry.rs     #   die einzige Stelle, die alle Module kennt
│   └── grabsec-cli/            # Binary `grabsec` + End-to-End-Tests
├── rules/                      # eingebettete Standardregeln (zur Compile-Zeit)
│   ├── yara/grabsec-default.yar
│   ├── hashes/builtin-test.txt # nur EICAR – echte Listen bringst du mit!
│   └── ioc/                    # verdächtige Ports, Linux-Rootkit-Artefakte
└── docs/                       # Architektur, Regelkatalog
```

Die Architektur beschreibt [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Installation und Build

### Fertige Binaries

Unter [Releases](https://github.com/GrabDEV-NET/GrabSEC/releases) liegen fertige Binaries mit SHA-256-Prüfsummen:

| Datei | Plattform |
|---|---|
| `grabsec-<version>-x86_64-linux-musl.tar.gz` | Linux x86_64, vollständig statisch (musl) |
| `grabsec-<version>-x86_64-windows.zip` | Windows x86_64, statische CRT |
| `grabsec-<version>-x86_64-freebsd.tar.gz` | FreeBSD x86_64, statisch |

```sh
sha256sum -c SHA256SUMS --ignore-missing   # Download prüfen
tar xzf grabsec-*-x86_64-linux-musl.tar.gz && sudo ./grabsec scan
```

### Aus dem Quellcode

Quellcode holen:

```sh
git clone https://github.com/GrabDEV-NET/GrabSEC.git
cd GrabSEC
```

Voraussetzung ist Rust ≥ 1.85 (Edition 2024), installiert über [rustup](https://rustup.rs). GrabSEC hat **keine C-Abhängigkeiten**; ein C-Compiler wird nur als Linker benötigt.

### Linux: vollständig statisches Binary (musl)

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
./target/x86_64-unknown-linux-musl/release/grabsec --version
ldd ./target/x86_64-unknown-linux-musl/release/grabsec   # -> "statically linked"
```

Für ARM-Server: `aarch64-unknown-linux-musl`, z. B. mit [`cross`](https://github.com/cross-rs/cross): `cross build --release --target aarch64-unknown-linux-musl`.

### Windows: statische CRT

In einer „Developer PowerShell“ mit installierten MSVC Build Tools:

```powershell
cargo build --release --target x86_64-pc-windows-msvc
.\target\x86_64-pc-windows-msvc\release\grabsec.exe --version
```

`.cargo/config.toml` setzt `+crt-static`. Das Binary braucht damit keine `vcruntime*.dll`, sondern nur die Windows-Systembibliotheken (kernel32, advapi32, iphlpapi, wintrust, crypt32), die jedes Windows mitbringt. Cross-Build von Linux aus: `rustup target add x86_64-pc-windows-gnu`, mingw-w64 installieren und `cargo build --release --target x86_64-pc-windows-gnu`.

### FreeBSD (und andere BSDs)

Nativ auf dem Zielsystem bauen:

```sh
pkg install rust          # oder rustup
cargo build --release --target x86_64-unknown-freebsd
./target/x86_64-unknown-freebsd/release/grabsec --version
```

`--target` ist hier Pflicht: `.cargo/config.toml` setzt `+crt-static` für dieses Ziel, und ohne `--target` würde Cargo auch die Proc-Macros (z. B. `clap_derive`) statisch bauen wollen, was nicht geht.

OpenBSD, NetBSD und DragonFly kompilieren mit der BSD-Plattformschicht, haben aber eingeschränkte Prozess- und Socket-Sicht (`ps`, `sockstat`); siehe Roadmap.

### Tests und Lint

```sh
cargo test --workspace                     # Unit- und End-to-End-Tests
cargo clippy --workspace --all-targets     # muss warnungsfrei sein
cargo check --target x86_64-pc-windows-gnu # Windows-Code typprüfen (ohne Linker)
cargo check --target x86_64-unknown-freebsd
```

Rootkit-Simulation (Userland, Technik von libprocesshider): `tests/simulation/` enthält eine kleine `readdir`-Hook-Bibliothek und ein Szenario, das sie über `/etc/ld.so.preload` systemweit aktiviert und prüft, dass GrabSEC den vor `ps` versteckten Prozess (LNX-RK-002), den Preload-Eintrag (PERS-002) und eine `LD_PRELOAD`-Umgebung (LNX-RK-010) meldet. Ein Kontrolllauf vorher muss sauber sein. Das Szenario läuft nur in einem Wegwerf-Container und verweigert sonst den Start:

```sh
cargo build --release --target x86_64-unknown-linux-musl
tests/simulation/run-in-docker.sh target/x86_64-unknown-linux-musl/release/grabsec
```

Laufzeit-Simulation: `tests/simulation/runtime-scenario.sh` startet einen harmlosen Bot-Ersatz (`sim_bot.c`), dessen Binary danach gelöscht wird und der Verbindungsversuche an 192.0.2.0/24 (TEST-NET-1, nie geroutet) auf Port 23 offen hält. GrabSEC muss MAL-HASH-001 über `/proc/<pid>/exe`, PROC-001, NET-006 und NET-004 (Versuch zu einer IOC-Adresse) melden. Gleiche Voraussetzungen wie die Kernel-Simulation.

Kernel-Simulation (eBPF und ftrace): `tests/simulation/ebpf-scenario.sh` lädt ein nie angehängtes eBPF-Programm, das `bpf_probe_write_user` aufruft, und setzt einen kprobe auf `getdents64`. GrabSEC muss LNX-BPF-001 mit dem ladenden Prozess und LNX-RK-013 melden. Beides wird am Ende wieder entfernt. Das Skript braucht root auf einer Wegwerf-VM (in der CI der Runner) und startet nur mit `GRABSEC_SIM_DISPOSABLE=yes`.

## Nutzung

```sh
grabsec modules                 # verfügbare Module auf diesem System
sudo grabsec scan               # Standard-Scan, Konsolenausgabe
```

Typische Aufrufe:

```sh
# Maschinenlesbar, inklusive Info-Funden (Inventar aller Autostarts/Listener)
sudo grabsec scan --format json --min-severity info --output report.json

# Eigene Signaturen und IOC-Listen ergänzen
sudo grabsec scan --rules ./my-rules/ --hashes ./malwarebazaar_sha256.txt --ioc-ips ./c2-ips.txt

# Nur ausgewählte Module, zusätzliche Pfade
sudo grabsec scan -m yara-scan,hash-scan -p /var/www -p /opt

# Teure Prüfungen: kompletter PID-Bereich, YARA über Prozessspeicher
sudo grabsec scan --deep

# Einstellungen aus einer Konfigurationsdatei (siehe unten)
sudo grabsec scan --config /etc/grabsec/grabsec.toml

# Geprüfte Fehlalarme ausblenden (Unterdrückungsliste, siehe unten)
sudo grabsec scan --suppress /etc/grabsec/suppress.toml

# Integrität: Baseline auf sauberem System erzeugen und extern aufbewahren …
sudo grabsec baseline create --out /mnt/usb/host1-baseline.json
# … später vergleichen
sudo grabsec scan -m integrity-baseline --baseline /mnt/usb/host1-baseline.json

# Werkzeuge
grabsec hash /tmp/suspicious.bin
grabsec rules ./my-rules/      # Regeln validieren (zeigt nicht unterstützte Features)
```

Wichtige Optionen von `grabsec scan`:

| Option | Bedeutung |
|---|---|
| `-m, --modules a,b` / `-x, --exclude a,b` | Module auswählen oder ausschließen |
| `-p, --path P` | Pfade für Signatur-Scans (Standard: plattformspezifische Hotspots wie Temp-Verzeichnisse, Autostart-Ordner, `/usr/local/bin` …) |
| `--rules`, `--hashes`, `--ioc-ips` | eigene YARA-Regeln, Hash-Listen und IP-IOCs (Datei oder Verzeichnis, mehrfach angebbar) |
| `--no-builtin` | eingebettete Standardregeln und -hashes nicht laden |
| `--deep` | teure Prüfungen einschalten |
| `--max-file-size 32M`, `--max-depth 8` | Grenzen für Dateiscans |
| `-f, --format text\|json`, `-o, --output FILE` | Ausgabeformat und Zieldatei |
| `--min-severity low` | Funde darunter ausblenden (gezählt als `suppressed`) |
| `--suppress FILE` | Unterdrückungsliste für geprüfte Fehlalarme (TOML, mehrfach angebbar) |
| `--config FILE` / `--no-config` | Konfigurationsdatei laden bzw. die Standarddatei ignorieren |
| `-j, --jobs N` | Worker-Threads für Module und Dateiscans (Standard: CPU-Kerne, höchstens 4; `-j 1` = sequenziell) |
| `--low-priority` | eigene CPU- und I/O-Priorität senken (Linux: nice 10 und I/O-Klasse idle; FreeBSD: nice 10; Windows: Hintergrundmodus) |
| `--time-budget 10m` | Zeitbudget für den ganzen Scan, siehe unten |
| `--fail-on high` | Exit-Code 1, wenn ein Fund mindestens diesen Schweregrad hat |

**Exit-Codes:** `0` keine Funde ≥ `--fail-on` · `1` Funde ≥ `--fail-on` · `2` Bedien- oder Laufzeitfehler · `3` ein Modul ist fehlgeschlagen. Damit eignet sich GrabSEC für Cron, CI und Ansible.

### Beispielausgabe (gekürzt, illustrativer Fund)

```
GrabSEC 0.4.0 — host web01 (linux x86_64, Debian GNU/Linux 13 (trixie), Linux 6.12.0)
Started 2026-12-14T17:05:12Z · 2741 ms · running as root (elevated)

Modules
  completed hash-scan              static      0 findings      97 inspected      3 ms
  completed linux-rootkit          dynamic     1 findings   68074 inspected    120 ms
  …
Findings (3)

CRITICAL [dynamic] rootkit     LNX-RK-006  Listening port 31337 hidden from /proc/net
    where : tcp 0.0.0.0:31337
    why   : The kernel reports this listening socket via netlink (sock_diag), but it is missing from
            /proc/net/{tcp,udp}{,6} (checked twice). Rootkits hide backdoor ports by hooking …
    inode : 4711023
    next  : Capture traffic on that port from another host; treat the system as compromised.
```

### JSON-Schema (v1)

```json
{
  "tool": "grabsec", "version": "0.4.0", "schema_version": 1,
  "started_at": "2026-12-14T17:05:12Z", "duration_ms": 2741,
  "host": { "hostname": "web01", "os_family": "linux", "os": "linux", "arch": "x86_64", "kernel": "…" },
  "privileges": { "level": "elevated", "user": "root", "detail": null },
  "config_file": "/etc/grabsec/grabsec.toml",
  "signatures": { "hashes": 4053, "yara_rules": 8, "ioc_ips": 7227 },
  "modules": [ { "id": "linux-rootkit", "category": "rootkit", "analysis": "dynamic",
                 "status": { "state": "partial", "detail": "…" },
                 "duration_ms": 120, "findings": 1, "inspected": 68074 } ],
  "findings": [ { "rule_id": "LNX-RK-006", "module": "linux-rootkit", "severity": "critical",
                  "analysis": "dynamic", "category": "rootkit", "title": "…", "reason": "…",
                  "location": "tcp 0.0.0.0:31337", "evidence": { "inode": "4711023" },
                  "recommendation": "…" } ],
  "summary": { "total": 1, "by_severity": { "critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0 },
               "by_analysis": { "dynamic": 1 }, "highest": "critical", "suppressed": 12,
               "suppressed_by_list": 2 },
  "suppressions": [ { "source": "suppress.toml#1", "rule": "SUID-003", "location": "/usr/lib/*/chrome-sandbox",
                      "reason": "…", "state": "active", "matched": 2 } ]
}
```

`signatures` nennt die geladenen Signaturdaten (eingebaut plus übergebene Dateien). `config_file` fehlt ohne Konfigurationsdatei, `suppressions` ohne Unterdrückungsliste. `state` ist `active` oder `expired`.

`status.state` ist einer von `completed`, `partial` (lief, aber mit eingeschränkter Sicht; `detail` nennt den Grund), `skipped` oder `failed`.

### Last und Laufzeit

GrabSEC führt unabhängige Module parallel aus und verteilt Hash- und YARA-Scans auf mehrere Threads. Die Ergebnisse sind dieselben wie bei `-j 1`. Auf einem 5-Kern-System mit rund 21 000 Dateien in `/usr/lib` sank die Laufzeit von 6,7 s (`-j 1`) auf 2,8 s (`-j 4`).

Auf ausgelasteten Produktionssystemen helfen `--low-priority` und `--time-budget`:

- **Ablauf:** Schnelle Prüfungen (Rootkit-Cross-Views, Persistenz, Prozesse, Netzwerk, Härtung) starten immer zuerst. Teure Dateisystem-Durchläufe (Hash-/YARA-Scan, SUID-Suche, Paket-Integrität, Baseline) laufen danach.
- **Wenn das Budget abläuft:** Module, die noch nicht begonnen haben, werden mit Begründung übersprungen. Datei- und Speicherscans brechen ab und melden, wie weit sie gekommen sind (Status `partial`). Andere laufende Module werden nicht unterbrochen, sie sind kurz.
- **Ergebnis:** Ein Scan mit Budget kann also unvollständig sein, das steht dann aber im Report.

### Konfigurationsdatei

Alle Optionen von `grabsec scan` lassen sich in einer TOML-Datei festlegen, praktisch für Cron und Ansible. GrabSEC lädt sie automatisch vom Standardort, falls vorhanden:

| Plattform | Standardort |
|---|---|
| Linux | `/etc/grabsec/grabsec.toml` |
| FreeBSD und andere BSDs | `/usr/local/etc/grabsec/grabsec.toml` |
| Windows | `%ProgramData%\GrabSEC\grabsec.toml` |

Eine andere Datei gibst du mit `--config FILE` an; `--no-config` ignoriert die Standarddatei. Ein vollständiges Beispiel liegt in [`rules/grabsec.example.toml`](rules/grabsec.example.toml):

```toml
[scan]
paths = ["/srv/www", "/opt"]
exclude = ["linux-pkg-integrity"]
max-file-size = "64M"
fail-on = "medium"
low-priority = true
time-budget = "30m"
suppress = ["suppress.toml"]     # relativ zur Konfigurationsdatei

[[suppress]]                     # Allowlist direkt in der Datei
rule = "SSH-003"
reason = "Passwort-Login vom Hoster vorgeschrieben"
```

- Die Schlüssel heißen wie die CLI-Optionen. Unbekannte Schlüssel sind ein Fehler.
- Die Kommandozeile hat Vorrang. Datenlisten (`rules`, `hashes`, `ioc-ips`, `suppress`) werden zusammengeführt; `modules`, `exclude` und `paths` ersetzt die Kommandozeile.
- Der Report nennt die benutzte Datei (`config_file` im JSON). Auf Unix warnt GrabSEC, wenn sie für Gruppe oder andere schreibbar ist.

### Unterdrückungslisten

Mit `--suppress FILE` blendet GrabSEC Funde aus, die du geprüft und als harmlos eingestuft hast. Ein Beispiel mit allen Feldern liegt in [`rules/suppress.example.toml`](rules/suppress.example.toml):

```toml
[[suppress]]
rule     = "SUID-003"                    # Regel-ID oder Präfix wie "SUID-*"
location = "/usr/lib/*/chrome-sandbox"   # optional, Glob: * beliebig, ? ein Zeichen
module   = "suid"                        # optional
reason   = "Chromium-Sandbox, Paket der Distribution"   # Pflicht
expires  = 2027-06-30                    # optional, danach gilt der Eintrag nicht mehr
```

Weil ein Sicherheitswerkzeug nichts heimlich verschwinden lassen darf, gelten strenge Regeln:

- Jeder Eintrag braucht eine Begründung. `rule = "*"` und zu kurze Präfixe werden abgelehnt.
- Unbekannte Schlüssel sind ein Fehler (Exit-Code 2). So macht ein Tippfehler wie `loction` aus einem engen Eintrag keinen pauschalen.
- **Critical-Funde** werden nur von Einträgen mit `location` ausgeblendet.
- Der Report listet jeden Eintrag mit der Zahl der ausgeblendeten Funde (`suppressions` im JSON, `summary.suppressed_by_list`). Ungenutzte und abgelaufene Einträge erzeugen Warnungen.
- Der Exit-Code berücksichtigt nur die verbleibenden Funde.

Schütze die Datei wie eine Konfiguration mit Root-Rechten: Wer sie schreiben kann, kann Funde ausblenden. Der Report zeigt allerdings immer, *dass* und *wie viele* Funde ausgeblendet wurden.

### Rechte

GrabSEC erkennt beim Start, ob es als root bzw. als erhöhter Administrator läuft, und richtet sich danach:

- **Ohne Rechte** liefert es Teilergebnisse. Betroffene Module werden als `partial` markiert und nennen, was fehlte, etwa „memory maps of 24 processes not readable“. Zusätzlich erscheint der Info-Fund `GS-SCAN-001`. Module mit `PrivilegeNeed::Required` werden übersprungen.
- **Mit Rechten** sieht es alle Prozesse, ihren Speicher, die Socket-Zuordnung, `/etc/shadow`, `sudoers` und geschützte Registry-Schlüssel.

### Signaturen und Datenformate

- **Hash-Listen:** eine Zeile pro Hash (MD5, SHA-1 oder SHA-256, der Typ wird an der Länge erkannt), optional `;Name`. Andere CSV-Dateien funktionieren, solange der Hash die erste Hex-Spalte ist.
- **abuse.ch-Exporte** werden an ihrer Kopfzeile erkannt und spaltengenau gelesen:
  - MalwareBazaar (`--hashes`): SHA-256 mit Malware-Familie und Dateityp als Name, z. B. „Mirai (MalwareBazaar, elf)“.
  - ThreatFox (`--hashes` und `--ioc-ips`): Hash-IOCs als Hashes, `ip:port`-IOCs als IOC-Adressen mit Familie, Port und Confidence in der Begründung von NET-004. Domains und URLs werden übersprungen, GrabSEC wertet keine DNS-Namen aus.

  ```sh
  # Exporte von bazaar.abuse.ch/export/ und threatfox.abuse.ch/export/ laden (ZIP vorher entpacken)
  grabsec scan --hashes bazaar-recent.csv --hashes threatfox-recent.csv --ioc-ips threatfox-recent.csv
  ```

- **Gelabelte Tabellen** (Forschungsdatensätze, z. B. `sha256,category,binary_label,…`) werden an der Kopfzeile erkannt: Hash-Spalte (`sha256`, `md5`, `hash`, …), Label-Spalte (`binary_label`, `label`, `classification`, `type`, …) und Namensspalte (`malware_family`, `family`, `category`, …). Zeilen mit Label `goodware`, `benign`, `clean`, `0` usw. und Zeilen ohne Label werden **nicht** übernommen; nur so taugt ein gemischter Datensatz als Hash-Liste. Weitere Spalten (Feature-Vektoren) werden ignoriert. Datensätze ohne Hashes (rein statistische Features) bringen nichts und liefern die Warnung „no hashes found“.

  Die Zeile `Data` im Report (JSON: `signatures`) zeigt, wie viele Hashes, Regeln und IOC-Adressen geladen wurden. Bei ThreatFox-IPs auf die Confidence achten: geteilte Hosting- und CDN-Adressen können zu Fehlalarmen führen. Die Nutzungsbedingungen von abuse.ch gelten für die Daten.
- **YARA:** GrabSEC enthält eine eigene Pure-Rust-Engine für eine dokumentierte Teilmenge: Text-, Hex- und Regex-Strings, die Modifier `nocase`/`wide`/`ascii`/`fullword`, Wildcards, Jumps und Alternativen in Hex-Strings, Bedingungen mit `and`/`or`/`not`, `N of`, `#`, `@`, `at`, `in`, `filesize`, `uint8/16/32(be)` und Verweise auf andere Regeln. **YARA-Module** (`pe.`, `dotnet.`, `hash.` …), `for`-Schleifen, Arithmetik, `wide`-Regexe sowie die Modifier `base64`/`xor` werden nicht unterstützt. Regeln mit solchen Merkmalen überspringt GrabSEC **einzeln** (auch Regeln, die auf sie verweisen), der Rest einer Datei wird geladen. `grabsec rules <datei>` zeigt, wie viele Regeln geladen und aus welchen Gründen welche übersprungen wurden.
- **Fremde Regelsammlungen:** [YARA-Forge](https://github.com/YARAHQ/yara-forge) lässt sich direkt mit `--rules` laden. Mit dem Paket „core“ (Release 20261213) lädt GrabSEC 4 629 von 5 089 Regeln (91 %), mit „extended“ 8 497 von 10 868. Die meisten übersprungenen Regeln in „extended“ sind Zertifikats-Sperrlisten, die das `pe`-Modul brauchen. Ein Vorfilter (Aho-Corasick über feste Teilstücke aller Strings) sucht jede Datei nur einmal ab: „core“ lädt in unter einer Sekunde und prüft `/usr/bin` (746 Dateien, 218 MB) in etwa 7 s mit `-j 4`, ohne Fehlalarm. Die Lizenzen der Sammlungen gelten; GrabSEC bettet sie nicht ein.
- **IOC-IPs:** eine IP pro Zeile, optional `;Beschreibung`.

## Ehrlich über Grenzen

**Was GrabSEC zuverlässig erkennt:**

- Dateien, deren Hash in den geladenen Listen steht (exakte Treffer).
- Inhalte, auf die die geladenen YARA-Regeln passen.
- Konfigurationsschwächen, die sich direkt aus Dateien, sysctl oder der Registry lesen lassen.
- Abweichungen gegenüber einer **extern aufbewahrten** Baseline.
- Rootkits, die nur **eine** Sicht manipulieren: Ein LKM, das `getdents` hookt, aber nicht die PID-Auflösung, oder das `/proc/net/tcp` filtert, aber nicht netlink. Auch Userland-Rootkits per `LD_PRELOAD`, die dem statischen Binary nichts anhaben können.

**Was GrabSEC nicht oder nur eingeschränkt erkennt:**

- **Kernel-Rootkits, die alle Sichten konsistent fälschen.** Wer Syscall-Tabelle, PID-Lookup, sysfs und netlink gleichzeitig manipuliert, ist aus dem Userspace grundsätzlich nicht sicher nachweisbar. Hypervisor- und Firmware-Implantate ebenso. eBPF-Rootkits erkennt `linux-ebpf` an ihren Helpern und Hooks, aber nur solange sie nicht auch die Prüfungen selbst fälschen. Dafür braucht es Offline-Forensik: von vertrauenswürdigem Medium booten, RAM-Abbild mit Volatility auswerten.
- **Die Integrität der Syscall-Tabelle** lässt sich aus dem Userspace nicht prüfen.
- **Unbekannte Malware.** Ohne passende Signatur bleiben nur Heuristiken. Die Erkennung hängt direkt davon ab, wie **aktuell die Hash-Listen und Regeln** sind; eingebaut ist nur der EICAR-Testeintrag plus einige breite Heuristik-Regeln.
- **Paket-Prüfsummen und lokale Baselines** liegen auf derselben Platte. Ein Angreifer mit root kann sie mitfälschen. Baselines deshalb extern aufbewahren.
- **Windows:** Prozess-Kommandozeilen werden noch nicht gelesen (PEB), geplante Aufgaben nur aus dem XML-Speicher, WMI-Subscriptions noch gar nicht. Die CI testet und scannt auf echten Windows- und FreeBSD-Systemen (GitHub-Runner bzw. VM). Das sind aber frische Systeme ohne echte Infektionen; Rootkit-Simulationen stehen noch aus (siehe Roadmap).
- **Fehlalarme** sind bei Heuristiken unvermeidbar. Typische Fälle: RWX-Speicher bei JIT-Runtimes, gelöschte Binaries nach Paket-Updates, ungewöhnliche, aber legitime SUID-Programme von Drittanbietern, Ports aus der Liste „verdächtiger Ports“, out-of-tree-Kernelmodule wie NVIDIA, VirtualBox oder ZFS. Jeder Fund nennt deshalb in `reason` auch die bekannten harmlosen Ursachen.
- **Race Conditions:** Cross-View-Prüfungen wiederholen jeden Kandidaten, bevor sie ihn melden. Ein Prozess, der genau zwischen zwei Schnappschüssen startet, kann trotzdem einmalig auftauchen. Ein zweiter Scan bestätigt oder entkräftet den Fund.

**GrabSEC ändert nie etwas.** Es löscht nichts, verschiebt nichts in Quarantäne, beendet keine Prozesse und schreibt keine Konfiguration. Die einzigen Schreibzugriffe sind die Ausgabedateien, die du mit `--output` oder `baseline create --out` angibst.

## Erweitern

Neues Prüfmodul:

1. `CheckModule` implementieren (`id`, `description`, `category`, `analysis`, `run`; optional `privilege_need`, `os_families`, `is_deep`). Portable Module gehören nach `crates/grabsec-checks/src/common/`, OS-spezifische nach `linux/`, `windows/` oder `bsd/`.
2. In `crates/grabsec-checks/src/registry.rs` registrieren.
3. Tests für die reine Logik schreiben, zum Beispiel einen Parser oder eine Bewertungsfunktion.

Der Kern (`grabsec-core`) muss dafür nicht angefasst werden. Neue Datenquellen für **alle** Plattformen kommen in den `Platform`-Trait; OS-spezifische Primitive bleiben im jeweiligen `grabsec-platform`-Modul.

Neue Regelsätze brauchen keine Code-Änderung: `--rules`, `--hashes` und `--ioc-ips` verwenden. Standardregeln für alle Nutzer gehören nach `rules/`; sie werden beim Build eingebettet.

## Lizenz

GrabSEC steht unter der **MIT-Lizenz**, siehe [LICENSE](LICENSE).

Gründe: MIT ist kurz, gut verständlich und mit nahezu allen anderen Lizenzen kompatibel, auch mit GPLv2 und GPLv3. Das Tool darf deshalb frei in kommerzielle IR-, SOC- und Forensik-Werkzeuge eingebunden werden. Das senkt die Hürde für Nutzung, Beiträge und Integration, und davon lebt ein Werkzeug, das aktuelle Regeln und Fehlalarm-Rückmeldungen braucht. Beiträge werden ebenfalls unter MIT lizenziert.

## Mitwirken

Beiträge sind willkommen, per [Issue](https://github.com/GrabDEV-NET/GrabSEC/issues) oder [Pull Request](https://github.com/GrabDEV-NET/GrabSEC/pulls), besonders Regeln, Fehlalarm-Meldungen und neue Plattformmodule. Details stehen in [CONTRIBUTING.md](CONTRIBUTING.md), Sicherheitslücken bitte gemäß [SECURITY.md](SECURITY.md) melden.
