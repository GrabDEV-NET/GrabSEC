# Architektur

```
            ┌────────────────────────── grabsec (CLI) ──────────────────────────┐
            │ Argumente → ResourceOptions/ScanConfig → Engine → Report → Text/JSON │
            └──────────────┬───────────────────────────────┬────────────────────┘
                           │                               │
             ┌─────────────▼────────────┐     ┌────────────▼─────────────┐
             │      grabsec-checks      │     │     grabsec-platform     │
             │ registry::all_modules()  │     │  current() -> Box<dyn    │
             │ common/  (portabel)      │     │           Platform>      │
             │ unix/ linux/ windows/    │────▶│ linux/ windows/ bsd/     │
             │ bsd/   (cfg)             │ OS- │ unix/ fallback.rs (cfg)  │
             │ patterns, resources      │ Pri-│ parsers*.rs (portabel)   │
             └──────┬───────────┬───────┘ mi- └────────────┬─────────────┘
                    │           │          tive            │ implementiert
       ┌────────────▼───┐  ┌────▼───────────────────────────▼────┐
       │ grabsec-       │  │            grabsec-core             │
       │ signatures     │  │ Finding · CheckModule · Platform ·  │
       │ Hash-DB, YARA  │  │ Engine · Report · Output · fswalk   │
       └────────────────┘  └─────────────────────────────────────┘
```

## Schichten

1. **`grabsec-core`** hat keine OS-Abhängigkeiten und definiert die Verträge:
   - `Finding` mit `Severity`, `AnalysisKind` (statisch/dynamisch), `Category`, `reason` und `evidence`
   - `CheckModule`, die einzige Schnittstelle zwischen Engine und Prüfungen
   - `Platform`, die Abstraktion der Datenerhebung (Prozesse, Sockets, Persistenz, Pfade, Rechte). Rückgabewert ist `Collected<T>`, also möglicherweise *partielle* Daten samt Warnungen.
   - `Engine`: Auswahl (include/exclude/deep/OS), Rechteprüfung, parallele Ausführung, Zeitbudget und Isolation per `catch_unwind`, sodass ein abstürzendes Modul den Scan nicht beendet. Dazu kommt Zeitmessung.
2. **`grabsec-signatures`** stellt die statische Analyse unabhängig vom OS bereit: Streaming-Hashing, Hash-DB und YARA-Engine.
3. **`grabsec-platform`** enthält genau eine `Platform`-Implementierung pro Ziel, ausgewählt per `#[cfg(target_os)]`. OS-exklusive Primitive (netlink `sock_diag`, Registry, `sysctl kern.proc`, `VirtualQueryEx`) werden direkt exportiert, damit OS-spezifische Module Cross-Views bauen können. Reine Parser sind cfg-unabhängig und werden deshalb auf jedem CI-Host getestet.
4. **`grabsec-checks`** enthält die Module. Portable Module nutzen nur `Platform`, OS-spezifische Module werden per `cfg` registriert. `Resources` hält die eingebetteten und vom Benutzer geladenen Signaturen und IOCs; mehrere Module teilen sie sich über `Arc`.
5. **`grabsec-cli`** übernimmt Argumente, Fortschrittsanzeige, Ausgabe und Exit-Codes.

## Cross-View-Prinzip (Rootkit-Erkennung)

Ein Rootkit muss jede Sicht fälschen, über die sich ein Objekt beobachten lässt. GrabSEC vergleicht deshalb unabhängige Sichten und prüft jeden Kandidaten ein zweites Mal, um Race Conditions auszuschließen:

| Objekt | Sicht A | Sicht B | erkennt |
|---|---|---|---|
| Prozesse (Linux) | `readdir(/proc)` | `stat(/proc/<pid>)` für jede PID, Threads über `Tgid` gefiltert | getdents-/filldir-Hooks |
| Prozesse (Linux) | `/proc` des statischen Binaries | `ps` des Systems | LD_PRELOAD, trojanisiertes procps |
| Kernel-Module | `/proc/modules` | `/sys/module/*/initstate` | aus der Modulliste ausgehängte LKMs |
| Listener (Linux) | `/proc/net/tcp*`, `udp*` | netlink `sock_diag` | Hooks auf `tcp4_seq_show` |
| Dateien | `readdir(parent)` | `lstat(path)` bekannter Artefakte | Datei-Hiding |
| Prozesse (Windows) | ToolHelp-Snapshot | `OpenProcess` für alle PIDs (Schrittweite 4) | DKOM (ActiveProcessLinks) |
| Prozesse (FreeBSD) | `kern.proc.proc` | `kern.proc.pid.<n>` sowie `ps` | DKOM auf allproc, Userland-Hooks |

## Datenfluss eines Scans

1. Die CLI lädt die Konfigurationsdatei (`grabsec-cli/src/config.rs`) und führt sie mit den Kommandozeilenoptionen zusammen (Kommandozeile hat Vorrang). Danach lädt sie `Resources` (eingebettete Regeln aus `rules/` plus `--rules/--hashes/--ioc-ips`). Ladeprobleme gibt sie als Warnungen aus.
2. `ScanContext` bündelt Plattform, Konfiguration und Rechte.
3. Die Engine führt die ausgewählten Module auf `--jobs` Worker-Threads aus (`std::thread::scope`). Schnelle Module starten zuerst, Module mit `is_expensive()` zuletzt; der Report behält die Reihenfolge der Registry. Fortschritt läuft über einen Kanal zum Hauptthread. Ist das Zeitbudget (`ScanConfig::deadline`) erschöpft, startet kein Modul mehr. Hash- und YARA-Scans nutzen `filescan::scan_files`: Ein Walker füllt eine begrenzte Warteschlange, Worker prüfen die Dateien parallel.
4. Der `Report` sortiert die Funde nach Schweregrad und berechnet die Zusammenfassung. Danach wendet die CLI die Unterdrückungslisten an (`suppress.rs`, `--suppress`) und filtert zuletzt nach `--min-severity`; beide Schritte zählen, was sie ausblenden.
5. Renderer: `render_console` (ANSI-Farben nur auf einem TTY, `NO_COLOR` wird respektiert) oder `render_json`.
