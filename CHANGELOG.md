# Changelog

Format nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionierung nach [SemVer](https://semver.org/lang/de/).

## [0.4.0] – 2026-12-19

### Neu
- Windows: Signaturprüfung mit `WinVerifyTrust`, erst eingebettete Authenticode-Signatur, dann Systemkataloge. Strikt offline (keine Sperrlisten- oder URL-Abfragen). Neue Regeln SIG-001 (Signatur passt nicht zum Inhalt), SIG-002 (Zertifikat nicht vertrauenswürdig, high bei widerrufen) und PERS-005 (unsigniertes Autostart-Ziel). Prozessfunde enthalten die Signatur als Evidenz.
- abuse.ch-Feeds: MalwareBazaar- und ThreatFox-CSV-Exporte werden an der Kopfzeile erkannt und mit echtem CSV-Parser gelesen (Dateinamen mit Kommas, Familie als Fundname). ThreatFox-`ip:port`-IOCs funktionieren mit `--ioc-ips`, inklusive Familie, Port und Confidence in der Begründung.
- Hash-Listen: gelabelte CSV-Tabellen mit Kopfzeile (Forschungsdatensätze) werden erkannt. Nur als bösartig gelabelte Zeilen werden übernommen, Goodware/benign/unlabelled werden übersprungen; Familie oder Kategorie wird Fundname. Breite Feature-Tabellen werden nur bis zur letzten benötigten Spalte gelesen (1,3 GB in ~1 s).
- Report: neues Feld `signatures` (Konsole: Zeile `Data`) mit der Zahl geladener Hashes, YARA-Regeln und IOC-Adressen.
- Linux: neues Modul `linux-ebpf` (braucht root). Inventar aller geladenen eBPF-Programme über `bpf(2)` mit Typ, Lader-UID und haltenden Prozessen; Helper-Analyse der übersetzten Instruktionen über `/proc/kallsyms` (LNX-BPF-001 `bpf_probe_write_user`, -002 `bpf_override_return`, -003 `bpf_send_signal`); Tracing- und Paketpfad-Programme (LNX-BPF-005); Cross-View gegen `/proc/*/fdinfo` und BPF-Links für versteckte Programme (LNX-BPF-004).
- Linux: `linux-rootkit` nutzt `/proc/kallsyms` als dritte Sicht auf Kernel-Module (LNX-RK-011), erkennt Symbolnamen öffentlicher Rootkits (LNX-RK-012) und ftrace-Hooks auf Funktionen wie `getdents64`, `kill` oder `tcp4_seq_show` (LNX-RK-013).
- YARA: Regeldateien werden regelweise geladen. Regeln mit nicht unterstützten Merkmalen (Module, `for`, Arithmetik …) und Regeln, die auf sie verweisen, werden einzeln übersprungen statt die ganze Datei zu verwerfen; `import`-Zeilen werden ignoriert. Damit lassen sich Sammlungen wie YARA-Forge laden (core: 4 629 von 5 089 Regeln). `grabsec rules` zeigt geladene und übersprungene Regeln mit Gründen.
- YARA: Die Schwere eines Treffers kommt aus dem Meta-Feld `severity` der Regel oder, wenn es fehlt, aus `score` (0–100, signature-base/YARA-Forge): ab 100 critical, ab 80 high, ab 60 medium, ab 40 low, darunter info. Ohne beides bleibt es high. Funde nennen Autor, Referenz und Score der Regel (`rule_author`, `rule_reference`, `rule_score`).
- YARA: Vorfilter mit Aho-Corasick über feste Teilstücke aller Strings, Regexe werden erst bei Bedarf kompiliert. Mit YARA-Forge core sinkt die Scanzeit für `/usr/bin` von 128 s auf etwa 7 s, das Laden von 3,6 s auf unter 1 s; die Treffer sind identisch (Äquivalenztest gegen die Suche ohne Vorfilter).
- Prozesse: Programmdateien laufender Prozesse, die gelöscht wurden oder nur im Speicher liegen (memfd), werden unter Linux über `/proc/<pid>/exe` gehasht und mit YARA geprüft. Typisch für Mirai und andere Bots, die sich nach dem Start löschen. Forks eines Binaries werden nur einmal gelesen.
- Netzwerk: neue Regel NET-006 für Prozesse, die gleichzeitig viele Hosts zu erreichen versuchen (Scannen wie Würmer und IoT-Botnets). NET-004 meldet auch unbeantwortete Verbindungsversuche zu IOC-Adressen; auf abgeschotteten Hosts kommt C2-Verkehr nie über SYN-SENT hinaus.
- CI-Simulation für Laufzeit-Erkennung (`tests/simulation/runtime-scenario.sh`).
- CI-Simulation für eBPF und ftrace (`tests/simulation/ebpf-scenario.sh`).
- Integrationstest mit Userland-Rootkit-Simulation (`tests/simulation/`, Technik von libprocesshider) in einem Wegwerf-Container; läuft in der CI als Job `simulate-linux`.

### Behoben
- Dateiscans: GrabSEC prüft seine eigenen Daten nicht mehr. Dateien und Ordner aus `--hashes`, `--rules`, `--ioc-ips`, `--suppress`, `--baseline` und `--output` sowie frühere GrabSEC-JSON-Reports werden übersprungen. Threat-Feeds und Reports zitieren Malware-Strings und lösten YARA-Fehlalarme aus.
- Dateiscans: überlappende `--path`-Angaben (z. B. `/home` und `/home/user/samples`) wurden doppelt gescannt und jeder Fund doppelt gemeldet. Verschachtelte und doppelte Wurzeln werden jetzt zusammengefasst.
- Hash-Listen: CSV-Dateien mit Kopfzeile und Label-Spalte wurden zeilenweise als „bösartig“ übernommen, auch Goodware-Zeilen (kritischer Fehlalarm „Known malicious file: Goodware …“). Threat-Namen aus Klartextzeilen werden auf 120 Zeichen gekürzt.

### Geändert
- PROC-003: Prozesse mit gültiger Signatur in ProgramData werden nicht mehr gemeldet; aus Temp-Verzeichnissen gestartete signierte Prozesse sind medium statt high.

## [0.3.0] – 2026-12-16

### Neu
- Konfigurationsdatei `grabsec.toml` mit allen Optionen von `grabsec scan` und `[[suppress]]`-Einträgen als Allowlist. Wird vom Plattform-Standardort geladen (`/etc/grabsec/`, `/usr/local/etc/grabsec/`, `%ProgramData%\GrabSEC\`) oder mit `--config FILE`; `--no-config` schaltet das ab. Die Kommandozeile hat Vorrang. Relative Pfade gelten relativ zur Datei, unbekannte Schlüssel sind ein Fehler. Auf Unix gibt es eine Warnung, wenn die Datei für Gruppe oder andere schreibbar ist. Beispiel: `rules/grabsec.example.toml`.
- JSON-Report: neues Feld `config_file` (nur additiv).
- Parallele Ausführung: Module laufen auf mehreren Threads (`-j/--jobs`, Standard: CPU-Kerne, höchstens 4), Hash- und YARA-Scans verteilen die Dateien auf Worker. Gleiche Ergebnisse wie sequenziell; auf einem Testsystem 2,4-mal schneller.
- `--low-priority`: senkt die eigene CPU- und I/O-Priorität (Linux: nice 10 und I/O-Klasse idle, FreeBSD: nice 10, Windows: Hintergrundmodus).
- `--time-budget DAUER`: Zeitbudget für den Scan. Schnelle Prüfungen laufen zuerst, teure Dateisystem-Durchläufe zuletzt; nicht gestartete Module werden übersprungen, Datei- und Speicherscans brechen ab. Beides steht im Report.
- Konfigurationsschlüssel `jobs`, `low-priority`, `time-budget`.

### Behoben
- FreeBSD: Die `ps`-Cross-View (`BSD-RK-002`) schließt jetzt Hilfsprozesse von GrabSEC selbst aus, die bei paralleler Ausführung entstehen können.

## [0.2.0] – 2026-12-16

### Neu
- Unterdrückungslisten für geprüfte Fehlalarme: `grabsec scan --suppress FILE` (TOML, mehrfach angebbar). Einträge brauchen `rule` und `reason`, optional `location` (Glob), `module` und `expires`. Pauschale Einträge, unbekannte Schlüssel und Critical-Unterdrückung ohne `location` werden abgelehnt. Der Report zeigt jeden Eintrag mit der Zahl ausgeblendeter Funde; ungenutzte und abgelaufene Einträge erzeugen Warnungen. Beispiel: `rules/suppress.example.toml`.
- JSON-Report: neue Felder `summary.suppressed_by_list` und `suppressions` (nur additiv, `schema_version` bleibt 1).

## [0.1.2] – 2026-12-16

### Behoben
- GrabSEC erkannte sich selbst als Malware (`MAL-YARA-001`: Reverse Shell, PHP-Webshell, Kryptominer, UPX), sobald das Binary in einem gescannten Ordner lag, z. B. in `/tmp` oder `Downloads`. Ursache: Die eingebauten YARA-Regeln standen im Klartext im Binary. Sie werden jetzt beim Build maskiert eingebettet und erst zur Laufzeit entschlüsselt. Ein Test scannt das gebaute Binary mit sich selbst.

## [0.1.1] – 2026-12-15

Erste Version mit fertigen Binaries. Zum ersten Mal echt auf Windows und FreeBSD getestet (CI).

### Behoben
- FreeBSD: Build mit `+crt-static` scheiterte an Proc-Macros; Builds laufen jetzt immer mit `--target`.
- FreeBSD: Fehlalarm „Process 0 hidden from ps“ (`BSD-RK-002`); PID 0 ist der Kernel.
- FreeBSD: SUID/SGID-Programme des Basissystems galten als unbekannt (`SUID-003`).
- Windows: `WmiPrvSE.exe` in `System32\wbem` wurde als Masquerading gemeldet (`PROC-005`).
- Windows: Defender und andere Programme in `ProgramData` wurden als „Ausführung aus Temp“ (High) gemeldet (`PROC-003`). OS-Komponenten werden jetzt ignoriert, andere `ProgramData`-Pfade sind nur noch Low.
- Windows: RWX-Speicher in .NET-Diensten; JIT-Laufzeiten werden jetzt an geladenen DLLs erkannt (`WIN-MEM-001`).
- Windows: Autostart-Pfade mit Leerzeichen ohne Anführungszeichen und mit angehängtem Komma wurden falsch zerlegt, vorhandene Dateien galten als fehlend (`PERS-004`).
- Tests: End-to-End-Test setzte das Linux-Modul `linux-pkg-integrity` auf allen Plattformen voraus.

### Geändert
- Erkennungs-Strings der Mimikatz-Regel sind maskiert, damit Virenscanner weder die Regeldatei noch das Binary selbst melden.
- Release-Workflow: Binaries für Linux, Windows und FreeBSD mit SHA-256-Prüfsummen bei jedem `v*`-Tag.

## [0.1.0] – 2026-12-14

Erste Version (MVP): Workspace mit Kern, Signaturen, Plattformschicht, Prüfmodulen und CLI; statische und dynamische Analyse für Linux, Windows und BSD.

[0.4.0]: https://github.com/GrabDEV-NET/GrabSEC/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/GrabDEV-NET/GrabSEC/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/GrabDEV-NET/GrabSEC/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/GrabDEV-NET/GrabSEC/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/GrabDEV-NET/GrabSEC/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/GrabDEV-NET/GrabSEC/releases/tag/v0.1.0
