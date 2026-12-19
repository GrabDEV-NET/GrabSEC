# Roadmap

Stand: v0.4.0. Die Reihenfolge der Phasen spiegelt das Verhältnis von Nutzen zu Aufwand wider.

## v0.1 – MVP (erledigt)

- Workspace mit klarer Schichtung: Kern, Signaturen, Plattform, Prüfmodule, CLI
- statische Analyse: Hash-Listen, YARA-Subset-Engine, Persistenz, Baseline-Integrität, dpkg-Integrität, Härtung (SSH, SUID/Caps, Konten, sysctl, Windows-Registry, rc.conf)
- dynamische Analyse: Prozesse, Netzwerk, Linux-Rootkit-Cross-Views (PID, ps, Module, netlink), Linux-/Windows-Speicherforensik, Windows-DKOM-Erkennung, FreeBSD-Cross-View
- Konsole und JSON, Schweregrade, Exit-Codes, Rechteerkennung mit Teilergebnissen
- statische Binaries (musl, `+crt-static`)

## v0.2 – Robustheit und Verifikation

- [x] **Laufzeittests auf echten Windows- und FreeBSD-Systemen** in der CI (Windows-Runner, FreeBSD-VM) statt nur Typprüfung (v0.1.1)
- [ ] Testkorpus mit Rootkit-Simulationen in Wegwerf-VMs als Integrationstests: Userland (libprocesshider-Technik), eBPF/ftrace und ein harmloser Bot-Ersatz (gelöschtes Binary, Scannen) laufen in der CI (v0.4.0); Kernel-Rootkits (Diamorphine, Reptile) offen
- [x] Unterdrückungsliste (`--suppress FILE`: rule + location/module, Begründung, Ablaufdatum) für bekannte Fehlalarme
- [x] Konfigurationsdatei (`grabsec.toml`) für Pfade, Schwellen und Allowlists
- [x] parallele Ausführung unabhängiger Module (`std::thread::scope`) und parallele Dateiscans
- [x] Ressourcengrenzen: CPU-Nice/IO-Priorität, globales Zeitbudget

## v0.3 – Breitere Abdeckung

- [x] Windows: Authenticode- und Katalogsignaturen (WinVerifyTrust, offline) für laufende Binaries und Autostart-Ziele
- [ ] **RPM-Integrität** (rpmdb, sqlite) für RHEL/Fedora/SUSE; `apk` für Alpine
- [ ] Windows: Prozess-Kommandozeilen (PEB), WMI-Event-Subscriptions, geplante Aufgaben über die COM-API, Treiberliste vs. geladene Module
- [x] Linux: eBPF-Programme (`bpftool`-Äquivalent über `bpf(2)`, Helper-Analyse, versteckte Programme), `/proc/kallsyms`-Plausibilität, ftrace-Hooks
- [ ] Linux: eBPF-Maps, Kernel-Lockdown- und Secure-Boot-Status, aktives nftables-Regelwerk über netlink
- [ ] FreeBSD: native Socketliste über `sysctl net.inet.*.pcblist`, `kldstat`-Cross-View, `freebsd-update IDS`-Integration
- [ ] OpenBSD/NetBSD: `kinfo_proc`-Varianten, pledge/unveil-Status
- [ ] macOS als eigene Plattform: launchd-Plists, TCC, SIP-Status, Codesignatur
- [ ] Container-Bewusstsein: Erkennung von Namespaces und Prüfung von Container-Images (Overlay-Layer)

## v0.4 – Signaturen und Intelligence

- [x] Threat-Feeds: abuse.ch-Exporte (MalwareBazaar, ThreatFox) und gelabelte Forschungsdatensätze als Hash-/IOC-Listen, Goodware-Zeilen werden übersprungen (v0.4.0)
- [x] Fremde YARA-Sammlungen (YARA-Forge) regelweise laden, Aho-Corasick-Vorfilter, Schwere aus dem Regel-Score (v0.4.0)
- [x] Laufzeit: Hash-/YARA-Prüfung gelöschter und memfd-Binaries laufender Prozesse, Erkennung von Scan-Verhalten (NET-006) (v0.4.0)
- [ ] optionales **`yara-x`-Backend** (Feature-Flag) für vollen YARA-Sprachumfang inkl. `pe`/`elf`-Module
- [ ] Aktualisierung von Signaturquellen (`grabsec update`) mit Signaturprüfung der Feeds (minisign), weiterhin optional und abschaltbar (offline-first)
- [ ] Sigma-ähnliche Regeln für Persistenz- und Prozessmuster statt fest einkompilierter Regex-Liste
- [ ] Fuzzy-Hashes (TLSH/ssdeep) für Varianten bekannter Samples

## v0.5 – Betrieb und Integration

- [ ] Ausgabeformate SARIF, OCSF und JUnit sowie Syslog/CEF-Export
- [ ] Diff zweier Reports (neue/verschwundene Funde) für regelmäßige Läufe
- [ ] Forensik-Artefaktsicherung **als explizite Option** (Kopie verdächtiger Dateien und Speicherbereiche in ein Evidence-Verzeichnis mit Hashliste), weiterhin ohne Änderungen am System
- [ ] signierte Release-Binaries und reproduzierbare Builds, SBOM (CycloneDX)
- [ ] Fuzzing der Parser (cargo-fuzz) und der YARA-Engine

## Bewusst nicht geplant

- automatische Bereinigung, Quarantäne oder Prozessbeendigung (GrabSEC bleibt read-only)
- Kernel-Treiber oder Agenten mit Kernel-Rechten (würden die Angriffsfläche vergrößern und das statische Single-Binary-Modell aufgeben)
