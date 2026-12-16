# Changelog

Format nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionierung nach [SemVer](https://semver.org/lang/de/).

## [Unreleased]

### Neu
- Konfigurationsdatei `grabsec.toml` mit allen Optionen von `grabsec scan` und `[[suppress]]`-Einträgen als Allowlist. Wird vom Plattform-Standardort geladen (`/etc/grabsec/`, `/usr/local/etc/grabsec/`, `%ProgramData%\GrabSEC\`) oder mit `--config FILE`; `--no-config` schaltet das ab. Die Kommandozeile hat Vorrang. Relative Pfade gelten relativ zur Datei, unbekannte Schlüssel sind ein Fehler. Auf Unix gibt es eine Warnung, wenn die Datei für Gruppe oder andere schreibbar ist. Beispiel: `rules/grabsec.example.toml`.
- JSON-Report: neues Feld `config_file` (nur additiv).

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

[Unreleased]: https://github.com/GrabDEV-NET/GrabSEC/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/GrabDEV-NET/GrabSEC/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/GrabDEV-NET/GrabSEC/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/GrabDEV-NET/GrabSEC/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/GrabDEV-NET/GrabSEC/releases/tag/v0.1.0
