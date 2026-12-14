# Mitwirken an GrabSEC

Danke für dein Interesse! GrabSEC lebt von Regeln, Fehlalarm-Meldungen und Plattformwissen.

## Grundprinzipien (nicht verhandelbar)

1. **Read-only.** Kein Modul darf etwas löschen, verschieben, beenden, in Quarantäne verschieben oder konfigurieren. Externe Werkzeuge (z. B. `ps`, `sockstat`) dürfen nur lesend und mit absolutem Pfad aufgerufen werden.
2. **Jeder Fund erklärt sich selbst.** `reason` beschreibt, *warum* etwas auffällig ist, und nennt bekannte harmlose Ursachen. Wo sinnvoll, schlägt `recommendation` einen nächsten Schritt vor.
3. **Ehrliche Schweregrade.** `critical` ist für nahezu sichere Kompromittierung reserviert, z. B. einen exakten Hash-Treffer oder einen doppelt bestätigten versteckten Prozess. Heuristiken landen in der Regel bei `low` oder `medium`.
4. **Teilergebnisse statt Abbruch.** Fehlende Rechte oder nicht lesbare Daten werden über `ModuleOutput::limit()` gemeldet und brechen den Scan nicht ab.
5. **Statisch linkbar bleiben.** Keine C-Abhängigkeiten ohne vorherige Diskussion im Issue.

## Entwicklungsumgebung

```sh
rustup component add clippy rustfmt
rustup target add x86_64-unknown-linux-musl x86_64-pc-windows-gnu x86_64-unknown-freebsd
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
# OS-übergreifend typprüfen:
cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
cargo clippy --workspace --all-targets --target x86_64-unknown-freebsd -- -D warnings
```

## Wo gehört was hin?

| Änderung | Ort |
|---|---|
| neue Datenquelle für alle OS | `Platform`-Trait in `grabsec-core/src/platform.rs` und alle Implementierungen in `grabsec-platform` |
| OS-spezifisches Primitiv (netlink, Registry, sysctl …) | `grabsec-platform/src/<os>/` |
| Parser für ein Datenformat | `grabsec-platform/src/parsers*.rs` (cfg-unabhängig, damit auf jedem CI-Host getestet) |
| portables Prüfmodul | `grabsec-checks/src/common/` |
| OS-spezifisches Prüfmodul | `grabsec-checks/src/{linux,windows,bsd,unix}/` |
| Modul registrieren | `grabsec-checks/src/registry.rs` |
| Standard-Regeln, Hash-Listen, IOCs | `rules/` (werden beim Build eingebettet) |

## Neues Prüfmodul: Checkliste

- [ ] `id` in kebab-case, eindeutig (ein Test in `registry.rs` prüft das)
- [ ] neue `rule_id`s nach Schema `BEREICH-NNN`, eingetragen in `docs/FINDINGS.md`
- [ ] `analysis` pro Fund korrekt (`Static` = Daten im Ruhezustand, `Dynamic` = Laufzeitzustand)
- [ ] `privilege_need` und `os_families` gesetzt
- [ ] reine Logik (Parser, Bewertung) als freie Funktion mit Unit-Tests
- [ ] `unsafe` nur mit `// SAFETY:`-Kommentar (`unsafe_op_in_unsafe_fn` ist auf `deny` gesetzt)
- [ ] Fehlalarm-Quellen im `reason` dokumentiert

## Regeln beitragen

- YARA-Regeln müssen mit der eingebauten Engine kompilieren: `grabsec rules rules/yara/`.
- Jede Regel braucht `meta: description` und `severity`.
- Bitte keine vollständigen Malware-Samples oder den kompletten EICAR-String committen. Testdaten werden in Tests zur Laufzeit zusammengesetzt (siehe `crates/grabsec-cli/tests/cli.rs`).

## Fehlalarme melden

Bitte ein Issue mit `rule_id`, dem `reason`, dem betroffenen Objekt (Paketname, Pfad), dem OS bzw. der Distribution samt Version und, falls möglich, dem JSON-Fund (`--format json`) anlegen. Fehlalarm-Fixes sind genauso wertvoll wie neue Erkennungen.

## Commits und Pull Requests

- kleine, fokussierte PRs; CI (Tests, Clippy, fmt für alle drei OS-Familien) muss grün sein
- aussagekräftige Commit-Messages im Imperativ („Add netlink cross-view for UDP“)
- Beiträge werden unter der **MIT-Lizenz** lizenziert (siehe README)
