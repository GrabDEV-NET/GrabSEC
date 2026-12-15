# Sicherheitsrichtlinie

## Schwachstellen melden

Bitte melde Sicherheitslücken in GrabSEC **nicht** über öffentliche Issues, sondern vertraulich über [GitHub Security Advisories](https://github.com/GrabDEV-NET/GrabSEC/security/advisories/new) an die Maintainer. Hilfreich sind:

- betroffene Version und Plattform,
- eine Beschreibung und, falls möglich, ein minimaler Reproduktionsfall,
- die Einschätzung der Auswirkung.

Wir bestätigen den Eingang innerhalb weniger Werktage und koordinieren die Veröffentlichung eines Fixes mit dir.

## Was als Schwachstelle gilt

- jede Möglichkeit, GrabSEC zu **schreibenden** oder **zerstörerischen** Aktionen zu bringen,
- Speicher- oder Absturzfehler beim Parsen untergeordneter Daten (Dateien, Regeln, Kernel-Ausgaben),
- Codeausführung über präparierte Regeln, Hash-Listen oder gescannte Dateien,
- Ausgaben, die Geheimnisse preisgeben (z. B. Passwörter aus der Registry im Report).

Nicht erkannte Malware oder Fehlalarme sind **keine** Sicherheitslücken. Bitte als normales Issue melden.
