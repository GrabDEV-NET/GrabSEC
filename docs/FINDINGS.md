# Regelkatalog

Stabile `rule_id`s für Unterdrückungslisten, SIEM-Regeln und Dokumentation. Die Schweregrade sind Standardwerte; einige Regeln stufen je nach Kontext hoch oder herunter, der Report enthält immer den tatsächlichen Wert.

| ID | Modul | Typ | Schweregrad | Bedeutung |
|---|---|---|---|---|
| GS-SCAN-001 | engine | dyn | info | Scan ohne erhöhte Rechte, Ergebnisse unvollständig |
| MAL-HASH-001 | hash-scan, processes, persistence | stat | critical | Hash in Bedrohungsliste |
| MAL-YARA-001 | yara-scan | stat | Regel-meta (`severity`, sonst `score`: ≥100 critical, ≥80 high, ≥60 medium, ≥40 low) | YARA-Treffer in Datei |
| MAL-YARA-002 | processes | stat | Regel-meta | YARA-Treffer im Binary eines laufenden Prozesses (unter Linux auch gelöschte und memfd-Binaries, gelesen über `/proc/<pid>/exe`) |
| MAL-YARA-003 | persistence | stat | Regel-meta | YARA-Treffer im Ziel eines Autostart-Eintrags |
| PROC-001 | processes | dyn | medium/high | Binary eines laufenden Prozesses gelöscht |
| PROC-002 | processes | dyn | high | Prozess läuft aus memfd (fileless) |
| PROC-003 | processes | dyn | low/medium/high | Ausführung aus Temp-Ort (high; medium bei gültiger Signatur) oder ProgramData (low; entfällt bei gültiger Signatur) |
| PROC-004 | processes | dyn | high | Userspace-Prozess als Kernel-Thread getarnt (Linux) |
| PROC-005 | processes | dyn | high | Windows-Systemprozessname aus falschem Pfad / Typosquatting |
| PROC-006 | processes | dyn | Muster | verdächtige Kommandozeile |
| NET-000 | network | dyn | info | TCP-Listener auf allen Interfaces (Inventar) |
| NET-001 | network | dyn | medium | Listener auf verdächtigem Port |
| NET-002 | network | dyn | medium | ausgehende Verbindung zu verdächtigem Port |
| NET-003 | network | dyn | high | Listener eines Binaries aus Temp-Verzeichnis |
| NET-004 | network | dyn | high | Verbindung oder unbeantworteter Verbindungsversuch (SYN-SENT) zu IOC-Adresse |
| NET-006 | network | dyn | medium/high | ein Prozess versucht gleichzeitig ≥ 10 Hosts zu erreichen (Scannen wie Würmer/Botnets); high bei ≥ 30 Hosts oder überwiegend Verbreitungs-Ports (22, 23, 2323, 445, …) |
| NET-005 | network | dyn | low/medium | Raw-/Packet-Socket eines unbekannten Prozesses |
| PERS-000 | persistence | stat | info | Autostart-Eintrag (Inventar) |
| PERS-001 | persistence | stat | Muster | verdächtiger Autostart-Befehl |
| PERS-002 | persistence | stat | high | Bibliothek in `/etc/ld.so.preload` |
| PERS-003 | persistence | stat | low | SSH-Key in `authorized_keys2` |
| PERS-004 | persistence | stat | low | Autostart verweist auf fehlende Datei |
| PERS-005 | persistence | stat | low/medium | Autostart-Ziel (PE) ohne Code-Signatur, medium in benutzerbeschreibbarem Verzeichnis (Windows) |
| SIG-001 | processes, persistence | stat | high | Code-Signatur passt nicht zum Inhalt: Datei nach dem Signieren verändert (Windows) |
| SIG-002 | processes, persistence | stat | medium/high | Signatur nicht vertrauenswürdig; high bei widerrufenem oder explizit misstrautem Zertifikat (Windows) |
| INT-001 | integrity-baseline | stat | high | Inhalt geändert |
| INT-002 | integrity-baseline | stat | medium/high | Rechte geändert (high bei neuem SUID/SGID) |
| INT-003 | integrity-baseline | stat | medium | Besitzer geändert |
| INT-004 | integrity-baseline | stat | medium | neue Datei |
| INT-005 | integrity-baseline | stat | low | Datei entfernt/unlesbar |
| PKG-001 | linux-pkg-integrity | stat | high | Datei weicht von dpkg-Prüfsumme ab |
| LNX-RK-001 | linux-rootkit | dyn | critical | PID per Direktzugriff erreichbar, aber nicht gelistet |
| LNX-RK-002 | linux-rootkit | dyn | high | Prozess fehlt in `ps` des Systems |
| LNX-RK-003 | linux-rootkit | dyn | critical | Kernel-Modul in sysfs, aber nicht in `/proc/modules` |
| LNX-RK-004 | linux-rootkit | dyn | medium | Kernel-Modul ohne sysfs-Eintrag |
| LNX-RK-005 | linux-rootkit | dyn | medium | Kernel durch out-of-tree-/unsignierte Module getaintet |
| LNX-RK-006 | linux-rootkit | dyn | critical | Listener per netlink sichtbar, nicht in `/proc/net` |
| LNX-RK-007 | linux-rootkit | stat | high | bekanntes Rootkit-Artefakt vorhanden |
| LNX-RK-008 | linux-rootkit | stat | critical | Datei existiert, fehlt aber im Verzeichnislisting |
| LNX-RK-009 | linux-rootkit | stat | medium | reguläre Datei in `/dev` |
| LNX-RK-010 | linux-rootkit | dyn | medium | `LD_PRELOAD` in Prozessumgebung |
| LNX-RK-011 | linux-rootkit | dyn | critical | Modul hat Symbole in `/proc/kallsyms`, fehlt aber in `/proc/modules` |
| LNX-RK-012 | linux-rootkit | dyn | high/critical | Symbolname öffentlicher Rootkits in einem Modul (critical bei bekanntem Rootkit-Modulnamen) |
| LNX-RK-013 | linux-rootkit | dyn | medium/high | ftrace-Hook auf Syscall/Funktion, die Rootkits zum Verstecken nutzen (high, wenn ein Modul den Callback stellt) |
| LNX-BPF-000 | linux-ebpf | dyn | info | geladenes eBPF-Programm (Inventar mit Typ, Lader-UID, haltenden Prozessen) |
| LNX-BPF-001 | linux-ebpf | dyn | high | eBPF-Programm ruft `bpf_probe_write_user` auf |
| LNX-BPF-002 | linux-ebpf | dyn | medium | eBPF-Programm ruft `bpf_override_return` auf |
| LNX-BPF-003 | linux-ebpf | dyn | low | eBPF-Programm sendet Signale (`bpf_send_signal`) |
| LNX-BPF-004 | linux-ebpf | dyn | high | eBPF-Programm in Benutzung, aber vor der `bpf(2)`-Aufzählung versteckt |
| LNX-BPF-005 | linux-ebpf | dyn | low | Tracing- (kprobe, tracepoint, fentry, LSM) oder Paketpfad-Programm (XDP, TC) geladen |
| MEM-001 | linux-memory | dyn | high | ausführbarer memfd-Bereich |
| MEM-002 | linux-memory | dyn | low/high | ausführbares Mapping einer gelöschten Datei |
| MEM-003 | linux-memory | dyn | high | ausführbares Mapping aus Temp-Verzeichnis |
| MEM-004 | linux-memory | dyn | Regel-meta | YARA-Treffer im Prozessspeicher (`--deep`) |
| MEM-005 | linux-memory | dyn | info/medium | anonymer RWX-Speicher |
| LNX-HARD-001 | linux-hardening | stat | low/medium | schwacher sysctl-Wert |
| LNX-HARD-002 | linux-hardening | stat | medium | keine Host-Firewall-Konfiguration |
| LNX-HARD-003 | linux-hardening | stat | high | weltbeschreibbares PATH-Verzeichnis |
| LNX-HARD-004 | linux-hardening | stat | high | weltbeschreibbare Datei in `/etc` |
| SSH-001…009 | ssh-config | stat | low–high | Root-Login, leere Passwörter, Passwort-Auth, PermitUserEnvironment, ungewöhnliche Key-Dateien, AuthorizedKeysCommand, schwache Ciphers/KEX, Protokoll 1 |
| SUID-000 | suid | stat | info | bekanntes SUID/SGID-Programm (Inventar) |
| SUID-001 | suid | stat | high | SUID/SGID in Temp/Home |
| SUID-002 | suid | stat | high | SUID-root auf Shell-fähigem Programm (GTFOBins) |
| SUID-003 | suid | stat | low/medium | unbekanntes SUID/SGID-Programm |
| CAP-001 | suid | stat | medium/high | gefährliche File Capabilities |
| ACC-001…007 | accounts | stat | low–critical | weitere UID 0, leeres Passwortfeld, doppelte UID, shadow lesbar, passwd beschreibbar, leerer Hash, NOPASSWD ALL |
| WIN-RK-001 | windows-rootkit | dyn | critical/medium | PID per OpenProcess vorhanden, nicht im Snapshot (medium, wenn nur „Zugriff verweigert“) |
| WIN-MEM-001 | windows-memory | dyn | low/medium | private RWX-Speicherregionen |
| WIN-HARD-001…015 | windows-hardening | stat | info–high | Firewall-Profil aus, UAC aus, UAC ohne Prompt, WDigest, LSA-PPL, SMBv1 Server/Client, RDP, RDP ohne NLA, AutoLogon mit Passwort, AutoLogon, Defender per Policy aus, Echtzeitschutz aus, Defender-Ausnahmen, LLMNR |
| BSD-RK-001 | bsd-rootkit | dyn | critical | PID per sysctl erreichbar, nicht in Prozessliste |
| BSD-RK-002 | bsd-rootkit | dyn | high | Prozess fehlt in `ps` |
| BSD-HARD-001…005 | bsd-hardening | stat/dyn | info–medium | securelevel < 1, kein Paketfilter, sendmail, inetd/telnetd, `/tmp` nicht geleert |
