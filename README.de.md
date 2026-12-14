# Cryptographic Key Analyzer — Deutsch

**Lokale Analyse und Visualisierung kryptografischer Schlüssel, Zertifikate, VPN-Dateien und eingebetteter Secrets.**

![Cryptographic Key Analyzer mit aktiver Binärvisualisierung, Bitmatrix und Byte-Heatmap auf synthetischen Testdaten](docs/assets/app-overview.png)

> Das Projekt ist als MIT-lizenziertes Open-Source-Projekt auf GitHub veröffentlicht. Binär-Releases sind nicht signiert.

## Funktionen

Die Windows-Desktopanwendung erkennt Inhalte anhand des Formats, ordnet importierte Bestandteile nach Typ ein und stellt interaktive Bitmatrizen, Byte-Heatmaps, Histogramme, FFT, Autokorrelation, Hamming- und Korrelationsmatrizen bereit. Sensible Ansichten bleiben maskiert, bis sie ausdrücklich aktiviert werden.

Sie prüft RSA-Parameter, erkennt gleiche RSA-Moduli und gemeinsame Faktoren, validiert ECC-Punkte und Schlüsselpaar-Konsistenz, untersucht X25519-Punkte und zeigt Zertifikatsdaten und CSR-Signaturen. VPN-Konfigurationen, SSH-Listen, KeyStores und strukturierte Anwendungsdateien werden inventarisiert. Batch-Audits vergleichen importierte Objekte.

Unterstützt werden PEM, DER, PKCS#8, PKCS#12, X.509, CSR, PKCS#7/CMS, OpenSSH, WireGuard, Teile von OpenVPN und strongSwan, ZeroTier Typ 0, ausgewählte Tailscale-State-Daten, PPK v2/v3, Teile von OpenPGP, JKS/JCEKS, unverschlüsseltes RSA-PVK, .NET SNK, JWK/JWKS, JWT/JWE, OTP-URIs, Kubernetes Secrets, ENV, JSON, YAML, TOML, INI, HEX, Base64 und Binärdaten.

### Formatabdeckung

Unbekannte, verschlüsselte oder unvollständig unterstützte Inhalte werden als `unclassified`, `encrypted`, `unsupported` oder `INCONCLUSIVE` markiert. OpenVPN `tls-crypt-v2`, verschlüsselte PVK-Dateien, Teile von OpenPGP und versionsabhängige Tailscale-State-Dateien sind nicht vollständig analysierbar. CMS-/JWT-Signaturen, Zertifikatsketten, Widerruf, OpenPGP-Web-of-Trust und Serverakzeptanz werden nicht geprüft.

## Installation

Unter Windows Python 3.12 installieren, Repository herunterladen und `start.bat` ausführen. Beim ersten Start werden Abhängigkeiten installiert; dafür wird Internet benötigt. Alternativ erstellt `powershell -ExecutionPolicy Bypass -File .\build.ps1` den PyInstaller-Ordner. Die EXE muss mit dem gesamten Anwendungsverzeichnis ausgeliefert werden.

Mehrere Dateien importieren oder hineinziehen, Ergebnisse auswählen, Parameter im Feld **Source** einzeln betrachten. Ein JSON-Export enthält keine Rohbytes oder privaten Parameter; Dateinamen und Zertifikatsidentitäten können dennoch vertraulich sein. Synthetische Beispiele erzeugt `python generate_samples.py`; deren Passwort lautet `test-only`.

## Datenschutz und Grenzen

Die Anwendung selbst nutzt kein Netzwerk, keine Telemetrie, Cloud, Zwischenablage, automatische Speicherung oder temporäre Schlüsseldateien. Externe Dateireferenzen werden nur nach separater Freigabe je Datei eingelesen. UNC- und verlinkte Pfade sind gesperrt.

Python und Bibliotheken können unveränderliche Kopien erzeugen. Überschreiben veränderbarer Puffer garantiert keine Speicherlöschung auf Windows; Auslagerungsdatei und Crash-Dumps bleiben möglich. Windows-Dateiberechtigungen werden nicht geprüft.

Statistische Entropie, Runs, Chi-Quadrat und Diagramme beschreiben Stichproben. Sie beweisen keine kryptografische Sicherheit. Kodierte Schlüsselparameter sind keine IID-Zufallsquelle. Es gibt keinen Zufallssicherheits-Score.

Siehe [englische README](README.md), [SECURITY.md](SECURITY.md) und [CONTRIBUTING.md](CONTRIBUTING.md). Das Projekt ist unter MIT lizenziert; siehe [LICENSE](LICENSE).

