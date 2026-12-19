# Was ist MTA-STS (SMTP MTA Strict Transport Security)?
## Verbindliche Transportverschlüsselung für eine sichere E-Mail-Übertragung

In der sich ständig weiterentwickelnden Welt der E-Mail-Sicherheit bleibt die Transportverschlüsselung (STARTTLS) ein zentraler Baustein, um Nachrichten während der Übertragung zwischen Mailservern vor dem Mitlesen und Manipulieren zu schützen.
Eine anhaltende Herausforderung war jedoch bisher das sogenannte **STARTTLS-Downgrade**: Angreifer können im Netzwerk (z. B. über DNS-Spoofing oder Manipulation von SMTP-Kommandos) ein Downgrade auf eine unverschlüsselte Verbindung erzwingen oder Zustellungen auf unberechtigte Server umlenken.

**MTA-STS (SMTP MTA Strict Transport Security, RFC 8461)** bietet eine standardisierte und resiliente Lösung für dieses Problem und macht den E-Mail-Transport zwischen Domains deutlich widerstandsfähiger gegen Manipulationen.
In diesem Artikel untersuchen wir die Rolle von MTA-STS bei der E-Mail-Zustellung, seine Funktionsweise zwischen sendenden und empfangenden Mailservern, seine Vor- und Nachteile sowie warum es ein wichtiger Schritt hin zu einer vertrauenswürdigeren E-Mail-Infrastruktur ist.

## Was ist MTA-STS?

SMTP MTA Strict Transport Security (MTA-STS) ist ein RFC-8461-Standard, mit dem Domain-Inhaber festlegen können, dass eingehende E-Mails für ihre Domain ausschließlich über **TLS-verschlüsselte SMTP-Verbindungen** mit **gültigem, zur Domain passendem Zertifikat** zugestellt werden dürfen. Anstatt sich allein auf opportunistisches STARTTLS zu verlassen, macht MTA-STS die Transportverschlüsselung für unterstützende Mailserver verbindlich.

MTA-STS funktioniert durch die Kombination zweier Mechanismen: einem **DNS-TXT-Eintrag** (`_mta-sts.<domain>`) zur Policy-Versionierung und einer **HTTPS-Richtliniendatei** (`https://mta-sts.<domain>/.well-known/mta-sts.txt`), welche die erlaubten MX-Hosts und den Betriebsmodus (`enforce`, `testing` oder `none`) definiert. Sendende Mailserver prüfen diese Richtlinie und verweigern im `enforce`-Modus unverschlüsselte Verbindungen oder Zertifikatsfehler, was Downgrade- und MX-Hijacking-Angriffe effektiv erschwert.

## Wie MTA-STS mit Mailservern und DNS zusammenarbeitet

MTA-STS sichert den E-Mail-Transport in folgenden grundlegenden Schritten:

1. **Ein sendender Mailserver möchte eine E-Mail zustellen:** Der MTA des Absenders prüft für die Empfänger-Domain, ob ein `_mta-sts`-DNS-Eintrag und eine gültige MTA-STS-Policy vorliegen.

2. **Policy-Abfrage über DNS und HTTPS:** Der sendende Server ruft den TXT-Record unter `_mta-sts.<domain>` ab und lädt bei geänderter Policy-ID die Richtlinie über HTTPS (z. B. `https://mta-sts.schiller.engineer/.well-known/mta-sts.txt`) herunter.

3. **Validierung von MX-Records und TLS-Zertifikat:** Der sendende Server gleicht die angebotenen MX-Ziele mit der `mx`-Liste der MTA-STS-Policy ab, baut eine TLS-Verbindung auf und prüft das Serverzertifikat gegen die Ziel-Domain.

4. **Sichere Zustellung oder Fehlerbehandlung:** Stimmen Transport und Zertifikat überein, wird die E-Mail verschlüsselt zugestellt. Schlägt die Prüfung im Modus `enforce` fehl, wird die Zustellung abgebrochen – optional begleitet durch Berichte über **TLS-RPT (RFC 8460)**.

Viele moderne E-Mail-Anbieter und Mailserver-Plattformen unterstützen MTA-STS sowie TLS-RPT. Wenn eine Domain sauber konfiguriert ist, können unterstützende Absender die Transportrichtlinie automatisch erkennen und durchsetzen, ohne dass Endnutzer manuell eingreifen müssen.

## Vorteile der Nutzung von MTA-STS

MTA-STS bietet mehrere Vorteile, die den E-Mail-Transport im Alltag spürbar absichern:

1. **Schutz vor STARTTLS-Downgrade-Angriffen:** Durch die verpflichtende TLS-Prüfung (`enforce`) lassen sich erzwungene Klartext-Fallbacks zuverlässig verhindern.

2. **Schutz vor MX-Manipulation:** Da die erlaubten MX-Hosts in der signierten/HTTPS-geschützten Policy festgeschrieben sind, hilft MTA-STS dabei, unautorisierte MX-Umleitungen abzuwehren.

3. **Sanfter Einstieg über `testing`-Modus:** Der Modus `testing` erlaubt es, die Richtlinie im Echtbetrieb zu erproben und über TLS-RPT eventuelle Fehlkonfigurationen zu erkennen, bevor auf `enforce` geschaltet wird.

4. **Unabhängigkeit von UDP-Paketgrößen bei DNS:** Im Gegensatz zu rein DNS-basierten Ansätzen nutzt MTA-STS HTTPS für die eigentliche Policy-Datei und umgeht damit klassische DNS-Größenbeschränkungen.

5. **Bessere Transparenz durch TLS-RPT:** In Kombination mit SMTP TLS Reporting (RFC 8460) erhalten Domain-Betreiber strukturierte Berichte über erfolgreiche und fehlgeschlagene TLS-Verbindungen.

## Einschränkungen und Herausforderungen von MTA-STS

Trotz seiner Vorteile ist MTA-STS nicht ohne Nachteile:

1. **Erfordert Domain- und Webserver-Kontrolle:** Der Domain-Inhaber muss sowohl DNS-Einträge pflegen als auch einen TLS-gesicherten Webserver (z. B. unter `mta-sts.<domain>`) mit gültigem Zertifikat und `/.well-known/mta-sts.txt` bereitstellen.

2. **Kein Ersatz für Ende-zu-Ende-Verschlüsselung:** MTA-STS schützt den Transportweg zwischen Mailservern (Hop-to-Hop), nicht jedoch den Nachrichteninhalt auf dem Mailserver selbst oder vor Intermediären mit Zugriff auf den Server.

3. **Caching und Policy-TTL (`max_age`):** Änderungen an MX-Records oder der Policy greifen erst nach Ablauf der gecachten `max_age`-Zeit – zu lange Intervalle verzögern Änderungen, zu kurze erhöhen die Abfragelast.

4. **Nicht alle Mailserver erzwingen MTA-STS:** Zwar wächst die Unterstützung stetig, doch nicht jeder sendende MTA im Internet wertet MTA-STS-Richtlinien aus.

5. **Abhängigkeit von HTTPS und gültigen Zertifikaten:** Ein abgelaufenes TLS-Zertifikat oder ein nicht erreichbarer `.well-known/mta-sts.txt`-Endpunkt auf `mta-sts.<domain>` beeinträchtigt die Policy-Aktualisierung.

## Fazit: Ist MTA-STS ein wichtiger Baustein für sicheren E-Mail-Transport?

SMTP MTA Strict Transport Security ist ein praxisnaher und wirkungsvoller Standard, um die Transportverschlüsselung im E-Mail-Ökosystem von „best effort“ auf verbindliche Sicherheit zu heben. Durch die Kombination aus DNS-Signalisierung, HTTPS-Policy und optionalem TLS-RPT wird die Angriffsfläche für Downgrade- und Transportmanipulationen deutlich reduziert.

Für Organisationen und Domain-Inhaber, die eine robuste und nachvollziehbare E-Mail-Infrastruktur betreiben möchten, ist die Einrichtung von MTA-STS – idealerweise zusammen mit SPF, DKIM, DMARC und TLS-RPT – ein sinnvoller Schritt. Während Ende-zu-Ende-Verfahren wie OpenPGP (z. B. über WKD) die Inhalte schützen, sorgt MTA-STS dafür, dass schon der Transportweg zwischen den Servern konsequent abgesichert ist.
