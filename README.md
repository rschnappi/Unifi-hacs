# UniFi Controller Manager

Home-Assistant-Integration, die einen **UniFi Network Controller komplett** in Home Assistant bringt:
Netzwerke/VLANs, WLANs, zonenbasierte Firewall, VPN, Traffic-Regeln, Portweiterleitungen, DNS,
Geräte, Clients – plus das **System-Log** des Controllers, ein eingebautes **Fail2Ban** und **Länder-Blocking**.
Zugriff ausschließlich über den offiziellen **API-Key** von UniFi OS, keine Benutzer/Passwort-Anmeldung;
einzige Zusatz-Bibliothek ist `segno` (QR-Codes).

[![Open in HACS](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=rschnappi&repository=Unifi-hacs&category=integration)
[![Integration hinzufügen](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=unifi_controller)

Getestet mit UDM Pro SE, UniFi OS 5 / Network 10.6. Sollte mit allen UniFi-OS-Konsolen
(UDM, UCG, UDR, UX, Cloud Key Gen2+) ab Network 9 funktionieren.

## Was die Integration kann

| Bereich | In Home Assistant |
| --- | --- |
| Controller | Internet-Status, WAN-IP, Download/Upload, Latenz, Status je Subsystem (WAN/LAN/WLAN/WWW/VPN), Client-Zähler |
| Netzwerke / VLANs | Netz ein/aus, Internetzugang ein/aus, Clients pro Netz (VLAN, Subnetz, DHCP als Attribute) |
| VPN | WireGuard/OpenVPN-Server und -Clients ein/aus, Clients, **Serverschlüssel neu erzeugen** |
| Firewall | jede eigene Zonen-Policy als Schalter (Quell-/Zielzone, IPs, Ports als Attribute) |
| Traffic / QoS | Traffic-Regeln, Traffic-Routen, QoS-Regeln als Schalter |
| Sonstiges | Portweiterleitungen, statische Routen, DNS-Einträge, WLANs (inkl. Passwort neu erzeugen) |
| Geräte | Online, Status, Firmware-Update, CPU, Speicher, Temperatur, Clients, IP, LED, Neustart, PoE, Power-Cycle |
| Clients | sperren/entsperren, trennen, vergessen, Gast freigeben – optional als Schalter; Netz-Zuordnung und Sperre hängen an einem eigenen Gerät je Client, das HA per MAC mit dem echten Gerät (Shelly, Handy …) als *Verknüpftes Gerät* verbindet |
| Gerätegruppen | Client-Geräte auf der Integrationsseite unter eigenen Einträgen zusammenfassen („Gerätegruppe hinzufügen“): per Stichwort im Namen, einzeln gewählt oder „alle übrigen“; auf Wunsch auch Controller, Gateway, Access Points und Switches. Geräte einer Person oder eines Kindes stehen direkt dort (ab HA 2026.8) |
| Warnung je Gruppe | In der Gerätegruppe einstellbar: meldet, wenn ein Gerät länger als z. B. 48 h nicht da war, und wenn es zurück ist. Dazu `binary_sensor.netz_unifi_gruppe_<name>_uberfallig` mit den betroffenen Geräten. Geeignet auch für Batteriegeräte, die nur kurz aufwachen |
| Räume | Neue Client-Geräte bekommen den Raum des verknüpften Geräts (gleiche MAC) oder einen vorhandenen Raum, dessen Name im Gerätenamen steht. Handys und andere Geräte mit zufälliger MAC bleiben ohne Raum; eigene Änderungen bleiben erhalten |
| Logs | System-Log als Logbuch-Einträge, Tageszähler, letzte Sicherheitsmeldung, Events, optional Log-Datei |
| Fail2Ban | auffällige öffentliche IPs automatisch in eine UniFi-Adressgruppe → Firewall blockt (IPS-Treffer sofort, HA-Login-Fehlversuche mit Schwelle, Wiederholungstäter dauerhaft) |
| Länder-Blocking | nur erlaubte Länder + Ausnahmen (z. B. Claude) von außen, als Zonen-Policies |
| Diagnose | Traffic-Flows abfragen („warum wird X geblockt?“), Alarm bei neuem Gerät |
| VPN-Zugänge | WireGuard-Clients in HA anlegen/löschen – Konfiguration + QR-Code als Benachrichtigung |
| Kinder | Kinderprofile (anlegen/ändern/löschen) mit Zeitplan, Bonuszeit, längerer Sperre und Geräte-Zuordnung; App-Nutzung (je Dienst und je Gerät) und App-Sperren |
| Betrieb | Firmware-Updates (Update-Entitäten), Speedtest, WAN1/WAN2-Status, Port-Status, Temperaturen, Controller-Backup |
| Alles andere | generische Services zum Lesen/Ändern/Anlegen/Löschen jedes Config-Objekts + roher API-Zugriff |

Neue Objekte (Policy angelegt, VLAN dazu, neuer AP …) erscheinen automatisch, gelöschte werden unavailable.

## Installation

**HACS:** HACS → ⋮ → *Benutzerdefinierte Repositories* → `https://github.com/rschnappi/Unifi-hacs`,
Kategorie *Integration* → installieren → HA neu starten.
**Manuell:** `unifi_controller.zip` aus dem neuesten [Release](https://github.com/rschnappi/Unifi-hacs/releases/latest)
nach `/config/custom_components/unifi_controller/` entpacken, neu starten.

### API-Key erstellen

UniFi Network → *Einstellungen → Control Plane → Integrationen* → **API-Key erstellen**.
Der Key braucht Admin-Rechte auf der Site, sonst sind Firewall-, VPN- und Netzwerk-Änderungen nicht möglich.

### Einrichten

*Einstellungen → Geräte & Dienste → Integration hinzufügen → UniFi Controller Manager*

| Feld | Bedeutung |
| --- | --- |
| Host | IP oder Hostname der Konsole, z. B. `192.168.1.1` |
| Site | meist `default` |
| API-Key | direkt eintragen … |
| *oder* secrets.yaml-Eintrag | … oder nur den **Namen** eines Eintrags in `secrets.yaml` (z. B. `unifi_api_key`) – dann wird der Key bei jedem Start frisch gelesen und nie in HA gespeichert |
| SSL prüfen | aus lassen bei selbstsigniertem Zertifikat der Konsole |

Host, Site oder Key später ändern: Integration → ⋮ → **Neu konfigurieren** (leeres Key-Feld = bisherigen behalten).
Wird der Key abgelehnt, startet HA automatisch den Dialog *API-Key erneuern*.

### Optionen (*Konfigurieren*)

Drei Bereiche: **Allgemein & Schalter**, **Logs & Fail2Ban**, **Länder-Blocking**.

| Option (Allgemein) | Standard | |
| --- | --- | --- |
| Namenspräfix | `Netz` | ergibt Gerätenamen wie `Netz UniFi`, `Netz Access Point Küche` |
| Abfrageintervall Statistik/Logs | 30 s | Geräte, Clients, WAN, System-Log |
| Abfrageintervall Konfiguration | 120 s | Netze, Policies, WLANs … – nach jedem Schreibzugriff sofort |
| Schalter anlegen für | alle | welche Objektgruppen als Schalter erscheinen |
| Sperr-Schalter für benannte Clients | aus | ein Schalter pro Client mit Namen |
| Live-Werte für benannte Clients | aus | je Client *Online*, *Letzte Verbindung* (solange verbunden alle 15 min aktualisiert), *WLAN-Signal* (ab 3 dB Änderung) und *Verbunden mit* (Access Point/Switch-Port) am Client-Gerät |
| Datenverbrauch und letzte Ziele je Client | aus | *Datenverbrauch heute / 7 Tage / Monat / letzter Monat* (Attribute: die letzten 31 Tage bzw. 12 Monate, Down-/Upload), *Letztes Ziel* mit den letzten Zielen und bei *Letzte Verbindung* die laufende und die letzten Verbindungen mit Dauer, Access Point und übertragenen Daten (auch Verkehr im Heimnetz). Quelle der Verbrauchswerte ist die Traffic-Auswertung des Gateways: Verkehr innerhalb eines Netzes zählt nicht mit. Listen landen nicht in der Datenbank |
| Warnung bei ungewöhnlichem Datenverkehr | aus | meldet ein Gerät, das an einem Tag mehr als doppelt so viel überträgt wie an jedem der bis zu 31 letzten Tage – ab 500 MB Upload bzw. 10 GB Download, je Gerät und Richtung einmal am Tag. Braucht den Datenverbrauch je Client und mindestens 7 gespeicherte Tage |
| Wochenbericht | aus | Sonntag 18:00: Verbrauch mit den größten Verbrauchern, neue Geräte, Angriffe, Internet-Ausfälle, überfällige Geräte, Backup und Firmware-Updates. Sofort senden: `button.netz_unifi_wochenbericht_senden` |
| Benachrichtigung bei neuem Gerät | an | siehe *Diagnose* |
| Kindernetze | Zone „Kinder“ | App-Nutzung + App-Sperren |
| VPN-Endpunkt | WAN-IP | Hostname für neue VPN-Zugänge |

## Entities

Mit Präfix `Netz` (Beispiele aus einer echten Installation):

| Entity | Inhalt |
| --- | --- |
| `binary_sensor.netz_unifi_internet` | Internet erreichbar |
| `sensor.netz_unifi_wan_ip` / `_wan_download` / `_wan_upload` / `_wan_latenz` | WAN |
| `sensor.netz_unifi_status_wan` / `_lan` / `_wlan` / `_www` / `_vpn` | Health je Subsystem (`ok`/`warning`/`error`) |
| `sensor.netz_unifi_clients_online` / `_wlan` / `_lan` / `_gaste` | Client-Zähler |
| `switch.netz_unifi_netzwerk_<netz>` | Netz/VLAN aktiv (Default-Netz ausgenommen) |
| `switch.netz_unifi_netzwerk_<netz>_internet` | Internetzugang des Netzes |
| `sensor.netz_unifi_netzwerk_<netz>_clients` | Clients im Netz, VLAN/Subnetz/DHCP als Attribute |
| `switch.netz_unifi_vpn_<vpn>` / `sensor.netz_unifi_vpn_<vpn>_clients` | VPN |
| `button.netz_unifi_vpn_<vpn>_schlussel_neu_erzeugen` | neuen WireGuard-Serverschlüssel erzeugen |
| `switch.netz_unifi_fw_<policy>` | eigene Firewall-Policy (vordefinierte werden ausgeblendet; Entity bleibt bei Neuanlage gleichen Namens erhalten) |
| `switch.netz_unifi_traffic_regel_<name>` / `_traffic_route_<name>` / `_qos_<name>` | Traffic & QoS |
| `switch.netz_unifi_portweiterleitung_<name>` / `_route_<name>` / `_dns_<name>` | Portweiterleitung, Route, DNS |
| `switch.netz_unifi_wlan_<ssid>` | WLAN ein/aus |
| `button.netz_unifi_wlan_<ssid>_passwort_neu_erzeugen` | *(deaktiviert)* zufälliges WLAN-Passwort |
| `binary_sensor.netz_<gerät>_online`, `sensor.netz_<gerät>_status` | Gerät erreichbar / Detailstatus (verbunden, provisionierung, update …) |
| `sensor.netz_<gerät>_cpu` / `_speicher` / `_temperatur` / `_clients` / `_firmware` / `_ip` / `_gestartet` | Gerätewerte |
| `switch.netz_<gerät>_led`, `button.netz_<gerät>_neustart` | LED, Neustart |
| `switch.netz_<gerät>_port_<n>_poe`, `button.netz_<gerät>_port_<n>_power_cycle` | *(deaktiviert)* PoE je Port |
| `event.netz_unifi_regelanderung` | Firewall-Policy, Adressliste, Traffic-Regel/-Route, Portweiterleitung, Route, DNS, Netz oder WLAN angelegt/geändert/gelöscht (siehe unten) |
| `binary_sensor.netz_unifi_site_to_site_<tunnel>` / `_vpn_client_<name>` | Tunnel bzw. VPN-Client verbunden (Live-Status vom Gateway, Attribut `status`) |
| `image.netz_unifi_wlan_<ssid>_qr_code` | QR-Code zum Verbinden – nur Gast-WLANs aktiv, andere deaktiviert (enthält das Passwort), keiner für WPA-Enterprise |
| `sensor.netz_unifi_letzte_aktion` | Ergebnis der letzten Dashboard-Formular-Aktion (Attribute `formular`, `erfolgreich`, `zeit`) |

Logs, Fail2Ban, Länder-Blocking, Diagnose, VPN-Zugänge, Kinder und Betrieb: siehe unten.

### Sprachassistenten

Alle Schalter dieser Integration (Firewall, Netze, WLANs, VPN, Sperren, Kinder-Internet …) haben die Kategorie
*Konfiguration* und werden nicht für Assist, Google oder Alexa freigegeben – sonst könnte „schalte alles aus“ das Netz
lahmlegen. Beim Update auf 0.41 werden frühere Freigaben einmalig zurückgenommen. Wer einen Schalter doch per Sprache
bedienen will, gibt ihn danach unter *Einstellungen → Sprachassistenten → Verfügbar machen* frei.

### Benachrichtigungen selbst verteilen

Unter *Konfigurieren → Benachrichtigungen* gibt es je Kategorie eine Empfängerliste. Wer die Empfänger lieber im Dashboard
wählt, trägt dort ein eigenes **Skript** ein. Es wird für jede Meldung mit diesen Variablen aufgerufen:

| Variable | Inhalt |
| --- | --- |
| `kategorie` | `new_device`, `internet`, `security`, `updates`, `kids`, `presence`, `hotspot`, `offline`, `usage` oder `report` |
| `titel`, `nachricht` | Text |
| `tag` | gleicher Tag = neuere Meldung ersetzt die ältere |
| `daten` | alles für `data` der Handy-App, z. B. `actions` (Knöpfe), `priority`, `clickAction` |

`daten` muss unverändert an die Handy-App weitergehen, sonst fehlen die Knöpfe (Mehr Zeit, WLAN-Gäste). Fehlt das Skript
oder scheitert es, gelten die eingestellten Empfänger.

### Dashboard-Formulare

Was sonst nur per Dienst geht, lässt sich direkt im Dashboard bedienen. Jedes Formular hat (optional) eine Auswahl
„… laden“ (bestehenden Eintrag in die Felder holen oder „Neuer Eintrag“), Eingabefelder und Knöpfe. Das Ergebnis steht
in `sensor.netz_unifi_letzte_aktion`, Fehler meldet HA direkt.

| Formular | Felder | Knöpfe |
| --- | --- | --- |
| Gerät benennen | MAC, Name, Netz | speichern; die Liste steht in `sensor.netz_unifi_unbenannte_gerate` (Attribut `geraete`) |
| DNS | Domain, Typ (A/AAAA/CNAME/MX/TXT/Forward), Ziel | speichern (gleiche Domain + Typ = ändern), löschen |
| Portweiterleitung | Name, Port außen, Ziel-IP, Port innen, Protokoll, Quelle (`any`/IP/Netz) | speichern (gleicher Name = ändern), löschen |
| VPN-Zugang (WireGuard) | Name, Server | anlegen (Konfiguration + QR als Benachrichtigung), löschen |
| Fail2Ban | IP, Dauer (min, 0 = dauerhaft), Grund | IP sperren, IP entsperren |
| Gutschein | Name, Anzahl, Dauer (h), Geräte | erzeugen (Codes als Benachrichtigung), abgelaufene löschen |
| Firmware | Gerätetyp (Alle/Access Points/Switches/Gateway) | Plan anzeigen, Updates starten, abbrechen |

Netze (Subnetz/DHCP) und Site-to-Site bleiben bewusst in den Dialogen unter *Konfigurieren* bzw. *Site-to-Site*.

### Hotspot: Gast-Freigabe & Webhooks (Network 11.1.47+)

Der Hotspot kann Anmeldungen per Webhook melden und bei jedem Gast nachfragen, ob er online darf
(*External Authorization*). Einrichtung: *Konfigurieren → Hotspot* zeigt die Webhook-URL; diese in UniFi unter
Hotspot als Webhook-URL **und** als External-Authorization-URL eintragen, das dort angezeigte Secret (`whsec_…`)
in den Optionen hinterlegen. Ohne Secret bzw. mit ungültiger Signatur wird nie freigegeben.

| Modus | Verhalten bei `guest.verify` |
| --- | --- |
| Nachfragen | Benachrichtigung mit **Zulassen/Ablehnen** (Empfänger: *Benachrichtigungen → Hotspot-Gäste*), Knöpfe `button.netz_unifi_hotspot_gast_zulassen`/`_ablehnen`, Dienst `unifi_controller.hotspot_decide`; ohne Antwort innerhalb der Wartezeit (Standard 45 s, max. 55 s) gilt die Vorgabe |
| Immer zulassen / ablehnen | sofortige Antwort |

Vorgaben für Dauer, Download/Upload (kbit/s), Datenvolumen (MB) und – ab Network 11.1.50 – das VLAN fürs persönliche WLAN-Passwort gelten für jede Freigabe; der Dienst kann sie je Gast
überschreiben. Ereignisse: `event.netz_unifi_hotspot` (`guest_signed_in`, `personal_password` – ohne Passwort –,
`verify_request`, `approved`, `denied`, `access_ended`, `test`), Bus-Event `unifi_controller_hotspot`, Sensor
`sensor.netz_unifi_hotspot_wartende_gaste` (Anfragen als Attribut). Ab Network 11.1.58 zusätzlich Sensor
`sensor.netz_unifi_hotspot_gaste_aktiv` (aktive Gäste mit Zimmer, Verbrauch, Ablauf – ohne Passwörter) und die Dienste
`unifi_controller.hotspot_end_access` (Gast, MAC, Zimmer oder Gutschein) und `unifi_controller.hotspot_personal_password`
(neu ausstellen/entziehen; das Passwort gibt HA nie aus). Wiederholte Webhooks werden erkannt und verworfen. Im Dashboard gibt es dafür das Formular *Hotspot-Gäste*
(Gast laden → Zugang beenden, Passwort neu/entziehen; oder Zimmer eintragen → alle Gäste des Zimmers beenden).

### Regeländerungen

Bei jedem Konfigurationsabruf vergleicht die Integration den Stand mit dem vorherigen und meldet jede Änderung
– auch über HA selbst gemachte – als Ereignis `event.netz_unifi_regelanderung` (`added`/`modified`/`deleted`),
als Bus-Event `unifi_controller_rule_change` und im Logbuch. Attribute: `typ`, `name`, `id`, `aktiv`,
`geaenderte_felder` (nur Feldnamen, nie Werte; Passwort-Felder als „(geheim)“),
`zusammenfassung` (Klartext, z. B. „Firewall-Policy „Gäste“ ausgeschaltet“ – steht auch unter „Was ist passiert“). Vom System angelegte Regeln
zählen nicht. Der erste Abruf nach dem Start merkt sich nur den Stand; verschwinden alle Objekte eines Typs, wird
das erst beim zweiten Abruf geglaubt.

```yaml
triggers:
  - trigger: state
    entity_id: event.netz_unifi_regelanderung
    not_from: unavailable
    not_to: unavailable
```

Passwörter, Schlüssel, PSKs, Tokens und Zertifikate (`x_*`-Felder und alles mit key/psk/token/secret/password/certificate
im Namen) tauchen **nie** in Attributen, Diagnosen oder Service-Antworten auf – außer man fordert sie mit
`include_secrets: true` ausdrücklich an.

## Services

| Service | Zweck |
| --- | --- |
| `unifi_controller.get_objects` | alle Objekte einer Ressource lesen (optional `filter`, `refresh`) |
| `unifi_controller.update_object` | Felder eines Objekts ändern, Rest bleibt erhalten |
| `unifi_controller.set_enabled` | Objekt aktivieren/deaktivieren |
| `unifi_controller.create_object` / `delete_object` | anlegen / löschen. Neue Firewall-Regeln mit Einschränkung (Adresse, Port, Protokoll) kommen automatisch vor eine allgemeine Regel mit gegenteiliger Aktion, hinter der sie nicht wirken würden (`eingereiht_vor` in der Antwort) |
| `unifi_controller.get_logs` | System-Log abfragen (`hours`, `category`, `filter`) |
| `unifi_controller.ban_ip` / `unban_ip` / `get_bans` | Fail2Ban manuell |
| `unifi_controller.set_region_blocking` | Länder-Blocking setzen/ergänzen |
| `unifi_controller.get_flows` | Traffic-Flows abfragen („warum wird X geblockt?“) |
| `unifi_controller.create_vpn_client` / `delete_vpn_client` | WireGuard-Zugang mit QR-Code anlegen / löschen |
| `unifi_controller.set_app_block` | App in einem Netz sperren/freigeben |
| `unifi_controller.add_kid` / `assign_device` / `kid_bonus` / `kid_internet` | Kinderprofile (siehe unten) |
| `unifi_controller.run_speedtest` / `create_backup` | Speedtest starten / Controller-Backup nach `/config` |
| `unifi_controller.regenerate_vpn_key` | neuen WireGuard-Serverschlüssel in HA erzeugen und setzen |
| `unifi_controller.regenerate_wlan_password` | zufälliges WLAN-Passwort setzen |
| `unifi_controller.block_client` / `unblock_client` / `reconnect_client` / `forget_client` | Clients |
| `unifi_controller.authorize_guest` / `unauthorize_guest` | Hotspot-Gäste |
| `unifi_controller.restart_device` / `power_cycle_port` | Geräte |
| `unifi_controller.set_wlan` | WLAN ein/aus, Passwort setzen |
| `unifi_controller.refresh` | Konfiguration sofort neu laden |
| `unifi_controller.api_request` | roher API-Zugriff für alles, was nicht abgedeckt ist |

Ressourcen: `networks`, `wlans`, `firewall_policies`, `firewall_zones`, `firewall_groups`,
`trafficrules`, `trafficroutes`, `portforwards`, `routes`, `dns_records`, `port_profiles`,
`usergroups`, `qos_rules`, `settings`, `users`. Objekte werden per **Name** oder `_id` angesprochen.
Fehlgeschlagene Service-Aufrufe landen mit der vollständigen Controller-Antwort im HA-Log.

```yaml
# Kind sperren: Policy einschalten
action: unifi_controller.set_enabled
data: {resource: firewall_policies, object: Sperre Benjamin Internet, enabled: true}

# Internetzugang eines VLANs abdrehen
action: unifi_controller.update_object
data: {resource: networks, object: IoT, changes: {internet_access_enabled: false}}

# DNS-Eintrag anlegen
action: unifi_controller.create_object
data: {resource: dns_records, data: {key: nas.lan, record_type: A, value: 192.168.1.5, enabled: true}}

# IPS-Treffer der letzten 24 Stunden
action: unifi_controller.get_logs
data: {hours: 24, category: SECURITY, filter: intrusion}
response_variable: log

# alles andere – Pfade relativ zu /api/s/<site>/, v2/… für die v2-API, integration/… für die offizielle
action: unifi_controller.api_request
data: {method: GET, path: v2/firewall/zone}
response_variable: zones
```

## Logs & Fail2Ban

Das System-Log des Controllers (UniFi → *Insights/System Log*: Firewall-Blocks, IPS/Threats,
Admin-Anmeldungen, Client-Verbindungen, VPN, Updates …) wird bei jedem Abfragezyklus übernommen.

### Wo sehe ich was?

| Frage | Entity |
| --- | --- |
| Läuft Fail2Ban? Mit welchen Regeln? | `binary_sensor.netz_unifi_fail2ban_aktiv` (Regeln als Attribute) |
| Wer ist gerade gesperrt? | `sensor.netz_unifi_fail2ban_gesperrt` (Liste mit Grund, Ablauf, Anzahl Sperren) |
| Wer wurde zuletzt gesperrt? | `sensor.netz_unifi_fail2ban_letzte_sperre` |
| Was war der letzte Angriff? | `sensor.netz_unifi_letzte_sicherheitsmeldung` (Klartext, Details als Attribute) |
| Wie viel ist heute passiert? | `sensor.netz_unifi_ips_angriffe_heute`, `…_firewall_blocks_heute`, `…_security_events_heute`, `…_ha_login_fehlversuche_heute`, `…_fail2ban_sperren_heute`, `…_log_eintrage_heute` |
| Verlauf mit Text | **Logbuch** – „Firewall: Gerät (IP) → Ziel (IP) geblockt (Regel …)“, „⚠ IPS: Angriff von … geblockt“, „Fail2Ban: … gesperrt“ |
| Automationen | `event.netz_unifi_sicherheit` (nur sicherheitsrelevant), `event.netz_unifi_log` (alles), `event.netz_unifi_fail2ban`; Bus-Events `unifi_controller_alert`, `unifi_controller_log`, `unifi_controller_ban` |

„Sicherheitsrelevant“ = IPS-Treffer, Admin-Ereignisse, HA-Login-Fehlversuche und Security-Events mit
öffentlicher Quell-IP. In der Aktivitätsanzeige aller drei Event-Entitäten steht unter **„Was ist passiert“**
die verständliche Zusammenfassung. `event.netz_unifi_log` feuert bei **jedem** Eintrag,
auch bei internen Firewall-Blocks – wem das Logbuch dadurch zu voll wird, blendet die Entität aus
(die Textzeilen bleiben sichtbar):

```yaml
logbook:
  exclude:
    entities:
      - event.netz_unifi_log
```

**Log-Datei** (Option, z. B. `/share/unifi/unifi.log`, rotiert bei 5 MB × 3), eine Zeile pro Ereignis:
```
2026-09-29T08:15:05+00:00 [MEDIUM] SECURITY BLOCKED_BY_FIREWALL src=203.0.113.5 dst=192.168.1.1 policy="IoT -> Gateway blocken" msg="…"
```
→ für ein externes fail2ban: `failregex = ^\S+ \[\w+\] SECURITY \S+ src=<HOST> `

### Eingebautes Fail2Ban

In den Optionen *Logs & Fail2Ban* einschalten:

| Option | Standard | |
| --- | --- | --- |
| Treffer bis zur Sperre (`maxretry`) | 5 | |
| Zeitfenster (`findtime`) | 600 s | |
| Sperrdauer Schwellen-Treffer (`bantime`) | 60 min | z. B. HA-Login, 0 = dauerhaft |
| Sperrdauer Sofort-Events | 1440 min | IPS-Treffer, 0 = dauerhaft |
| Wiederholungstäter | 3 | ab der 3. Sperre derselben IP dauerhaft, 0 = aus |
| Kategorien | `SECURITY` | kommagetrennt, z. B. `SECURITY,ADMIN` |
| Sofort sperren bei Events | `THREAT_BLOCKED,THREAT_DETECTED` | IPS-Treffer → Sperre schon beim 1. Mal |
| HA-Login-Fehlversuche mitzählen | an | fehlgeschlagene HA-Anmeldungen (echte Quell-IP via Portweiterleitung) |
| Nie sperren | – | IPs/Netze, kommagetrennt |
| Adressgruppe | `HA Fail2Ban` | wird bei der ersten Sperre angelegt |

Öffentliche Quell-IPs, die innerhalb von `findtime` `maxretry`-mal auftauchen (bzw. einmal bei Sofort-Events),
landen in der UniFi-**Adressgruppe**; nach Ablauf werden sie automatisch entfernt (übersteht HA-Neustarts).
Private Adressen und die Whitelist werden nie gesperrt.

**Einmalig nötig:** eine Firewall-Policy, die diese Gruppe blockt – je Zielzone, die von außen erreichbar ist:

| Name | Quelle | Ziel | Aktion |
| --- | --- | --- | --- |
| Fail2Ban External → Gateway | Zone *External*, IP-Gruppe *HA Fail2Ban* | Zone *Gateway* | Blocken |
| Fail2Ban External → *Zone mit Portweiterleitung* | Zone *External*, IP-Gruppe *HA Fail2Ban* | z. B. *IoT* | Blocken |

Leere Gruppen lehnt UniFi ab – solange niemand gesperrt ist, steht der Platzhalter `192.0.2.1`
(TEST-NET, nie im Internet geroutet) darin.

## Länder-Blocking

*Konfigurieren → Länder-Blocking*: erlaubte Länder (Liste kommt vom Controller, deutsche Namen),
geschützte Zonen (z. B. die Zone mit der HA-Portweiterleitung), WireGuard am Gateway, Ausnahmen.
Von außen sind dann **nur neue Verbindungen aus den erlaubten Ländern und den Ausnahmen** möglich;
ausgehender Verkehr und dessen Antworten sind nicht betroffen.

Umgesetzt als Zonen-Policies, je geschützter Zone in dieser Reihenfolge:

| # | Policy | Wirkung |
| --- | --- | --- |
| 1 | `Länder-Ausnahmen -> <Zone> erlauben` | Adressgruppe **HA Länder-Ausnahmen** (Standard: `160.79.104.0/21` = Anthropic/Claude-MCP) |
| 2 | `Länder erlauben -> <Zone> (AT DE …)` | Quelle = erlaubte Länder |
| 3 | `Länder-Blocking External -> <Zone> (Rest blocken)` | alle übrigen **neuen** Verbindungen blocken (mit Logging) |

WireGuard: dasselbe, aber **nur für den WireGuard-Port** – ein Pauschal-Block am Gateway würde
IPv6-Router-Advertisements, DHCPv6 und IPTV vom Provider treffen.

> **Nicht** das globale UniFi-„Region Blocking“ (CyberSecure) verwenden: es kennt keine Ausnahmen.
> Wer darüber nur Österreich erlaubt, sperrt u. a. den Claude-MCP-Connector (USA) aus.
> Ebenso: Anthropic-Bereich nicht aus den Ausnahmen entfernen, wenn Claude HA steuern soll.

Hinweise aus der Praxis: gültig sind nur Codes aus `stat/ccode` (ohne `AN`); UniFi kennt kein
„alle außer …“ und begrenzt die Länge von Länderlisten – daher Allow-Liste + Rest-Block.
Let's Encrypt mit **DNS-Challenge** ist nicht betroffen, HTTP-/TLS-Challenge über 443 schon.

| Entity | Inhalt |
| --- | --- |
| `switch.netz_unifi_lander_blocking` | Rest-Block-Policies ein/aus (Allow-Regeln bleiben) |
| `sensor.netz_unifi_lander_blocking_lander` | Anzahl erlaubter Länder, Zonen/Ausnahmen als Attribute |

```yaml
action: unifi_controller.set_region_blocking
data: {add: [IT]}          # Italien zusätzlich erlauben (z. B. Urlaub)
```

## Diagnose: Flows & neue Geräte

**Flows abfragen** – welche Verbindungen gab es, was wurde von welcher Regel geblockt:

```yaml
action: unifi_controller.get_flows
data: {minutes: 30, action: blocked, policy: "IoT -> Gateway"}
response_variable: flows      # → top: Gerät, Protokoll, Ziel, Port, Regel, Anzahl
```

Filter: `client` (Name/IP/MAC), `action` (`blocked`/`allowed`/`all`), `policy`, `destination`.
Damit wurde z. B. gefunden, dass 97 % der IoT-Blocks mDNS-Antworten an den mDNS-Reflektor waren.

**Neues Gerät im Netz** – Event `unifi_controller_new_client` (Name, Hersteller, MAC, IP, Netz, WLAN)
und Benachrichtigung (abschaltbar unter *Allgemein*). Beim ersten Start wird nur gelernt; gemeldet
werden nur Geräte, die UniFi seit weniger als 24 h kennt.

## VPN-Zugänge (WireGuard)

```yaml
action: unifi_controller.create_vpn_client
data: {name: "Handy Sophie"}
```

Schlüssel entstehen in HA, der Zugang wird am Controller angelegt (nächste freie IP), Konfiguration
und **QR-Code** kommen als Benachrichtigung – in der WireGuard-App scannen. Standard: alles über VPN
(`0.0.0.0/0, ::/0`), DNS = Gateway des VPN-Netzes, Endpunkt aus *Allgemein → VPN-Endpunkt* bzw. WAN-IP.
Das QR-Bild liegt 15 min unter `/local/unifi_controller_vpn/<zufällig>.png` und wird dann gelöscht
(enthält den privaten Schlüssel). Löschen: `unifi_controller.delete_vpn_client`.
`sensor.netz_unifi_vpn_<vpn>_zugange` listet alle Zugänge.

## Kinderprofile

*Einstellungen → Geräte & Dienste → UniFi Controller Manager →* **„Kind hinzufügen“**

| Feld | |
| --- | --- |
| Name | z. B. „Lena“ |
| Netz | bestehendes Netz der Zone „Kinder“ **oder „Neues Netz anlegen“** – VLAN und Subnetz werden automatisch vergeben und setzen das Muster fort (VLAN 3/4/5, 192.168.41/42/43 → VLAN 6, 192.168.44.0/24), DHCP, isoliert, Zone „Kinder“ |
| Freigabe morgens, Sperre Schultag, Sperre Wochenende | Uhrzeiten |
| Zeitplan aktiv | an |
| Kalender: jeder Termin = frei | z. B. *Feiertage in Österreich*, eigener Kalender „Schulfrei Sophie“ |
| Kalender mit Textfilter + Filtertext | z. B. Familienkalender, Filter „Benjamin“ → nur Termine mit „Benjamin“ im Titel |
| Weitere Geräte des Kindes | PC, Konsole, Tablet …: stehen auf der Integrationsseite beim Kind, zählen nicht für die Anwesenheit |
| Anwesenheit über das Handy (optional, aufklappen) | Geräte, Ausgangs-APs, Fristen, Zusatzquellen – wie bei einer Person; erzeugt am Kinderprofil `binary_sensor … Anwesend` und je Gerät einen `device_tracker`, den du der HA-Person des Kindes zuordnest |

**Welche Sperrzeit gilt?** Ist **morgen frei** – Samstag/Sonntag oder ein passender Kalendertermin
(Feiertag, schulautonomer Tag, Ferien) – gilt abends die **Wochenend**-Zeit, sonst die **Schultag**-Zeit.
Der Sonntag vor einem Feiertags-Montag ist also ein Wochenend-Abend, der letzte Ferientag ein Schultag-Abend.

Die Integration legt die Policies **„Sperre <Name> Internet“** (→ External) und **„Sperre <Name> IoT“**
(→ IoT) an und erzeugt das Gerät **„Kind <Name>“**:

| Entity | |
| --- | --- |
| `switch.kind_<name>_internet` | EIN = online (beide Sperr-Policies aus); Attribut `bonus_bis` |
| `switch.kind_<name>_zeitplan` | automatische Freigabe/Sperre |
| `time.kind_<name>_freigabe_morgens` / `_sperre_schultag` / `_sperre_wochenende` | Zeiten, direkt im Dashboard änderbar |
| `button.kind_<name>_bonus_30_min` / `_bonus_60_min` | gesperrt → sofort frei bis jetzt+x; frei → abendliche Sperre wird verschoben; mehrfach drücken verlängert |
| `sensor.kind_<name>_gerate` | Geräte online; Attribut `geraete` (Name, MAC, IP, zugeordnet) |
| `sensor.kind_<name>_bonus_bis` | Ende der Bonuszeit |
| `button.kind_<name>_mehr_zeit_anfragen`, `sensor.kind_<name>_anfrage` | „Mehr Zeit“ fürs Dashboard des Kindes, siehe unten |
| `number.kind_<name>_limit_<app>`, `sensor.kind_<name>_app_zeit_heute` | Tageslimit je App in Minuten (0 = keines) und Nutzungszeit heute (Attribut `apps`), siehe unten |
| `button.kind_<name>_sperre_1_woche` / `_sperre_14_tage` / `_sperre_3_wochen` / `_sperre_1_monat` | längere Sperre: sofort offline bis zur Freigabezeit am letzten Tag (ab heute gerechnet, erneut drücken ersetzt die laufende Sperre) |
| `button.kind_<name>_sperre_aufheben` | längere Sperre vorzeitig beenden – online nur, wenn der Zeitplan es gerade erlaubt |
| `sensor.kind_<name>_gesperrt_bis` | Ende der längeren Sperre; Attribut `dauer` |
| `sensor.kind_<name>_nachste_sperre` | nächste abendliche Sperre; Attribute `art`, `morgen_frei`, `grund` (z. B. „Nationalfeiertag“) |

**Mehr Zeit anfragen:** Der Knopf schickt eine Meldung an die Empfänger der Kategorie „Kinder“ mit *+30 min*, *+60 min*
und *Ablehnen*. Die Zeit zählt ab der heutigen Sperrzeit, bei schon gesperrtem Internet ab sofort. Eine Anfrage gilt
30 Minuten, nach einer Ablehnung ist 15 Minuten Pause. Antworten geht nur aus der Meldung in der Home-Assistant-App.
Ist das Kind gesperrt, erreicht es Home Assistant im Heimnetz unter Umständen nicht (Regel „Sperre <Name> IoT“).

**Tageslimit je App:** Gezählt wird, wie lange Verbindungen zu den Domains der App offen waren und dabei Daten flossen,
für alle Geräte im Netz des Kindes zusammen (gleichzeitige Nutzung zählt einmal). Ist das Limit erreicht, wird nur diese
App gesperrt und am nächsten Tag wieder freigegeben. Höheres Limit oder Aufheben der App-Sperre gibt sie sofort frei.
UniFi meldet eine Verbindung erst, wenn sie zu Ende ist: Bei langen Videos greift das Limit deshalb verspätet. Spiele,
die ihre Server ohne Domain ansprechen, werden zu kurz gezählt.

**Längere Sperre:** Während sie läuft, wirken Freigabe morgens, Bonus und „online“-Schalten
(Schalter, `kid_internet`, Skripte) nicht – nur *Sperre aufheben* beendet sie vorzeitig.
Sie überdauert Neustarts von Home Assistant.

30 Sekunden nach jeder Änderung wird geprüft, ob der Controller sie übernommen hat – sonst Benachrichtigung.

**Ändern:** am Kind ⋮ → *Neu konfigurieren* (Name, Zeiten, freie Tage; die Policies werden mit umbenannt).
**Löschen:** am Kind ⋮ → *Löschen* – die beiden Sperr-Policies werden entfernt, **Netz und Geräte-Zuordnungen bleiben** (Geräte bleiben im VLAN, ohne Sperren).

**Geräte zuordnen** (UniFi: „Netz-Override“ am Client):

```yaml
action: unifi_controller.assign_device
data: {mac: "aa:bb:cc:dd:ee:ff", kid: Lena}     # kid leer = Zuordnung aufheben
```

Das Gerät wird danach kurz getrennt und bekommt sofort eine Adresse aus dem Kindernetz.

Weitere Services: `add_kid` (Profil per Automation/Skript anlegen, optional mit bestehendem `network`),
`kid_bonus` (`kid`, `minutes`), `kid_internet` (`kid`, `online`),
`kid_ban` (`kid`, `duration`: `1w`/`14d`/`3w`/`1m` oder `days`), `kid_ban_cancel` (`kid`),
`kid_free_days` (`kid`, `free_calendars`, `free_filter_calendars`, `free_filter`).

## Kinder: App-Nutzung & App-Sperren

Netze unter *Allgemein → Kindernetze* (Standard: Netze der Firewall-Zone „Kinder“).

- `sensor.netz_unifi_apps_<netz>_heute` – MB heute, Attribut `apps_mb` je App, `top_app`.
  Grundlage sind die Traffic-Flows (Domains), alle 5 min; erkannt: YouTube, TikTok, Instagram,
  Snapchat, WhatsApp, Roblox, Fortnite, Minecraft, Twitch, Discord, Netflix.
- `sensor.netz_unifi_apps_<netz>_7_tage` / `_30_tage` – dasselbe für die letzten 7 bzw. 30 Tage
  (inkl. heute), dazu `tage_mit_daten`. Abgeschlossene Tage werden je Netz als Summen gespeichert
  (31 Tage, übersteht Neustarts); nach einem Neustart wird der laufende Tag ab Mitternacht nachgeladen.
- Attribute `geraete_mb` und `geraete_top_dienst` (alle App-Sensoren) – Datenmenge je Gerät im Netz
  und dessen meistgenutzter Dienst; Gerätenamen aus UniFi (bekannte Clients), sonst MAC.
- Attribut `unbekannte_domains_mb` (alle App-Sensoren) – die häufigsten Domains hinter „Sonstiges“,
  um fehlende Apps zu finden.
- `switch.netz_unifi_app_sperre_<netz>_<app>` – sperrt die App im Netz per Traffic-Regel
  „HA App-Sperre <Netz>: <App>“ (Domain-Ziel). YouTube/TikTok/Instagram/Snapchat/Roblox sind
  aktiviert, die übrigen Schalter standardmäßig deaktiviert.

```yaml
action: unifi_controller.set_app_block
data: {network: Benjamin, app: TikTok, blocked: true}
```

## Betrieb

| Entity / Service | Inhalt |
| --- | --- |
| `update.netz_<gerät>_firmware` | Firmware-Update je Gerät, installierbar aus *Einstellungen → Updates*. Mehrere gleichzeitig angestoßene Updates laufen nacheinander in Topologie-Reihenfolge (siehe unten) |
| `button.netz_unifi_speedtest_starten`, `sensor.netz_unifi_speedtest_download/_upload/_latenz` | Speedtest (Fehlversuche, z. B. über eine tote WAN2, werden ignoriert) |
| `binary_sensor.netz_<gateway>_wan1` / `_wan2`, `sensor.netz_<gateway>_aktive_wan_leitung` | WAN-Status inkl. Verfügbarkeit; Failover per Automation auf Zustandswechsel |
| `sensor.netz_<gerät>_port_<n>` | Link-Speed (0 = kein Link); Fehler, Duplex, PoE, verbundenes Gerät, `problem: true` bei 10 Mbit/Halbduplex/vielen Fehlern |
| `sensor.netz_<gerät>_port_<n>_poe_leistung`, `sensor.netz_<gateway>_poe_gesamt` | PoE-Leistung in Watt mit Verlauf |
| `sensor.netz_<ap>_wlan_<band>_auslastung` / `_wiederholungen` | Kanalauslastung und Sendewiederholungen je Funkband |
| `sensor.netz_<ap>_wlan_erlebnis`, `sensor.netz_<ap>_mesh_signal` | WLAN-Erlebnis laut UniFi; Signal der Funkstrecke bei Access Points ohne Kabel |
| `binary_sensor.netz_unifi_tunnel_antwortet_<tunnel>` | aus = Site-to-Site-Tunnel steht, aber es kommen keine Antworten zurück (siehe unten) |
| `sensor.netz_<gerät>_temperatur_<sensor>` | Temperaturen (CPU, Board …) |
| `button.netz_unifi_controller_backup_erstellen` | Backup erzeugen, herunterladen, unter `/config/unifi_controller_backups/` ablegen (letzte 10) |
| `sensor.netz_unifi_zertifikat_ablauf` | Ablauf des TLS-Zertifikats, das die Konsole ausliefert, mit Aussteller, Namen und Fingerabdruck. `konsole` listet die in UniFi OS hinterlegten Zertifikate, falls die Konsole den API-Key dafür annimmt. UniFi OS 6.1 lehnt ihn ab (HTTP 401, nur Admin-Anmeldung); der Grund steht dann in `konsole_fehler` |
| `sensor.netz_unifi_geratesuche_blockiert` | Geräte, deren Antworten auf die Gerätesuche (mDNS: Chromecast, Drucker …) die Firewall in den letzten 24 h am Gateway geblockt hat, je Zone im Attribut `zonen` (stündlich geprüft, Gäste ausgenommen). Dazu erscheint unter *Einstellungen → Reparaturen* ein Eintrag je Zone, der die passende Regel anlegt; ist das Blocken gewollt, dort ignorieren |
| `button.netz_unifi_verwaiste_entitaten_aufraumen` | entfernt Einträge, die HA noch führt, UniFi aber nicht mehr kennt (gelöschte Netze, Regeln, Portweiterleitungen, vergessene Clients). Attribut `verwaist` zeigt vorher, was wegkommt; nichts davon wird in UniFi geändert |
| `sensor.netz_unifi_letztes_controller_backup` | letztes automatisches Backup des Controllers |

### Site-to-Site-Tunnel (Sophos XGS u. a.)

*Einstellungen → Geräte & Dienste → UniFi Controller Manager → ⋮ → **Site-to-Site-Tunnel einrichten***

Der Assistent fragt Gegenstelle, Firmennetze, DNS, RADIUS/WLAN und die Heimseite (VLAN, Subnetze)
ab, zeigt eine **Vorschau** (was vorhanden ist, was angelegt würde, Stolpersteine S1–S13) und

- **A** legt auf Wunsch die UniFi-Seite an: Adressliste, Zone, Netz mit Firmen-DNS, RADIUS-Profil,
  IPsec-Tunnel (IKEv2/VTI, deaktiviert), Policy-Based Routes mit Kill-Switch, Firewall-Regeln
  (strikte Trennung vom Heimnetz) und WLAN mit Firmen-RADIUS (deaktiviert). Vorher Controller-Backup.
  Vorhandenes wird nie verändert.
  Das Firmennetz bekommt je Standort ein **eigenes /24** (aus der lokalen ID abgeleitet) – mehrere
  Heimbüros derselben Firma dürfen nie dasselbe Netz haben, sonst schickt die Firmen-Firewall die
  Antworten in den falschen Tunnel. Bei der Gegenstelle schon vergebene Netze können angegeben
  werden („Bei der Gegenstelle bereits vergebene Netze“). Full Tunnel ohne eigene Sperrregel
  Firma → Internet: den Schutz gegen Verkehr am Tunnel vorbei übernimmt der Kill-Switch.
  Mit **„Bekannte Fehler korrigieren“** repariert ein erneuter Lauf vorhandene Tunnel früherer
  Versionen: Sperrregel „… -> Internet lokal blocken“ wird deaktiviert, die lokale Tunnel-IP auf
  die WAN-IP gesetzt. Ohne diese Option (bzw. „Umbenennen“) bleibt Vorhandenes unverändert.
- **B** erzeugt die **Anleitung für die Sophos** mit allen Werten (PSK, Transfernetz/XFRM, Routen,
  Regeln, NAT, NPS) als druckbares HTML und Markdown – Download-Link in der HA-Benachrichtigung,
  Datei unter `/config/unifi_controller/site_to_site/`.

Dienste: `unifi_controller.site_to_site` (prüfen/einrichten per Automation) und
`unifi_controller.site_to_site_document` (Anleitung neu erzeugen, liest PSK/Secret live aus UniFi).

**Antwortet der Tunnel wirklich?** Der Verbindungsstatus zeigt nur, dass IPsec steht. Fehlt auf der Gegenseite z. B.
die Rückroute, bleibt er „verbunden“. `binary_sensor.netz_unifi_tunnel_antwortet_<tunnel>` wertet deshalb alle 2 Minuten
die Flows in den Tunnel aus und geht auf *aus*, wenn seit der letzten Antwort mindestens 4 Verbindungen unbeantwortet
blieben – zu mindestens 2 Zielen oder zu einem RADIUS-Server. Ohne Verkehr bleibt der letzte Stand stehen; ein Ausfall
fällt also erst auf, wenn jemand den Tunnel benutzt.

### Firmware in Topologie-Reihenfolge

Ein Gerät bekommt Netz und oft auch Strom (PoE) über sein Uplink-Gerät. Startet der Uplink
neu, während ein Gerät dahinter noch lädt oder flasht, bricht dessen Update ab. Deshalb gilt:

- **von außen nach innen**: Mesh-AP → AP → Switch → Gateway zuletzt; ein Gerät und sein Uplink
  laufen nie gleichzeitig
- parallel nur bis zu den Grenzen unter **Optionen → Firmware-Updates**: max. APs, max. Switches
  gesamt, max. Switches **je Raum**; je Raum bleibt immer mindestens ein Switch online, um
  die anderen bei einem Fehler zu retten (bei 3 Switches also höchstens 2 gleichzeitig). Das Gateway
  läuft immer allein. Standard: alles einzeln
- Raum = Home-Assistant-Bereich des Geräts; ohne Bereich der Teil des Gerätenamens vor dem ersten „-“
  (`B1-SW-01` → `B1`), per Regex änderbar
- weiter erst, wenn das Gerät mit neuer Firmware zurück ist **und** alles dahinter wieder online ist
- nach dem ersten Fehler starten keine weiteren Updates (laufende werden fertig); Ergebnis über die
  Benachrichtigungs-Kategorie *Updates*
- Geräte auf der Liste **Nur manuell aktualisieren** überspringt das Sammel-Update; einzeln
  installieren oder im Dienst ausdrücklich nennen geht weiterhin

```yaml
action: unifi_controller.update_devices
data:
  dry_run: true          # nur Plan anzeigen: Wellen, Raum, Grenzen
```

Nur Access Points (Switches und Gateway bleiben unangetastet):

```yaml
action: unifi_controller.update_devices
data:
  device_types: [ap]     # ap, switch, gateway, other – leer = alle
```

Weitere Felder: `devices` (Namen/MACs), `include_manual`, `cancel`. Die Update-Entitäten zeigen
`uplink`, `verbindung`, `vor_diesem_geraet`, `hinter_diesem_geraet` und `nur_manuell`.

## Migration von „UniFi Network Rules“

Die Integration deckt alles ab, was UniFi Network Rules bietet (Firewall-Policies, Traffic-Regeln/-Routen,
Portweiterleitungen, QoS, VPN, WLANs, LEDs). Umstieg:

1. UniFi Controller Manager einrichten – beide laufen parallel, die Entity-IDs kollidieren nicht
   (`switch.netz_fw_…` → `switch.netz_unifi_fw_…`)
2. Automationen, Skripte und Dashboards auf die neuen Entities umstellen
3. UniFi Network Rules deaktivieren, ein paar Tage beobachten, dann entfernen

## Entwicklung & Releases

Alles läuft über **eine** Pipeline (`.github/workflows/ci.yml`):

```
Push auf Branch  ──►  Prüfungen  ──grün──►  PR anlegen ──► Squash-Merge in main ──► Release
Push auf main    ──►  Prüfungen  ──grün──►  Release
```

**Prüfungen:** Python-Syntax + undefinierte Namen (ruff), JSON/YAML gültig und jeder Service übersetzt,
**hassfest**, **HACS-Validierung**, Importtest aller Module gegen ein echtes Home Assistant.

**Version** = letzter Tag + Sprung aus den Commit-Nachrichten seit dem letzten Tag:

| Commit-Nachricht enthält | Sprung |
| --- | --- |
| `BREAKING` oder `typ!:` | Major |
| `feat…` oder `[minor]` | Minor |
| sonst | Patch |
| `[skip release]` – oder nur Doku/Workflows geändert | kein Release |

Die Version wird beim Bauen in `manifest.json` geschrieben und als `unifi_controller.zip` an den Release
gehängt (das installiert HACS); die Release-Notes entstehen aus den Commit-Nachrichten.
Manuell: *Actions → CI/CD → Run workflow* (Sprung wählbar).

Einmalig in den Repo-Einstellungen nötig: *Settings → Actions → General → Workflow permissions* →
**Read and write permissions** und **Allow GitHub Actions to create and approve pull requests**.

## Hinweise

- **Gerät kurz „provisionierung“**: nach Änderungen an Netzen/Firewall übernimmt die Konsole die
  Konfiguration ein paar Sekunden lang. `…_online` bleibt dabei an, `…_status` zeigt es an.
- **Datasets, die ein Controller nicht kennt** (z. B. ältere Firmware ohne QoS), werden einmal als
  Warnung geloggt und dann ignoriert.
- **Diagnose** (*Integration → ⋮ → Diagnose herunterladen*) enthält Zähler je Dataset, fehlgeschlagene
  Datasets und geschwärzte Beispieldaten.
