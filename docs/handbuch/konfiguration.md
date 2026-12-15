# Konfiguration

[← Handbuch](README.md) · [Installation](../../README.md)

`panel.toml` (siehe `panel.toml.example`, `/etc/kodimans/panel.toml` im Paket)
oder `PANEL_CONFIG=/pfad/panel.toml`. Unbekannte Schlüssel werden abgelehnt,
damit Tippfehler nicht still ignoriert werden.

| Profil | Root | nginx | Reload | Ports |
| --- | --- | --- | --- | --- |
| `dev` | `./.sandbox` | Fakes | – | – |
| `local-nginx` | `~/Library/Application Support/kodimans-server-panel` | Homebrew-nginx, eigenes Prefix | `nginx -s reload` | 8080/8443 |
| `production` | `/var/lib/paneld` | `/usr/sbin/nginx` | `systemctl reload nginx` | 80/443 |

Schlüssel für den Betrieb unter getrennten Benutzern (alle optional, Default
ist das bisherige Verhalten):

| Schlüssel | Bedeutung |
| --- | --- |
| `group` | Gruppe, die IPC-Socket (`0660`) und Token (`0640`) lesen darf; ohne Angabe bleiben beide root-only. Numerische gid wird akzeptiert. |
| `db` | SQLite-Datei der UI (absolut), Default `<root>/panel.db`. Im Paket `/var/lib/kodimans-panel-web/panel.db`. |
| `php_etc` | Wurzel des PHP-Baums, Default `/etc/php`. Pools landen unter `<php_etc>/<version>/fpm/pool.d/` (Homebrew: `<version>/php-fpm.d/`); auf macOS z. B. `/opt/homebrew/etc/php`. |
| `trust_proxy` | `X-Forwarded-Proto` glauben: Cookies bekommen `Secure`, sobald der Proxy HTTPS meldet. Nur setzen, wenn die UI ausschließlich über den Proxy erreichbar ist. |
| `require_2fa_for_admins` | Default `false`. `true` macht den zweiten Faktor (TOTP) für `admin`-Konten zur Pflicht: Bis zur Bestätigung führt jede andere Seite zurück auf `/account`, API-Tokens antworten `403`, und Deaktivieren ist gesperrt. Änderung greift nach `systemctl restart panel-web`; dieselbe Zeile entfernen ist der Weg zurück bei verlorenem Gerät. |
| `ct_monitor` | Default `true`. Fragt `crt.sh` einmal am Tag, ob es für die Domains der eigenen Zertifikate Einträge gibt, die das Panel nicht bedient (fremde Namen in Certificate-Transparency-Logs). Bericht in `<root>/ct.json`, Karte auf `/certificates`, Alarm `ct:<domain>`. `false` schaltet jede Abfrage ab — dann startet kein Loop und es gibt keine Karte. |
