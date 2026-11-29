# Test-Fixtures

Kleine ZIP-Archive für [`../smoke-test.sh`](../smoke-test.sh). Das Skript
deployt sie mit `panelctl deploy zip`; die Archive liegen deshalb im Repo statt
im Gast erzeugt zu werden: `zip` gehört nicht zu einer minimalen
Ubuntu-Installation, und ein Fixture, das sich zwischen zwei Läufen ändert,
würde die Zusicherungen („`zip-release-one` wird ausgeliefert“) entwerten.

| Datei | Inhalt |
| --- | --- |
| `zip-v1.zip` | `index.html` und `assets/app.js`, Marker `zip-release-one` |
| `zip-v2.zip` | `index.html`, Marker `zip-release-two` |

Beide sind mit Pythons `zipfile` und festen Zeitstempeln geschrieben (keine
AppleDouble-Einträge, keine variablen Bytes im Header), also reproduzierbar:

```bash
python3 - <<'PY'
import zipfile

fixtures = {
    "zip-v1.zip": [
        ("index.html", "<!doctype html>\n<title>smoke v1</title>\n<p>zip-release-one</p>\n"),
        ("assets/app.js", "// zip-release-one\n"),
    ],
    "zip-v2.zip": [
        ("index.html", "<!doctype html>\n<title>smoke v2</title>\n<p>zip-release-two</p>\n"),
    ],
}

for path, entries in fixtures.items():
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries:
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 29, 0, 0, 0))
            info.external_attr = 0o644 << 16
            archive.writestr(info, content)
PY
```
