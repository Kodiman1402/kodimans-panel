# Mitwirken (Contributing)

Vielen Dank für dein Interesse an diesem Projekt! Beiträge sind jederzeit willkommen.

## Fehler melden oder Features vorschlagen
Nutze dafür bitte die vorgefertigten Formulare unter **Issues → New issue** (Bug Report oder Feature Request).

## Pull Requests einreichen
1. Erstelle einen **Fork** des Repositories.
2. Lege einen neuen Branch für deine Änderung an (`git checkout -b feature/mein-feature`).
3. Nimm deine Änderungen vor und teste sie lokal.
4. Achte darauf, dass der Code sauber formatiert ist (`cargo fmt` / `cargo clippy`).
5. Erstelle einen **Pull Request** gegen den `main`-Branch und fülle die Vorlage aus.

## Rechtschreibprüfung im Editor

Die Erweiterung *Code Spell Checker* prüft mit englischem Wörterbuch, dieses
Repository ist aber deutsch kommentiert und dokumentiert — ohne deutsches
Wörterbuch ist damit jedes deutsche Wort ein Befund. Deshalb das Add-on
*Code Spell Checker - German* installieren; `cspell.config.yaml` schaltet mit
`language: en,de` beide Sprachen ein. Was auch dort fehlt — Fachbegriffe wie
`RUSTFLAGS` oder `postinst`, deutsche Komposita wie `Signaturkette`, Platzhalter
aus den Tests —, steht in `spell/words.txt`; neue Wörter dort über *Add to
Workspace Dictionary* ergänzen.
