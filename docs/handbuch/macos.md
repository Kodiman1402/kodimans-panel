# Lokale Entwicklung auf macOS mit Apple Silicon

[← Handbuch](README.md) · [Installation](../../README.md)

Für den lokalen Test brauchst du Homebrew, Git und Rust. Wechsle vor dem Build in den Projektordner. Die Beispielkonfiguration ist für einen frischen Klon gedacht und legt die Daten unter `/tmp/rp` ab.

```bash
brew install nginx
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
git clone https://github.com/Kodiman1402/kodimans-panel.git
cd kodimans-panel
cargo build --release --locked

# Sandbox-Konfiguration (Ports 8080/8443, UI auf 8444, alles unter /tmp/rp)
cat > panel.toml <<'EOF'
profile = "local-nginx"
root = "/tmp/rp"
http_port = 8080
https_port = 8443
listen = "127.0.0.1:8444"
EOF

./target/release/paneld &            # legt Sandbox, Socket, Token und panel.db an
./target/release/panel-web &         # UI auf http://127.0.0.1:8444
open http://127.0.0.1:8444           # Setup-Wizard: Admin-Konto anlegen
./target/release/panelctl doctor     # zeigt Pfade, nginx-Version, Daemon-Status
```

Weiter zu [Sites und Zertifikaten](bedienung.md).
