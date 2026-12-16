"""Root-only, fixed Compose projects. No arbitrary YAML, commands or host paths."""

import fcntl
import http.client
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lan

ROOT = Path("/var/lib/paneld/managed-apps")
DOCKER = "/usr/bin/docker"
APPS = ("dockhand", "hermes", "openclaw")
PUBLIC = ("lan_ip", "port", "bind", "provider", "model", "origin", "socket", "telegram_user")
UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)


class Refused(Exception):
    """Only fixed, non-sensitive text may be returned over IPC."""


def check(ok, message):
    if not ok:
        raise Refused(message)


def command(args, seconds=10, capture=False):
    return subprocess.run(args, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=seconds, check=False)


def save(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def load(path):
    return json.loads(path.read_bytes()) if path.exists() else {}


def prepare(app):
    check(app in APPS, "Unbekannte App.")
    for directory in (ROOT, ROOT / app):
        directory.mkdir(mode=0o700, exist_ok=True)
        check(not directory.is_symlink() and directory.is_dir()
              and directory.stat().st_uid == 0 and not directory.stat().st_mode & 0o077,
              "Das App-Verzeichnis muss root gehören und Modus 0700 haben.")
    return ROOT / app


def validate(app, cfg, old):
    check(isinstance(cfg, dict) and cfg.get("app") == app and app in APPS,
          "Unbekannte Anwendung.")
    cfg.setdefault("lan_ip", "")
    check(set(cfg) == set(PUBLIC) | {"app", "api_key", "password", "telegram_token"},
          "Unerwartete Eingaben.")
    for key, value in cfg.items():
        if key not in ("port", "socket"):
            check(isinstance(value, str) and len(value) <= 2048 and value.isprintable(),
                  "Ungültige Eingabe oder Steuerzeichen.")
    check(type(cfg["port"]) is int and 1024 <= cfg["port"] <= 65535,
          "Der Port muss zwischen 1024 und 65535 liegen.")
    check(cfg["bind"] == "127.0.0.1" or
          (app != "openclaw" and cfg["bind"] == old.get("bind") == "0.0.0.0"),
          "Unzulässige Portfreigabe.")
    if cfg["lan_ip"]:
        check(cfg["bind"] == "127.0.0.1" and cfg["lan_ip"] in lan.addresses(),
              "Bitte eine lokale Heimnetz-IP auswählen.")
    check(type(cfg["socket"]) is bool and (not cfg["socket"] or app == "dockhand"),
          "Der Docker-Socket ist nur für Dockhand verfügbar.")
    if not cfg["password"]:
        cfg["password"] = old.get("password", "")
    check(16 <= len(cfg["password"]) <= 128 and cfg["password"].strip() == cfg["password"],
          "Passwort mit 16 bis 128 Zeichen ohne Leerzeichen am Rand eingeben.")
    if app == "dockhand":
        check(not old or cfg["password"] == old["password"],
              "Ändere das Passwort in Dockhand selbst.")
        check(not any(cfg[k] for k in ("api_key", "origin", "telegram_token", "telegram_user")),
              "Dockhand benötigt keine KI- oder Telegram-Zugangsdaten.")
        return cfg
    check(cfg["provider"] in ("openai", "anthropic", "openrouter"), "Anbieter auswählen.")
    check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/~+-]{0,179}", cfg["model"]),
          "Bitte eine gültige Modell-ID eingeben.")
    if not cfg["api_key"] and old.get("provider") == cfg["provider"]:
        cfg["api_key"] = old["api_key"]
    check(cfg["api_key"] and not any(c.isspace() for c in cfg["api_key"]),
          "Bitte den API-Schlüssel für den gewählten Anbieter eingeben.")
    if cfg["origin"]:
        origin = cfg["origin"].removesuffix("/")
        check(app == "openclaw" and re.fullmatch(
            r"https://[A-Za-z0-9][A-Za-z0-9.-]{0,251}[a-zA-Z0-9](?::[1-9][0-9]{0,4})?", origin)
              and int(origin.split(":")[-1] if origin.count(":") == 2 else "443") <= 65535,
              "Die öffentliche URL muss eine HTTPS-Adresse ohne Pfad sein.")
        cfg["origin"] = origin
    if cfg["telegram_user"] or cfg["telegram_token"]:
        check(app == "hermes" and re.fullmatch(r"[1-9][0-9]{0,19}", cfg["telegram_user"]),
              "Telegram benötigt eine numerische Benutzer-ID.")
        if not cfg["telegram_token"] and cfg["telegram_user"] == old.get("telegram_user"):
            cfg["telegram_token"] = old.get("telegram_token", "")
        check(re.fullmatch(r"[0-9]+:[\w-]{15,}", cfg["telegram_token"], re.ASCII),
              "Telegram benötigt einen gültigen Bot-Token.")
    return cfg


def compose(state, filename="compose.json"):
    return [DOCKER, "compose", "--project-name", "kodiman-app-" + state.name,
            "--env-file", "/dev/null", "-f", str(state / filename)]


def generate(state, cfg, prefix):
    import dockhand
    import hermes
    import openclaw
    builder = {"dockhand": dockhand, "hermes": hermes, "openclaw": openclaw}[state.name]
    spec = builder.build(cfg, state)
    for service, options in spec["services"].items():
        options["container_name"] = prefix + "ksp-" + service
        check(not options.get("privileged"), "Privilegierte Container sind gesperrt.")
    # Compose interpolates even quoted JSON values, including scrypt strings.
    return json.loads(json.dumps(spec).replace("$", "$$"))


def probe(app, port):
    path = {"openclaw": "/healthz", "hermes": "/", "dockhand": "/api/auth/session"}[app]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        code = response.status
        if app == "dockhand":
            return code == 200 and json.loads(response.read(65536)).get("authEnabled") is True
        return 200 <= code < 400 or code == 401
    except (OSError, ValueError, AttributeError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def devices(state, request=None):
    cli = compose(state) + ["exec", "-T", "openclaw", "node", "openclaw.mjs", "devices"]
    if request:
        check(isinstance(request, str) and UUID.fullmatch(request), "Ungültige Anfrage-ID.")
        check(command(cli + ["approve", request], 45).returncode == 0,
              "Geräteanfrage nicht mehr offen oder Gateway nicht bereit.")
        return []
    result = command(cli + ["list", "--json"], 20, True)
    if result.returncode:
        raise ValueError("device list unavailable")
    data = json.loads(result.stdout)
    return [row["requestId"] for row in data.get("pending", [])
            if UUID.fullmatch(str(row.get("requestId", "")))][:12]


def unit(app):
    return "kodimans-app-" + app + ".service"


def active(app):
    return command(["/usr/bin/systemctl", "is-active", "--quiet", unit(app)], 5).returncode == 0


def report(state):
    cfg = load(state / "settings.json")
    job = load(state / "job.json")
    busy = active(state.name)
    message = job.get("message", "Noch nicht eingerichtet.")
    if job.get("busy") and not busy:
        message = "Der Auftrag wurde unterbrochen. Bitte Einstellungen prüfen und erneut starten."
    result = {k: cfg[k] for k in PUBLIC if k in cfg}
    result["lan_ips"] = sorted(lan.addresses())
    if cfg.get("lan_ip") and not busy:
        try:
            result["fingerprint"] = lan.fingerprint(state)
            if command(["systemctl", "is-active", "--quiet", "kodimans-lan@" + state.name + ".service"]).returncode:
                message += " HTTPS ist inaktiv. Bitte Einstellungen erneut übernehmen."
                result["fingerprint"] = ""
        except (OSError, ValueError):
            message += " HTTPS-Zertifikat fehlt."
    if cfg and not busy:
        if not probe(state.name, cfg["port"]):
            message = message.replace(" Die Weboberfläche antwortet.", "") + " Die Weboberfläche antwortet momentan nicht."
        elif state.name == "openclaw":
            try:
                result["pairing"] = devices(state)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                message += " Kopplungsanfragen konnten nicht abgerufen werden."
    return dict(result, configured=bool(cfg), busy=busy, message=message)


def progress(state, message, busy=True):
    save(state / "job.json", {"busy": busy, "message": message})


def deploy(state, cfg, prefix):
    app = state.name
    old = load(state / "settings.json")
    if cfg["port"] != old.get("port"):
        try:
            with socket.socket() as sock:
                sock.bind((cfg["bind"], cfg["port"]))
        except OSError:
            raise Refused("Der gewählte Port ist bereits belegt.") from None
    progress(state, "Konfiguration wird geprüft.")
    spec = generate(state, cfg, prefix)
    candidate = state / "candidate.json"
    marker = state / "project.json"
    if not old and not marker.exists():
        for resource in ("container", "volume", "network"):
            query = [DOCKER, resource, "ls", "-q"]
            if resource == "container":
                query.append("-a")
            existing = command(query + ["--filter", "label=com.docker.compose.project=kodiman-app-" + app], 15, True)
            check(existing.returncode == 0 and not existing.stdout.strip(),
                  "Compose-Projekt existiert bereits oder Docker ist nicht bereit.")
        save(marker, {"app": app})
    save(candidate, spec)
    cmd = compose(state, candidate.name)
    check(command(cmd + ["config", "--quiet"], 30).returncode == 0,
          "Docker Compose hat die Vorlage abgelehnt. Bitte Compose v2 prüfen.")
    progress(state, "Images werden geladen. Das kann mehrere Minuten dauern.")
    check(command(cmd + ["pull", "--policy", "missing"], 2700).returncode == 0,
          "Image-Download gescheitert. Netzwerk, Speicherplatz und Docker-Hub-Limit prüfen.")
    progress(state, "Dienste starten und Weboberfläche prüfen.")
    try:
        if old and app == "dockhand":
            check(command(compose(state) + ["stop", "dockhand"], 90).returncode == 0,
                  "Dockhand konnte nicht angehalten werden.")
        check(command(cmd + ["up", "-d", "--pull", "never"], 600).returncode == 0,
              "Start fehlgeschlagen. Ports, Containernamen und freien Speicher prüfen.")
        for _ in range(120):
            if probe(app, cfg["port"]):
                break
            time.sleep(2)
        else:
            raise Refused("Die Weboberfläche wurde nicht rechtzeitig bereit.")
        try:
            lan.apply(state, cfg)
        except TimeoutError as error:
            raise Refused(f"Heimnetz-HTTPS nicht bereit (HTTP {error.errno or 0}). Bitte App-Log prüfen.") from error
        except Exception as error:
            raise Refused("Heimnetz-HTTPS fehlgeschlagen. IP, Port und nginx prüfen.") from error
    except (Refused, subprocess.TimeoutExpired):
        if old:
            if app == "dockhand":
                command(cmd + ["stop", "dockhand"], 90)
            command(compose(state) + ["up", "-d", "--pull", "never"], 600)
        else:
            command(cmd + ["down"], 90)
        raise
    candidate.replace(state / "compose.json")
    save(state / "settings.json", cfg)
    progress(state, "Installation abgeschlossen. Die Weboberfläche antwortet.", False)


def work(state, prefix):
    pending = state / "pending.json"
    try:
        instruction = load(pending)
        if "approve" in instruction:
            devices(state, instruction["approve"])
            progress(state, "Geräteanfrage bestätigt.", False)
        else:
            deploy(state, instruction, prefix)
    except Refused as exc:
        progress(state, str(exc), False)
        return 1
    except Exception:
        progress(state, "Einrichtung fehlgeschlagen. Compose, Speicher und App-Einstellungen prüfen.", False)
        return 1
    finally:
        pending.unlink(missing_ok=True)
        (state / "candidate.json").unlink(missing_ok=True)
    return 0


def submit(state, prefix, verb, data):
    app = state.name
    with (state / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        check(not active(app), "Ein Auftrag für diese App läuft bereits.")
        check(platform.machine() in ("x86_64", "aarch64"), "AMD64 oder ARM64 erforderlich.")
        check(Path(DOCKER).is_file() and command([DOCKER, "compose", "version"]).returncode == 0,
              "Docker mit Compose v2 wird benötigt. Prüfe Docker unter Updates.")
        old = load(state / "settings.json")
        check(not old or old.get("prefix") == prefix, "Das Docker-Präfix wurde geändert.")
        if verb == "approve":
            check(app == "openclaw" and old and isinstance(data, str) and UUID.fullmatch(data),
                  "Ungültige Kopplungsanfrage.")
            cfg = {"approve": data}
        else:
            cfg = validate(app, data, old)
            cfg["prefix"] = prefix
        pending = state / "pending.json"
        save(pending, cfg)
        progress(state, "Auftrag gestartet.")
        try:
            result = command(["/usr/bin/systemd-run", "--quiet", "--collect", "--unit=" + unit(app),
                              "--property=UMask=0077", "--property=RuntimeMaxSec=4500",
                              "--property=StandardOutput=null", "--property=StandardError=null",
                              "/usr/bin/python3", "-I", "-B", str(HERE / "manager.py"),
                              "work", app, prefix])
            check(result.returncode == 0, "systemd konnte den Auftrag nicht starten.")
        except Exception:
            pending.unlink(missing_ok=True)
            progress(state, "Auftrag konnte nicht gestartet werden.", False)
            raise
    return {"busy": True, "message": "Auftrag gestartet."}


def main():
    os.umask(0o077)
    verb, app, prefix = sys.argv[1:]
    check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", prefix), "Ungültiges Präfix.")
    state = prepare(app)
    if verb == "work":
        return work(state, prefix)
    if verb == "status":
        result = report(state)
    else:
        check(verb in ("install", "approve"), "Unbekannte Aktion.")
        result = submit(state, prefix, verb, json.load(sys.stdin))
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refused as error:
        print(json.dumps(str(error)))
        sys.exit(1)
    except Exception:
        print(json.dumps("App-Verwaltung nicht erreichbar. Docker und systemd prüfen."))
        sys.exit(1)
