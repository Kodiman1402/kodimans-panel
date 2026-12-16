"""Hermes SSH sandbox, gateway and authenticated dashboard (no Docker-in-Docker)."""

import base64
import hashlib
import hmac
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


# Multi-platform manifest lists, not the digest of a single CPU architecture.
DIGESTS = {
    "gateway": "36c0ae6554a97684d59e9bcb925b5d244d92a8bf7dac7751a0ee4f36c8957fea",
    "dashboard": "f112d9ac2dbf938be3da1a0e28d87bee1ea4b12855d51e949c9dca5091968b9b",
    "sandbox": "ed6045afed9cb522737b7f77169be7a779a9834780aa7227884a4b44aaaadb9d",
}


def _keypair(state):
    """Keep the internal key outside the shared dashboard data volume."""
    path = state / "hermes_ed25519"
    if not path.exists():
        with TemporaryDirectory(dir=state) as work:
            temp = Path(work) / "key"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hermes", "-f", str(temp)],
                check=True, timeout=15, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            temp.chmod(0o600)
            temp.replace(path)
    public = subprocess.run(
        ["ssh-keygen", "-y", "-f", str(path)], timeout=15, check=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout.decode("ascii").strip()
    return path.read_text(encoding="ascii"), public


def _basic_auth(password, private):
    # Per-instance salt. Rotating the password also invalidates existing cookies.
    salt = hmac.digest(private.encode(), b"hermes dashboard salt", "sha256")[:16]
    key = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    encoded = "$".join(base64.b64encode(x).decode("ascii") for x in (salt, key))
    secret = hmac.digest(private.encode(), b"hermes dashboard session:" + key, "sha256")
    return {
        "HERMES_DASHBOARD_BASIC_AUTH_USERNAME": "admin",
        "HERMES_DASHBOARD_BASIC_AUTH_PASSWORD_HASH": "scrypt$16384$8$1$" + encoded,
        "HERMES_DASHBOARD_BASIC_AUTH_SECRET": secret.hex(),
    }


def build(cfg: dict, state: Path) -> dict:
    provider = cfg["provider"]
    token = cfg.get("telegram_token", "")
    user = cfg.get("telegram_user", "")
    if provider not in ("openai", "anthropic", "openrouter") or not cfg["api_key"]:
        raise ValueError("Hermes benötigt einen Anbieter und API-Schlüssel.")
    if not cfg["password"] or not re.fullmatch(r"[a-zA-Z0-9._:/~+-]{1,180}", cfg["model"]):
        raise ValueError("Hermes benötigt Passwort und gültige Modell-ID.")
    if bool(token) != bool(user) or (user and not re.fullmatch(r"[1-9][0-9]{0,19}", user)):
        raise ValueError("Telegram benötigt Bot-Token und eine numerische Benutzer-ID.")

    private, public = _keypair(state)

    def service(tag):
        return {
            "image": f"mwaeckerlin/hermes:{tag}@sha256:{DIGESTS[tag]}",
            "security_opt": ["no-new-privileges:true"],
            "restart": "unless-stopped",
        }

    sandbox = {
        **service("sandbox"),
        "environment": {"HERMES_SANDBOX_SSH_PUBLIC_KEY": public},
        "volumes": ["hermes-workspace:/home/somebody"],
        "networks": ["gateway-sandbox"],
        "pids_limit": 256,
    }
    gateway = {
        **service("gateway"),
        "init": True,
        "depends_on": {"hermes-sandbox": {"condition": "service_healthy"}},
        "environment": {
            "HERMES_SANDBOX_SSH_PRIVATE_KEY": private,
            "HERMES_DEFAULT_MODEL": cfg["model"],
            "HERMES_API_SERVER_ALIAS": "hermes-gateway-api",
            "API_SERVER_ENABLED": "true",
            "GATEWAY_ALLOW_ALL_USERS": "false",
            provider.upper() + "_API_KEY": cfg["api_key"],
        },
        "volumes": ["hermes-data:/opt/data"],
        "networks": {
            "gateway-sandbox": {},
            "dashboard-gateway": {"aliases": ["hermes-gateway-api"]},
        },
    }
    if token:
        gateway["environment"].update(TELEGRAM_BOT_TOKEN=token, TELEGRAM_ALLOWED_USERS=user)
    dashboard = {
        **service("dashboard"),
        # s6 must remain PID 1. Wait until the gateway has initialized the data volume.
        "depends_on": {"hermes-gateway": {"condition": "service_healthy"}},
        "command": ["dashboard", "--host", "0.0.0.0"],
        "environment": {
            "HERMES_HOME": "/opt/data",
            "GATEWAY_HEALTH_URL": "http://hermes-gateway:8642",
            **_basic_auth(cfg["password"], private),
        },
        "ports": [f"{cfg['bind']}:{cfg['port']}:9119"],
        "volumes": ["hermes-data:/opt/data"],
        "networks": ["dashboard-gateway"],
    }
    return {
        "services": {
            "hermes-sandbox": sandbox,
            "hermes-gateway": gateway,
            "hermes-dashboard": dashboard,
        },
        "volumes": {"hermes-workspace": {}, "hermes-data": {}},
        "networks": {"gateway-sandbox": {}, "dashboard-gateway": {}},
    }
