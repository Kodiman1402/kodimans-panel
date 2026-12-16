"""Configure the OpenClaw Gateway without interactive onboarding."""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

IMAGE = "openclaw/openclaw:2026.12.13@sha256:9e97ea5550ee4ebfc5074ab11b137a77fbd685058b84813ea335c8205e4ea141"

# Manage the fields offered in the panel. Keep upstream settings, workspace,
# paired clients and credentials across upgrades. Fail closed on parse errors.
INIT = """
import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
const env = process.env;
const path = env.OPENCLAW_CONFIG_PATH;
try {
  let config = {};
  try { config = JSON.parse(fs.readFileSync(path, 'utf8')); }
  catch (err) { if (err.code !== 'ENOENT') throw err; }
  if (!config || typeof config !== 'object' || Array.isArray(config)) throw Error();
  const gateway = config.gateway ??= {};
  gateway.mode = 'local';
  gateway.bind = 'lan';
  gateway.port = 18789;
  gateway.auth = { mode: 'password' };
  gateway.controlUi = { enabled: true, allowedOrigins: JSON.parse(env.PANEL_ORIGINS) };
  config.agents ??= {};
  config.agents.defaults ??= {};
  const model = config.agents.defaults.model;
  config.agents.defaults.model = {
    ...(typeof model === 'object' ? model : {}), primary: env.PANEL_MODEL
  };
  const output = JSON.stringify(config, null, 2) + '\\n';
  const tmp = path + '.' + randomUUID();
  fs.writeFileSync(tmp, output, { mode: 0o600, flag: 'wx' });
  fs.renameSync(tmp, path);
} catch {
  console.error('Cannot initialize OpenClaw. Check persistent configuration and permissions.');
  process.exit(1);
}
process.execve(process.execPath, [process.execPath, '/app/openclaw.mjs', 'gateway'], env);
"""


def build(cfg: dict, state: Path) -> dict:
    provider = cfg["provider"]
    if provider not in ("anthropic", "openai", "openrouter"):
        raise ValueError("Unbekannter OpenClaw-Anbieter")
    port = cfg["port"]
    origins = [f"http://localhost:{port}", f"http://127.0.0.1:{port}"]
    if cfg.get("lan_ip"):
        origins.append(f"https://{cfg['lan_ip']}:{port}")
    origin = cfg.get("origin", "")
    if origin:
        url = urlsplit(origin)
        if (not re.fullmatch(r"https://[A-Za-z0-9.\[\]:-]+/?", origin)
                or not url.hostname or url.port == 0 or url.netloc.endswith(":")):
            raise ValueError("HTTPS-Adresse ohne Pfad angeben")
        origins.append(origin.rstrip("/").lower())
    model = cfg["model"].removeprefix(provider + "/")
    service = {
        "image": IMAGE,
        "restart": "unless-stopped",
        "security_opt": ["no-new-privileges:true"],
        "ports": [f"{cfg['bind']}:{port}:18789"],
        "volumes": [
            "openclaw-data:/home/node/.openclaw",
            "openclaw-config:/home/node/.config/openclaw",
        ],
        "environment": {
            "HOME": "/home/node",
            "OPENCLAW_STATE_DIR": "/home/node/.openclaw",
            "OPENCLAW_CONFIG_DIR": "/home/node/.config/openclaw",
            "OPENCLAW_CONFIG_PATH": "/home/node/.openclaw/openclaw.json",
            "OPENCLAW_WORKSPACE_DIR": "/home/node/.openclaw/workspace",
            "OPENCLAW_GATEWAY_PASSWORD": cfg["password"],
            provider.upper() + "_API_KEY": cfg["api_key"],
            "PANEL_ORIGINS": json.dumps(origins),
            "PANEL_MODEL": provider + "/" + model,
        },
        "command": ["node", "--input-type=module", "-e", INIT],
    }
    return {
        "services": {"openclaw": service},
        "volumes": {"openclaw-data": {}, "openclaw-config": {}},
    }
