"""Initialize Dockhand locally before publishing its management interface."""

from pathlib import Path

IMAGE = "fnsys/dockhand:v1.0.61@sha256:c6ea8aaa6e07625af5eedc4ccabd69527ae7e76e13c6afe25e38c4819cd96f80"

# Only the isolated, short-lived container receives the initial password.
# Never reset or take over an existing installation with disabled auth.
INIT = """
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
const { PANEL_PASSWORD: password, ...env } = process.env;
const origin = 'http://127.0.0.1:3000';
const server = spawn(process.execPath, ['/app/server.js'], {
  env: { ...env, PORT: '3000', HOST: '127.0.0.1', ORIGIN: origin }, stdio: 'ignore'
});
const stopped = new Promise(resolve => server.once('close', resolve));
function request(path, method = 'GET', data) {
  return fetch(origin + '/api/' + path, {
    method, redirect: 'manual', signal: AbortSignal.timeout(10000),
    headers: { origin, 'content-type': 'application/json' },
    body: JSON.stringify(data)
  });
}
async function api(...args) {
  const res = await request(...args);
  if (!res.ok) throw Error();
  return res.json();
}
try {
  let session;
  for (let i = 0; i < 120 && server.exitCode === null; i++) {
    try { session = await api('auth/session'); break; }
    catch { await sleep(500); }
  }
  if (typeof session?.authEnabled !== 'boolean') throw Error();
  const fresh = !session.authEnabled;
  const credentials = { username: 'admin', password };
  if (fresh) {
    const users = await api('users');
    if (!Array.isArray(users) || users.length !== 0 || !password) throw Error();
    const user = await api('users', 'POST', credentials);
    if (!user.isAdmin) throw Error();
    await api('auth/settings', 'PUT', { authEnabled: true });
  }
  if ((await api('auth/session')).authEnabled !== true) throw Error();
  if ((await request('users')).status !== 401) throw Error();
  if (fresh && (await api('auth/login', 'POST', credentials)).success !== true) throw Error();
} catch {
  console.error('Dockhand authentication check failed. Management port remains closed.');
  process.exitCode = 1;
} finally {
  server.kill('SIGTERM');
  const timer = setTimeout(() => server.kill('SIGKILL'), 15000);
  await stopped;
  clearTimeout(timer);
}
"""


def build(cfg: dict, state: Path) -> dict:
    data = "dockhand-data:/app/data"
    setup = {
        "image": IMAGE,
        "network_mode": "none",
        "healthcheck": {"disable": True},
        "volumes": [data],
        "environment": {"PANEL_PASSWORD": cfg["password"]},
        "command": ["node", "--input-type=module", "-e", INIT],
    }
    service = {
        "image": IMAGE,
        "depends_on": {"dockhand-init": {"condition": "service_completed_successfully"}},
        "restart": "unless-stopped",
        "ports": [f"{cfg['bind']}:{cfg['port']}:3000"],
        "volumes": [data],
    }
    if cfg.get("socket") is True:
        service["volumes"].append({
            "type": "bind", "source": "/var/run/docker.sock",
            "target": "/var/run/docker.sock", "bind": {"create_host_path": False},
        })
    return {
        "services": {"dockhand-init": setup, "dockhand": service},
        "volumes": {"dockhand-data": {}},
    }
