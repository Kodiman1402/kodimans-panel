import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import dockhand
import openclaw


class GatewayTests(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.state = Path(state.name)
        self.cfg = dict(bind="127.0.0.1", port=8591, password="fixture-secret$123",
                        provider="openrouter", model="anthropic/test", api_key="fixture-key")

    def test_isolated_setup(self):
        services = dockhand.build(self.cfg, self.state)["services"]
        setup, main = services["dockhand-init"], services["dockhand"]
        self.assertEqual(main["depends_on"]["dockhand-init"]["condition"],
                         "service_completed_successfully")
        self.assertEqual(setup["network_mode"], "none")
        self.assertNotIn("ports", setup)
        self.assertEqual(main["ports"], ["127.0.0.1:8591:3000"])
        self.assertNotIn(self.cfg["password"], str(main))
        self.assertEqual(main["volumes"], setup["volumes"])
        self.assertNotIn("docker.sock", str(services))
        services = dockhand.build(dict(self.cfg, socket=True), self.state)["services"]
        self.assertNotIn("docker.sock", str(services["dockhand-init"]))
        self.assertFalse(services["dockhand"]["volumes"][1]["bind"]["create_host_path"])

    def test_images_and_secrets(self):
        for app in (dockhand, openclaw):
            for service in app.build(self.cfg, self.state)["services"].values():
                self.assertRegex(service["image"], r"@sha256:[a-f0-9]{64}$")
                self.assertNotIn("platform", service)
                self.assertNotIn("privileged", service)
                for key in ("password", "api_key"):
                    self.assertNotIn(self.cfg[key], str(service.get("command")))

    def test_models_and_origins(self):
        for provider in ("openrouter", "anthropic", "openai"):
            cfg = dict(self.cfg, provider=provider, model=provider + "/test")
            service = openclaw.build(cfg, self.state)["services"]["openclaw"]
            env = service["environment"]
            self.assertEqual(env["PANEL_MODEL"], cfg["model"])
            self.assertEqual(env[provider.upper() + "_API_KEY"], cfg["api_key"])
            self.assertEqual(service["ports"], ["127.0.0.1:8591:18789"])
            self.assertNotIn("docker.sock", str(service))
        for origin in ("*", "https://*", "http://host", "https://user@host", "https://host/foo"):
            with self.assertRaises(ValueError):
                openclaw.build(dict(self.cfg, origin=origin), self.state)

    @unittest.skipUnless(shutil.which("node"), "Node required to simulate gateway configuration")
    def test_persistent_configuration(self):
        cfg = dict(self.cfg, origin="https://chat.example/")
        service = openclaw.build(cfg, self.state)["services"]["openclaw"]
        path = self.state / "openclaw.json"
        path.write_text('{"agents":{"defaults":{"workspace":"existing"}}}')
        env = dict(os.environ, **service["environment"])
        env["OPENCLAW_CONFIG_PATH"] = str(path)
        code = "process.execve = () => {};\n" + service["command"][-1]
        for _ in range(2):
            subprocess.run(["node", "--input-type=module", "-e", code], env=env, check=True)
        config = json.loads(path.read_text())
        self.assertEqual(config["gateway"]["auth"], {"mode": "password"})
        self.assertEqual(config["gateway"]["controlUi"]["allowedOrigins"], [
            "http://localhost:8591", "http://127.0.0.1:8591", "https://chat.example"])
        defaults = config["agents"]["defaults"]
        self.assertEqual(defaults["workspace"], "existing")
        self.assertEqual(defaults["model"]["primary"], "openrouter/anthropic/test")
        self.assertNotIn(cfg["password"], path.read_text())
        self.assertNotIn(cfg["api_key"], path.read_text())

    @unittest.skipUnless(shutil.which("node"), "Node required to simulate Dockhand setup")
    def test_authentication(self):
        # Replace the child server and fetch with in-memory doubles. No Docker or network.
        mock = """
import { EventEmitter } from 'node:events';
function spawn() {
  const server = new EventEmitter();
  server.exitCode = null;
  server.kill = () => server.emit('close');
  return server;
}
let enabled = process.env.SCENARIO === 'existing';
globalThis.fetch = async (url, opts) => {
  const path = new URL(url).pathname;
  console.log(opts.method, path);
  if (path === '/api/auth/session') return Response.json({authEnabled:enabled});
  if (path === '/api/users') {
    if (enabled) return Response.json({}, {status:401});
    if (opts.method === 'POST') return Response.json({isAdmin:true});
    return Response.json(process.env.SCENARIO === 'unsafe' ? [{}] : []);
  }
  if (path === '/api/auth/settings') enabled = JSON.parse(opts.body).authEnabled;
  return Response.json({success:process.env.SCENARIO !== 'badlogin'});
};
"""
        code = dockhand.INIT.replace("import { spawn } from 'node:child_process';", mock)
        for case in ("fresh", "existing", "unsafe", "badlogin"):
            result = subprocess.run(["node", "--input-type=module", "-e", code],
                                    env=dict(os.environ, SCENARIO=case, PANEL_PASSWORD=self.cfg["password"]),
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode == 0, case in ("fresh", "existing"), result.stderr)
            self.assertEqual("POST /api/auth/login" in result.stdout, case in ("fresh", "badlogin"))
            self.assertEqual("POST /api/users" in result.stdout, case in ("fresh", "badlogin"))
            self.assertNotIn(self.cfg["password"], result.stderr + result.stdout)
