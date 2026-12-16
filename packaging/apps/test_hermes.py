import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import hermes


class HermesTests(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.state = Path(state.name)
        self.cfg = dict(
            bind="127.0.0.1", port=9123, provider="openrouter",
            api_key="fixture-key", model="openai/gpt-4.1", password="fixture-passphrase",
        )

    def test_isolated_services(self):
        services = hermes.build(self.cfg, self.state)["services"]
        gateway = services["hermes-gateway"]
        dashboard = services["hermes-dashboard"]
        sandbox = services["hermes-sandbox"]
        self.assertNotIn("ports", gateway)
        self.assertNotIn("ports", sandbox)
        self.assertFalse(set(sandbox["networks"]) & set(dashboard["networks"]))
        self.assertEqual(dashboard["ports"], ["127.0.0.1:9123:9119"])
        self.assertNotIn("init", dashboard)
        self.assertNotIn("fixture-passphrase", json.dumps(services))
        self.assertEqual(gateway["environment"]["OPENROUTER_API_KEY"], "fixture-key")
        for svc in [dashboard, sandbox]:
            self.assertNotIn("fixture-key", json.dumps(svc))
            self.assertNotIn("BEGIN OPENSSH PRIVATE", json.dumps(svc))
        for svc in services.values():
            self.assertRegex(svc["image"], r"^mwaeckerlin/hermes:\w+@sha256:[a-f0-9]{64}$")
            self.assertNotIn("privileged", svc)
            self.assertNotIn("docker.sock", json.dumps(svc))

    def test_basic_auth_rotation_and_idempotence(self):
        first = hermes.build(self.cfg, self.state)
        self.assertTrue(first == hermes.build(self.cfg, self.state))
        auth = first["services"]["hermes-dashboard"]["environment"]
        scheme, n, r, p, salt, digest = auth["HERMES_DASHBOARD_BASIC_AUTH_PASSWORD_HASH"].split("$")
        self.assertEqual(scheme, "scrypt")
        actual = hashlib.scrypt(self.cfg["password"].encode(), salt=base64.b64decode(salt),
                                n=int(n), r=int(r), p=int(p), dklen=32)
        self.assertEqual(actual, base64.b64decode(digest))
        second = hermes.build(dict(self.cfg, password="another-password"), self.state)
        changed = second["services"]["hermes-dashboard"]["environment"]
        self.assertNotEqual(auth["HERMES_DASHBOARD_BASIC_AUTH_SECRET"],
                            changed["HERMES_DASHBOARD_BASIC_AUTH_SECRET"])

    def test_telegram_and_provider(self):
        cfg = dict(self.cfg, telegram_token="fake-bot", telegram_user="123", provider="anthropic")
        env = hermes.build(cfg, self.state)["services"]["hermes-gateway"]["environment"]
        self.assertEqual(env["TELEGRAM_ALLOWED_USERS"], "123")
        self.assertEqual(env["ANTHROPIC_API_KEY"], "fixture-key")
        self.assertNotIn("OPENROUTER_API_KEY", env)
        for change in (dict(telegram_token="fake"), dict(telegram_user="abc"),
                       dict(model='a"\nb: true'), dict(provider="unknown"), dict(password="")):
            with self.assertRaises(ValueError):
                hermes.build(dict(self.cfg, **change), self.state)


if __name__ == "__main__":
    unittest.main()
