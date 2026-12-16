import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import manager


class ManagerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name) / "openclaw"
        self.state.mkdir()
        self.cfg = dict(app="openclaw", lan_ip="", password="random-test-pass$word", api_key="fixture-key",
                        bind="127.0.0.1", port=18789, model="test", provider="openai", origin="",
                        telegram_user="", telegram_token="", socket=False)

    def test_strict_settings(self):
        for invalid in [dict(app="../x"), dict(volumes=["/"]), dict(socket=True), dict(port=True),
                        dict(port=22), dict(bind="0.0.0.0"), dict(provider="other"), dict(model="x\ny"),
                        dict(origin="http://example.org"), dict(origin="https://example.org/path"),
                        dict(telegram_user="123"), dict(provider="anthropic", api_key="")]:
            with self.assertRaises(manager.Refused):
                manager.validate("openclaw", dict(self.cfg, **invalid), self.cfg)
        self.assertEqual(self.cfg, manager.validate("openclaw",
                         dict(self.cfg, api_key="", password=""), self.cfg))

    @patch.object(manager.lan, "addresses", return_value={"192.168.1.8": "192.168.1.0/24"})
    def test_lan(self, _):
        cfg = manager.validate("openclaw", dict(self.cfg, lan_ip="192.168.1.8"), {})
        service = manager.generate(self.state, cfg, "web-")["services"]["openclaw"]
        self.assertIn("https://192.168.1.8:18789", service["environment"]["PANEL_ORIGINS"])
        self.assertEqual(service["ports"], ["127.0.0.1:18789:18789"])
        for ip in ("192.168.1.9", "8.8.8.8", "192.168.1.8;"):
            with self.assertRaises(manager.Refused):
                manager.validate("openclaw", dict(cfg, lan_ip=ip), {})

    def test_secrets(self):
        path = self.state / "settings.json"
        manager.save(path, self.cfg)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with patch.object(manager, "active", return_value=True):
            result = json.dumps(manager.report(self.state))
        for name in ("password", "api_key"):
            self.assertNotIn(self.cfg[name], result)
            self.assertNotIn(name, result)
        spec = manager.generate(self.state, self.cfg, "web-")
        env = spec["services"]["openclaw"]["environment"]
        self.assertEqual(env["OPENCLAW_GATEWAY_PASSWORD"], "random-test-pass$$word")

    def test_restore_previous_project_after_failed_start(self):
        manager.save(self.state / "settings.json", self.cfg)
        manager.save(self.state / "pending.json", dict(self.cfg, model="new"))
        with patch.object(manager, "command") as command, patch.object(manager, "probe", return_value=False), \
                patch.object(manager.time, "sleep"):
            command.return_value.returncode = 0
            self.assertEqual(manager.work(self.state, "web-"), 1)
        self.assertIn(str(self.state / "compose.json"), command.call_args.args[0])
        self.assertEqual(manager.load(self.state / "settings.json"), self.cfg)
        for file in ("pending.json", "candidate.json"):
            self.assertFalse((self.state / file).exists())
