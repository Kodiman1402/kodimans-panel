"""Run on disposable native Linux runners only. No real accounts or host socket mounts."""
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path
import manager

app = sys.argv[1]
state = manager.ROOT / app
assert not state.exists()
cfg = dict(app=app, port=17895, bind="127.0.0.1", provider="openai", model="gpt-4o-mini",
           socket=False, password="A7!$" + secrets.token_hex(18), origin="", telegram_user="",
           telegram_token="", api_key="" if app == "dockhand" else "test-" + secrets.token_hex(24))


def invoke(verb):
    wrapper = []
    if verb == "install":
        wrapper = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                   "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes",
                   "-p", "NoNewPrivileges=yes", "-p", "PrivateDevices=yes",
                   "-p", "ReadWritePaths=/var/lib/paneld", "-p", "RestrictNamespaces=yes",
                   "-p", "SystemCallFilter=@system-service",
                   "-p", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"]
    proc = subprocess.run(wrapper + ["python3", "-I", "-B", "/usr/lib/kodimans-panel/apps/manager.py",
                           verb, app, "web-"], input=json.dumps(cfg), text=True, stdout=subprocess.PIPE)
    assert cfg["password"] not in proc.stdout
    assert not cfg["api_key"] or cfg["api_key"] not in proc.stdout
    assert not proc.returncode, proc.stdout
    return json.loads(proc.stdout)


try:
    for port in (17895, 17896):
        cfg["port"] = port
        assert invoke("install")["busy"]
        last = ""
        while True:
            result = invoke("status")
            if result["message"] != last:
                last = result["message"]
                print(last)
            if not result["busy"]:
                break
            time.sleep(3)
        assert result["configured"] and result["port"] == port
        assert manager.probe(app, port)
        assert manager.load(state / "settings.json")["password"] == cfg["password"]
        services = subprocess.check_output(manager.compose(state) +
            ["ps", "--services", "--status", "running"], text=True).split()
        assert len(services) == (3 if app == "hermes" else 1), services
        if app == "openclaw":
            assert "pairing" in result, result["message"]
finally:
    subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}} {{.Status}}"])
