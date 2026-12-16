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
    ips = invoke("status")["lan_ips"]
    assert "192.168.241.1" in ips
    for port in (17895, 17896):
        cfg["lan_ip"] = "192.168.241.1" if port == 17895 else ""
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
        assert result["lan_ip"] == cfg["lan_ip"]
        assert bool(result.get("fingerprint")) == bool(cfg["lan_ip"])
        client = ["ip", "netns", "exec", "client", "curl", "--noproxy", "*", "--silent",
                  "--show-error", "--max-time", "8", "--cacert", str(state / "lan.crt"),
                  "-o", "/dev/null", "-w", "%{http_code}", "https://192.168.241.1:17895/"]
        if cfg["lan_ip"]:
            status = subprocess.check_output(client)
            if app == "openclaw":
                assert status == b"200", status
                assert subprocess.check_output(client + ["-H", "X-Forwarded-For: 192.168.241.2"]) == b"200"
            else:
                assert status in (b"200", b"301", b"302", b"303", b"307", b"308", b"401")
            assert subprocess.check_output(client + ["-H", "Host: wrong.invalid"]) == b"403"
            print("LAN HTTPS, host validation and SSH loopback target OK")
        else:
            assert subprocess.run(client, capture_output=True).returncode == 7
            print("LAN listener removed, loopback still available")
        assert manager.load(state / "settings.json")["password"] == cfg["password"]
        services = subprocess.check_output(manager.compose(state) +
            ["ps", "--services", "--status", "running"], text=True).split()
        assert len(services) == (3 if app == "hermes" else 1), services
        if app == "openclaw":
            assert "pairing" in result, result["message"]
finally:
    subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}} {{.Status}}"])
