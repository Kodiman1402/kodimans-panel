"""Per-app HTTPS on one directly connected private IPv4. Docker stays on loopback."""
import hashlib
import http.client
import ipaddress
import json
import os
import ssl
import subprocess
import tempfile
import time

PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def addresses():
    result = {}
    try:
        data = subprocess.check_output(["/usr/sbin/ip", "-j", "-4", "addr", "show", "up"],
                                       timeout=4, stderr=subprocess.DEVNULL)
        for link in json.loads(data):
            if link["ifname"].startswith(("docker", "br-", "veth", "virbr")):
                continue
            for addr in link.get("addr_info", []):
                ip = ipaddress.ip_interface(f"{addr['local']}/{addr['prefixlen']}")
                if any(ip.network.subnet_of(net) for net in PRIVATE):
                    result[str(ip.ip)] = str(ip.network)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return result


def fingerprint(state):
    cert = (state / "lan.crt").read_text()
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest().upper()


def config(ip, subnet, port, app):
    # Browsers share cookies across ports. Strip panel credentials before proxying.
    maps = ""
    source = "$http_cookie"
    for name in ("rp_session", "rp_csrf", "rp_pending", "dockhand_session" if app != "dockhand" else ""):
        if not name:
            continue
        target = "$without_" + name
        maps += (f'map {source} {target} {{ default {source}; '
                 f'"~^(?<a_{name}>.*; *)?{name}=[^;]*;? *(?<b_{name}>.*)$" '
                 f'"$a_{name}$b_{name}"; }}\n')
        source = target
    # OpenClaw treats forwarded headers from an unregistered proxy as an
    # authentication failure. Keep the Docker peer untrusted for both paths.
    empty = '""'
    forwarding = '\n'.join(
        f'proxy_set_header {header} {value if app != "openclaw" else empty};'
        for header, value in (("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", "$http_host"),
                              ("X-Forwarded-For", "$remote_addr"), ("X-Real-IP", "$remote_addr"))
    )
    return f"""daemon off;
pid /tmp/lan.pid;
error_log stderr warn;
events {{}}
http {{
 access_log off;
 client_body_temp_path /tmp/body;
 proxy_temp_path /tmp/proxy;
 fastcgi_temp_path /tmp/fastcgi;
 uwsgi_temp_path /tmp/uwsgi;
 scgi_temp_path /tmp/scgi;
 {maps}
 map $http_upgrade $connection_upgrade {{ default upgrade; '' close; }}
 server {{
  listen {ip}:{port} ssl;
  ssl_certificate lan.crt;
  ssl_certificate_key lan.key;
  ssl_protocols TLSv1.2 TLSv1.3;
  allow {subnet};
  deny all;
  if ($host != {ip}) {{ return 403; }}
  location / {{
   proxy_pass http://127.0.0.1:{port};
   proxy_http_version 1.1;
   proxy_set_header Host $http_host;
   proxy_set_header Cookie {source};
   proxy_set_header Forwarded "";
   {forwarding}
   proxy_set_header Upgrade $http_upgrade;
   proxy_set_header Connection $connection_upgrade;
   proxy_read_timeout 3600s;
   proxy_buffering off;
   client_max_body_size 100m;
  }}
 }}
}}
"""


def apply(state, cfg):
    ip = cfg.get("lan_ip")
    unit = "kodimans-lan@" + state.name + ".service"
    files = [state / name for name in ("lan.conf", "lan.crt", "lan.key")]
    conf, cert, key = files
    if not ip and not conf.exists():
        return

    def run(*args):
        subprocess.run(args, check=True, timeout=30, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def ctl(*args):
        run("/usr/bin/systemctl", *args, unit)

    with tempfile.TemporaryDirectory(dir=state) as work:
        from pathlib import Path
        temp = Path(work)
        if ip:
            subnet = addresses()[ip]
            port = cfg["port"]
            (temp / conf.name).write_text(config(ip, subnet, port, state.name))
            if not (key.exists() and cert.exists() and
                    subprocess.call(["openssl", "x509", "-in", str(cert), "-checkend", "604800",
                                     "-noout"], stdout=subprocess.DEVNULL) == 0 and
                    f"IP Address:{ip}" == subprocess.check_output(["openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"], text=True).splitlines()[-1].strip()):
                run("/usr/bin/openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-x509", "-days", "365", "-subj", "/CN=" + ip,
                    "-addext", "subjectAltName=IP:" + ip, "-addext", "basicConstraints=critical,CA:FALSE",
                    "-keyout", str(temp / key.name), "-out", str(temp / cert.name))
        previous = {p: p.read_bytes() for p in files if p.exists()}
        try:
            if not ip:
                ctl("disable", "--now")
                conf.unlink()
                return
            for path in files:
                candidate = temp / path.name
                if candidate.exists():
                    os.replace(candidate, path)
            ctl("restart")
            ctx = ssl.create_default_context(cafile=str(cert))
            status = 0
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                conn = http.client.HTTPSConnection(ip, port, context=ctx, timeout=2)
                try:
                    conn.request("GET", "/")
                    status = conn.getresponse().status
                    if status == 200 or (state.name != "openclaw" and status in (301, 302, 303, 307, 308, 401)):
                        ctl("enable")
                        return
                except (OSError, http.client.HTTPException):
                    pass
                finally:
                    conn.close()
                time.sleep(1)
            raise TimeoutError(status, "HTTPS failed")
        except Exception:
            for path in files:
                if path in previous:
                    path.write_bytes(previous[path])
                else:
                    path.unlink(missing_ok=True)
            if conf in previous:
                ctl("enable")
                ctl("restart")
            else:
                ctl("disable", "--now")
            raise
