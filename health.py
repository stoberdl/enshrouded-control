"""Healthy/down per app, read by the Discord bot through control.py.

Jellyfin also gives library totals (never
titles) and the VPN and downloader are listed separately. Each app rolls up its internal parts here, so nothing reveals what those parts are,
which cameras are on, addresses, timing or load. Add new things to GROUPS, not to the output.
"""
import json
import os
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CACHE_S = 30
_cache = {"t": 0.0, "data": None}
_lock = threading.Lock()
_http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
HA_HOST = Path("/mnt/d/lightd/data/ha.host")
LAN_IP = "192.168.1.69"


def run(*cmd, env=None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5, env=env).stdout.strip()
    except Exception:
        return ""


def http_ok(url, any_reply=False):
    try:
        with _http.open(url, timeout=4) as r:
            return 200 <= r.status < 300
    except urllib.error.HTTPError as e:
        return any_reply and e.code < 500
    except Exception:
        return False


def unit_active(name):
    return run("systemctl", "is-active", name) == "active"


def timer_ok(timer, service):
    return unit_active(timer) and run("systemctl", "show", service, "-p", "Result", "--value") in ("success", "")


def jellyfin():
    ip = run("tailscale", "ip", "-4").splitlines()
    return bool(ip) and http_ok(f"http://{ip[0]}:8096/System/Info/Public")


def _api(req, timeout=5):
    with _http.open(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def tunnel_ok():
    """The downloader is bound to the VPN tunnel only, so DHT peers mean the tunnel really passes traffic."""
    base = "http://127.0.0.1:8080/api/v2"
    head = {"Referer": "http://127.0.0.1:8080"}
    pw = (Path.home() / ".config/media/qbittorrent.pass").read_text().strip()
    body = urllib.parse.urlencode({"username": "admin", "password": pw}).encode()
    jar = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())
    jar.open(urllib.request.Request(base + "/auth/login", body, head), timeout=5).read()
    with jar.open(urllib.request.Request(base + "/transfer/info", headers=head), timeout=5) as r:
        t = json.load(r)
    return t.get("connection_status") != "disconnected" and t.get("dht_nodes", 0) > 0


_jf = {"token": None}


def library():
    """Library totals, read as the playback-only user. Titles are never read."""
    ip = run("tailscale", "ip", "-4").splitlines()[0]
    base = f"http://{ip}:8096"
    auth = 'MediaBrowser Client="health", Device="control", DeviceId="apartment-health", Version="1"'
    def counts():
        h = {"Authorization": auth + f', Token="{_jf["token"]}"'}
        return json.loads(_api(urllib.request.Request(base + "/Items/Counts", headers=h)))
    if _jf["token"]:
        try:
            c = counts()
            return {"movies": c.get("MovieCount", 0), "shows": c.get("SeriesCount", 0), "episodes": c.get("EpisodeCount", 0)}
        except urllib.error.HTTPError:
            _jf["token"] = None
    pw = (Path.home() / ".config/media/jellyfin-viewer.pass").read_text().strip()
    login = urllib.request.Request(base + "/Users/AuthenticateByName", json.dumps({"Username": "viewer", "Pw": pw}).encode(),
                                   {"Authorization": auth, "Content-Type": "application/json"})
    _jf["token"] = json.loads(_api(login))["AccessToken"]
    c = counts()
    return {"movies": c.get("MovieCount", 0), "shows": c.get("SeriesCount", 0), "episodes": c.get("EpisodeCount", 0)}


def tailscale():
    try:
        return json.loads(run("tailscale", "status", "--json")).get("BackendState") == "Running"
    except ValueError:
        return False


def share():
    try:
        socket.create_connection((LAN_IP, 445), timeout=4).close()
        return True
    except OSError:
        return False


def media_widget():
    env = dict(os.environ, XDG_RUNTIME_DIR=f"/run/user/{os.getuid()}")
    return run("systemctl", "--user", "is-active", "mediaagent", env=env) == "active"


def collect(server_pids, enabled):
    groups = {
        "lights": [
            lambda: http_ok("http://127.0.0.1:8790/api/config"),
            lambda: http_ok("http://127.0.0.1:8787/healthz"),
            lambda: timer_ok("daily-scene.timer", "daily-scene.service"),
            lambda: timer_ok("vesync.timer", "vesync.service"),
        ],
        "home_assistant": [lambda: http_ok(f"http://{HA_HOST.read_text().strip()}/", any_reply=True)],
        "dogcam": [lambda: unit_active("dogcam")],
        "game_server": [
            lambda: bool(server_pids()) or not enabled(),
            lambda: http_ok("http://127.0.0.1:8792/"),
            lambda: unit_active("wg-quick@ensrelay"),
        ],
        "jellyfin": [jellyfin, tailscale],
        "media_vpn": [tunnel_ok],
        "downloader": [lambda: http_ok("http://127.0.0.1:8080/", any_reply=True)],
        "system": [
            share,
            media_widget,
            lambda: unit_active("apartment-watchdog.timer"),
            lambda: not run("systemctl", "--failed", "--no-legend", "--plain"),
        ],
    }
    def safe(fn):
        try:
            return bool(fn())
        except Exception:
            return False
    with ThreadPoolExecutor(max_workers=6) as pool:
        apps = {k: "healthy" if all(pool.map(safe, v)) else "down" for k, v in groups.items()}
    overall = "all healthy" if "down" not in apps.values() else "problems"
    if apps["jellyfin"] == "healthy":
        try:
            apps["jellyfin"] = {"status": "healthy", **library()}
        except Exception:
            apps["jellyfin"] = {"status": "healthy", "library": "counts unavailable"}
    return {"overall": overall, "apps": apps}


def report(server_pids, enabled):
    with _lock:
        if _cache["data"] is None or time.time() - _cache["t"] > CACHE_S:
            _cache.update(data=collect(server_pids, enabled), t=time.time())
        return _cache["data"]


if __name__ == "__main__":
    print(json.dumps(collect(lambda: [1], lambda: True)))
