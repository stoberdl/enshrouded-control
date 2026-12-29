"""Enshrouded server control for the Ubuntu bot VM.

The bot VM is walled off from this laptop by the "Ubuntu VM: block to host"
firewall rules. Port 8791 is the one exception, and only this service listens
there, bound to the VMware NAT address (192.168.1.86) so nothing on the LAN
or behind playit can reach it.

The bot takes instructions from Discord chat, so this API does only a fixed
set of things: status, start/stop/restart, update, read the log, and
read/change whitelisted settings. Group passwords are never returned and
cannot be changed here. Every request needs the bearer token in ./token.

    GET  /status                 running, pid, RAM, uptime, players
    POST /start | /stop | /restart
    POST /update                 stop, SteamCMD update, start (runs in background)
    GET  /log?lines=N            tail of the newest server log
    GET  /settings               config with passwords removed
    POST /settings               JSON patch, e.g. {"slotCount": 8,
                                 "gameSettingsPreset": "Custom",
                                 "gameSettings": {"enemyDamageFactor": 0.5}}
                                 Takes effect on the next restart.
    GET  /game/...               read-only world data (recipes, zones, players,
                                 bases, progress...) from the gameinfo service on
                                 127.0.0.1:8792; GET /game/ lists the paths. Read
                                 gameinfo.py in D:/Games/EnshroudedData for details.
    GET  /health                 up/down for every apartment app, no addresses or
                                 secrets; owner-only on the bot side; see health.py.
    GET  /handoff                HANDOFF_bot.md (how to build the bot side), token
                                 redacted, so the bot's Claude can always read the
                                 current version.
    GET  /note                   AGENT_NOTE.md: one-way Markdown handoff from this
                                 PC to the agent on the VM (token redacted).
"""

import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
SERVER_DIR = Path(r"C:\Games\EnshroudedServer")
EXE = SERVER_DIR / "enshrouded_server.exe"
CONFIG = SERVER_DIR / "enshrouded_server.json"
STEAMCMD = Path(r"D:\Games\steamcmd\steamcmd.exe")
PYTHON = Path(r"D:\Apps\Python312\python.exe")
BIND = ("192.168.1.86", 8791)
TOKEN_FILE = HERE / "token"
IS_WIN = os.name == "nt"
AUDIT = HERE / "audit.log"
QUERY_PORT = 15637
ADDRESS = "203.0.113.10:15637"
NO_WINDOW = 0x08000000 if IS_WIN else 0
NEW_CONSOLE = 0x00000010 if IS_WIN else 0
GAMEINFO = Path(r"D:\Games\EnshroudedData\gameinfo.py")
GAMEINFO_PY = Path(r"D:\Games\EnshroudedData\venv\Scripts\pythonw.exe")
GAMEINFO_URL = "http://127.0.0.1:8792"
if not IS_WIN:
    SERVER_DIR = Path.home() / "Games" / "EnshroudedServer"
    EXE = SERVER_DIR / "enshrouded_server.exe"
    CONFIG = SERVER_DIR / "enshrouded_server.json"
    STEAMCMD = Path("/mnt/d/Games/steamcmd/steamcmd.exe")  # the Windows build, under Wine
    TOKEN_FILE = Path.home() / ".config" / "enshrouded" / "control.token"
    GAMEINFO_PY = Path.home() / ".venvs" / "enshrouded" / "bin" / "python"
    GAMEINFO = Path("/mnt/d/Games/EnshroudedData/gameinfo.py")
# The owner stopped the server. On Linux it stays off, whatever the bot asks,
# until this file exists.
ENABLED_FLAG = Path.home() / ".config" / "enshrouded" / "server-enabled"

# Settings the bot may change. Everything else in the config (ports, paths,
# passwords, permissions, bans) stays as it is.
TOP_LEVEL = {
    "name": lambda v: isinstance(v, str) and 0 < len(v) <= 64,
    "slotCount": lambda v: isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 16,
    "enableVoiceChat": lambda v: isinstance(v, bool),
    "enableTextChat": lambda v: isinstance(v, bool),
    "voiceChatMode": lambda v: v in ("Proximity", "Global"),
    "gameSettingsPreset": lambda v: v in ("Default", "Relaxed", "Hard", "Survival", "Custom"),
}

# One-off final stop: accepted only inside this window, then the service stays silent.
FINAL_AT = 1793840400
FINAL_WINDOW = 900
KEEP_DIR = Path.home() / ".local" / "share" / "enshrouded-keep"
GONE_MARK = KEEP_DIR / "gone"

lock = threading.Lock()
busy = {"what": None}
started_at = {"t": None}


def token() -> str:
    return TOKEN_FILE.read_text(encoding="utf-8").strip()


def audit(msg: str) -> None:
    with AUDIT.open("a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}\n")


def _tasklist(filt: str) -> list[list[str]]:
    out = subprocess.run(["tasklist", "/FI", filt, "/FO", "CSV", "/NH"],
                         capture_output=True, text=True, creationflags=NO_WINDOW).stdout
    return [line.strip('"').split('","') for line in out.splitlines() if line.startswith('"')]


def server_pids() -> list[int]:
    if not IS_WIN:
        pids = []
        for d in Path("/proc").iterdir():
            if d.name.isdigit():
                try:
                    # The game itself, not the xvfb-run and wine wrappers around it.
                    if (d / "comm").read_text().strip().startswith("enshrouded_serv"):
                        pids.append(int(d.name))
                except OSError:
                    pass
        return pids
    return [int(r[1]) for r in _tasklist("IMAGENAME eq enshrouded_server.exe")]


def ram_mb(pid: int) -> int | None:
    if not IS_WIN:
        try:
            return int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * 4096 // 1048576
        except (OSError, ValueError, IndexError):
            return None
    rows = _tasklist(f"PID eq {pid}")
    try:
        return int("".join(c for c in rows[0][4] if c.isdigit())) // 1024
    except (IndexError, ValueError):
        return None


def players() -> dict | None:
    """A2S_INFO on the query port: player count and max, or None if no answer."""
    q = b"\xff\xff\xff\xffTSource Engine Query\x00"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    try:
        s.sendto(q, ("127.0.0.1", QUERY_PORT))
        data, _ = s.recvfrom(4096)
        if data[4:5] == b"A":
            s.sendto(q + data[5:9], ("127.0.0.1", QUERY_PORT))
            data, _ = s.recvfrom(4096)
        i = 6
        for _ in range(4):  # name, map, folder, game
            i = data.index(b"\x00", i) + 1
        return {"players": data[i + 2], "max": data[i + 3]}
    except (OSError, ValueError, IndexError):
        return None
    finally:
        s.close()


def wine_env() -> dict:
    return dict(os.environ, WINEPREFIX=str(Path.home() / ".wine-enshrouded"), WINEARCH="win64",
                WINEDLLOVERRIDES="iphlpapi=n,b", WINEDEBUG="-all")


def start() -> str:
    if server_pids():
        return "already running"
    if not IS_WIN:
        if not ENABLED_FLAG.exists():
            return "the server is switched off by the owner"
        env = wine_env()
        subprocess.Popen(["xvfb-run", "-a", "wine", EXE.name], cwd=SERVER_DIR, env=env, start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started_at["t"] = time.time()
        for _ in range(90):
            time.sleep(1)
            if players() is not None:
                return "started, accepting players"
        return "started, still loading" if server_pids() else "failed to start (see /log)"
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0  # own console, hidden, so stop() can send it Ctrl+C
    subprocess.Popen([str(EXE)], cwd=SERVER_DIR, creationflags=NEW_CONSOLE, startupinfo=si)
    started_at["t"] = time.time()
    for _ in range(60):
        time.sleep(1)
        if players() is not None:
            return "started, accepting players"
    return "started, still loading" if server_pids() else "failed to start (see /log)"


def stop() -> str:
    """Ctrl+C first so the world saves; force-kill only if it hangs."""
    pids = server_pids()
    if not pids:
        return "not running"
    for pid in pids:
        if IS_WIN:
            subprocess.run([str(PYTHON), str(HERE / "ctrlc.py"), str(pid)], creationflags=NO_WINDOW, timeout=15)
        else:
            try:
                os.kill(pid, signal.SIGINT)
            except OSError:
                pass
    for _ in range(45):
        time.sleep(1)
        if not server_pids():
            started_at["t"] = None
            return "stopped cleanly"
    for pid in server_pids():
        if IS_WIN:
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, creationflags=NO_WINDOW)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    time.sleep(3)
    if server_pids():
        return ("FAILED: the server ignored Ctrl+C and could not be killed. It was probably "
                "started as administrator; it needs stopping from an admin prompt once, then "
                "start it again from the bot")
    started_at["t"] = None
    return "did not exit after Ctrl+C in 45 s; force-killed"


def update() -> None:
    try:
        busy["what"] = "updating"
        if not IS_WIN and not ENABLED_FLAG.exists():
            audit("update: refused, the server is switched off by the owner")
            return
        s = stop()
        audit("update: " + s)
        if s.startswith("FAILED"):
            return
        args = ([] if IS_WIN else ["wine"]) + [str(STEAMCMD), "+force_install_dir",
                (str(SERVER_DIR) if IS_WIN else "Z:" + str(SERVER_DIR).replace("/", "\\")), "+login", "anonymous",
                "+app_update", "2278520", "validate", "+quit"]
        kw = {} if IS_WIN else {"env": wine_env()}
        r = subprocess.run(args, capture_output=True, text=True, creationflags=NO_WINDOW, timeout=1800, **kw)
        if r.returncode == 7:  # SteamCMD updated itself; the real run is the second one
            r = subprocess.run(args, capture_output=True, text=True, creationflags=NO_WINDOW, timeout=1800, **kw)
        audit(f"update: steamcmd exit {r.returncode}: {r.stdout.strip().splitlines()[-1:]}")
        audit("update: " + start())
    except Exception as e:
        audit(f"update failed: {e!r}")
    finally:
        busy["what"] = None
        lock.release()


def public_settings() -> dict:
    cfg = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
    for g in cfg.get("userGroups", []):
        g.pop("password", None)
    cfg.pop("password", None)
    return cfg


def _same_type(old, new) -> bool:
    if isinstance(old, bool) or isinstance(new, bool):
        return isinstance(old, bool) and isinstance(new, bool)
    if isinstance(old, (int, float)):
        return isinstance(new, (int, float))
    return isinstance(new, type(old))


def apply_settings(patch: dict) -> tuple[dict, list[str]]:
    cfg = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
    changed, errors = {}, []
    for k, v in patch.items():
        if k == "gameSettings":
            if not isinstance(v, dict):
                errors.append("gameSettings must be an object")
                continue
            gs = cfg.setdefault("gameSettings", {})
            for gk, gv in v.items():
                old = gs.get(gk)
                if old is None:
                    errors.append(f"gameSettings.{gk}: unknown setting")
                elif not _same_type(old, gv):
                    errors.append(f"gameSettings.{gk}: expected {type(old).__name__}")
                elif isinstance(gv, (int, float)) and not isinstance(gv, bool) and not 0 <= gv <= 1e13:
                    errors.append(f"gameSettings.{gk}: out of range")
                elif isinstance(gv, str) and not (gv.isalnum() and len(gv) <= 40):
                    errors.append(f"gameSettings.{gk}: bad value")
                else:
                    gs[gk] = gv
                    changed[f"gameSettings.{gk}"] = gv
        elif k in TOP_LEVEL:
            if TOP_LEVEL[k](v):
                cfg[k] = v
                changed[k] = v
            else:
                errors.append(f"{k}: bad value")
        else:
            errors.append(f"{k}: not changeable from the bot")
    if errors:
        return {}, errors
    if changed:
        shutil.copy2(CONFIG, CONFIG.with_name(f"enshrouded_server.json.bak-{datetime.now():%Y%m%d-%H%M%S}"))
        CONFIG.write_text(json.dumps(cfg, indent="\t"), encoding="utf-8")
    return changed, []


def gameinfo_up() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 8792), timeout=2):
            return True
    except OSError:
        return False


def final_note(text: str) -> None:
    KEEP_DIR.mkdir(parents=True, exist_ok=True)
    with open(KEEP_DIR / "run.log", "a", encoding="utf-8") as f:
        f.write(time.strftime("%F %T ") + text + "\n")


def final_stop(server) -> None:
    """Clean stop, move the install aside, stop answering. Holds the lock throughout."""
    try:
        final_note("final stop: " + stop())
        for _ in range(60):
            if not server_pids():
                break
            time.sleep(5)
        if server_pids():
            final_note("server still running; nothing moved")
            return
        dest = KEEP_DIR / time.strftime("EnshroudedServer-%Y%m%d-%H%M%S")
        SERVER_DIR.rename(dest)
        if ENABLED_FLAG.exists():
            ENABLED_FLAG.rename(KEEP_DIR / "server-enabled.saved")
        GONE_MARK.write_text(str(dest), encoding="utf-8")
        final_note("moved to " + str(dest))
        server.shutdown()
    except Exception as e:
        final_note("final stop failed: %r" % (e,))
    finally:
        busy["what"] = None
        lock.release()


def keep_gameinfo() -> None:
    """Start the read-only data service and bring it back if it ever exits."""
    while True:
        if not gameinfo_up():
            try:
                subprocess.Popen([str(GAMEINFO_PY), str(GAMEINFO)], cwd=GAMEINFO.parent,
                                 creationflags=NO_WINDOW, close_fds=True)
                audit("gameinfo started")
            except OSError as e:
                audit(f"gameinfo start failed: {e}")
            time.sleep(60)  # it takes a few seconds to load; don't stack copies
        time.sleep(30)


def game_proxy(path_and_query: str) -> tuple[int, bytes, str]:
    json_type = "application/json; charset=utf-8"
    try:
        with urllib.request.urlopen(GAMEINFO_URL + path_and_query, timeout=15) as r:
            return r.status, r.read(), r.headers.get("Content-Type", json_type)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), json_type
    except OSError:
        return 503, b'{"error": "gameinfo service not running yet"}', json_type


FOOD_KEY = HERE / "food.key"          # the food log has its own key; the server token does not open it
FOOD_URL = "http://127.0.0.1:8790/api/food/chat"
TODO_URL = "http://127.0.0.1:8790/api/tasks/chat"   # the owner's to-do list, same key (~/Lights/todochat.py)


def food_proxy(path: str, body: bytes, base: str = FOOD_URL) -> tuple[int, bytes]:
    """Two calls only, to the food log on this machine (~/Lights/foodchat.py)."""
    req = urllib.request.Request(base + path, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=240) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except OSError:
        return 503, b'{"detail": "the laptop\'s food log is not running"}'


def log_tail(n: int) -> str:
    logs = sorted((SERVER_DIR / "logs").glob("*.log"), key=lambda p: p.stat().st_mtime)
    if not logs:
        return ""
    lines = logs[-1].read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(lines[-max(1, min(n, 300)):])


class Handler(BaseHTTPRequestHandler):
    def reply(self, code: int, body) -> None:
        text = isinstance(body, str)
        data = body.encode() if text else json.dumps(body, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8" if text else "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authed(self) -> bool:
        if secrets.compare_digest(self.headers.get("Authorization", ""), "Bearer " + token()):
            return True
        self.reply(401, {"error": "missing or wrong token"})
        return False

    def do_GET(self):
        if not self.authed():
            return
        url = urlparse(self.path)
        if url.path == "/health":
            # Not under /game/: the bot's "game" op is open to every chatter, and this is owner-only.
            try:
                import health
                self.reply(200, health.report(server_pids, ENABLED_FLAG.exists))
            except Exception as e:
                self.reply(500, {"error": "health check failed: " + type(e).__name__})
            return
        if url.path == "/game" or url.path.startswith("/game/"):
            code, data, ctype = game_proxy(self.path[len("/game"):] or "/")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if url.path in ("/handoff", "/note"):
            # /note: AGENT_NOTE.md, Markdown handed from this PC to the agent on the VM.
            # Read-only: nothing over HTTP can write it.
            f = HERE / ("HANDOFF_bot.md" if url.path == "/handoff" else "AGENT_NOTE.md")
            md = f.read_text(encoding="utf-8") if f.exists() else "(no note yet)\n"
            data = md.replace(token(), "<already in your ENSHROUDED_TOKEN>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if url.path == "/status":
            pids = server_pids()
            self.reply(200, {
                "running": bool(pids), "pid": pids[0] if pids else None,
                "ram_mb": ram_mb(pids[0]) if pids else None,
                "uptime_min": round((time.time() - started_at["t"]) / 60) if pids and started_at["t"] else None,
                "query": players() if pids else None, "busy": busy["what"], "address": ADDRESS})
        elif url.path == "/settings":
            self.reply(200, public_settings())
        elif url.path == "/log":
            try:
                n = int(parse_qs(url.query).get("lines", ["50"])[0])
            except ValueError:
                n = 50
            self.reply(200, log_tail(n))
        else:
            self.reply(404, {"error": "unknown endpoint"})

    def do_POST(self):
        if self.path in ("/food/read", "/food/act", "/todo/read", "/todo/act"):
            key = FOOD_KEY.read_text().strip() if FOOD_KEY.exists() else ""
            if not key or not secrets.compare_digest(self.headers.get("Authorization", ""), "Bearer " + key):
                return self.reply(401, {"detail": "missing or wrong key"})
            n = int(self.headers.get("Content-Length", 0) or 0)
            if not 0 < n <= 30_000_000:
                return self.reply(413, {"detail": "too big"})
            code, data = food_proxy(self.path[len("/food"):], self.rfile.read(n), FOOD_URL if self.path.startswith("/food") else TODO_URL)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if not self.authed():
            return
        path = urlparse(self.path).path
        if path == "/final" and not IS_WIN and FINAL_AT <= time.time() < FINAL_AT + FINAL_WINDOW:
            if not lock.acquire(blocking=False):
                return self.reply(409, {"error": f"busy: {busy['what'] or 'another request'}"})
            busy["what"] = "stop"
            self.reply(200, {"result": "stopping"})
            threading.Thread(target=final_stop, args=(self.server,), daemon=True).start()
            return
        if path not in ("/start", "/stop", "/restart", "/update", "/settings"):
            return self.reply(404, {"error": "unknown endpoint"})
        if not lock.acquire(blocking=False):
            return self.reply(409, {"error": f"busy: {busy['what'] or 'another request'}"})
        if path == "/update":
            threading.Thread(target=update, daemon=True).start()  # releases the lock
            audit("update requested")
            return self.reply(202, {"result": "update started; poll /status until busy is null"})
        try:
            if path == "/settings":
                n = int(self.headers.get("Content-Length", 0) or 0)
                try:
                    patch = json.loads(self.rfile.read(min(n, 65536)) or b"{}")
                    if not isinstance(patch, dict):
                        raise ValueError
                except ValueError:
                    return self.reply(400, {"error": "body must be a JSON object"})
                changed, errors = apply_settings(patch)
                audit(f"settings {patch} -> changed={changed} errors={errors}")
                return self.reply(400 if errors else 200, {
                    "changed": changed, "errors": errors,
                    "note": "nothing written" if errors else "restart the server to apply"})
            busy["what"] = path[1:]
            if path == "/start":
                result = start()
            elif path == "/stop":
                result = stop()
            else:
                s = stop()
                result = s if s.startswith("FAILED") else f"{s}; {start()}"
            audit(f"{path[1:]}: {result}")
            self.reply(200, {"result": result})
        finally:
            busy["what"] = None
            lock.release()

    def log_message(self, *args):
        pass


def main() -> None:
    while GONE_MARK.exists():  # stay silent, across restarts, until the mark is removed
        time.sleep(3600)
    while True:  # VMnet8 may not be up yet at logon
        try:
            server = ThreadingHTTPServer(BIND, Handler)
            break
        except OSError:
            time.sleep(10)
    if server_pids():
        started_at["t"] = time.time()
    audit("control service started")
    threading.Thread(target=keep_gameinfo, daemon=True).start()
    if not IS_WIN and ENABLED_FLAG.exists() and not server_pids():
        threading.Thread(target=lambda: audit("boot: " + start()), daemon=True).start()
    server.serve_forever()
    server.server_close()
    while True:  # systemd would restart an exit; an idle process keeps the port closed
        time.sleep(3600)


if __name__ == "__main__":
    main()
