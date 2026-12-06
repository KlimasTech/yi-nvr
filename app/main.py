"""Yi-nvr: panel NVR (podgląd siatki kamer przez go2rtc + serwer FTP dla kamer).

Jeden proces: aiohttp (panel + API + proxy do go2rtc), pyftpdlib (wątek),
go2rtc (podproces nasłuchujący wyłącznie na 127.0.0.1).
"""
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import pathlib
import re
import secrets
import shutil
import signal
import sys
import threading
import time
import unicodedata
from urllib.parse import quote, urlsplit, urlunsplit

import aiohttp
from aiohttp import web

APP_DIR = pathlib.Path(__file__).resolve().parent
DATA = pathlib.Path(os.environ.get("NVR_DATA", APP_DIR.parent / "data")).resolve()
FTP_ROOT = DATA / "ftp"
CONF_FILE = DATA / "config.json"
SESS_FILE = DATA / "sessions.json"
G2R_CONF = DATA / "go2rtc.yaml"
G2R_BIN = os.environ.get("GO2RTC_BIN", "go2rtc")
G2R_API = "127.0.0.1:11984"
G2R_RTSP = "127.0.0.1:18554"
WEBRTC_PORT = int(os.environ.get("NVR_WEBRTC_PORT", "8555"))
HTTP_PORT = int(os.environ.get("NVR_PORT", "8099"))
VERSION = "0.1.0"
SESSION_TTL = 30 * 86400
GRIDS = (1, 2, 4, 6, 8)

log = logging.getLogger("yi-nvr")
lock = threading.RLock()


# ───────────────────────── konfiguracja ─────────────────────────
def default_config():
    return {
        "version": 1,
        "auth": {"admin": None, "view": None, "view_required": False},
        "cameras": [],
        "grid": 4,
        "ftp": {
            "enabled": True, "port": 2121, "user": "kamera",
            "pass": secrets.token_urlsafe(9), "pasv_min": 30000,
            "pasv_max": 30009, "public_ip": "",
        },
        "retention": {"days": 14, "max_gb": 50},
    }


def load_config():
    cfg = default_config()
    if CONF_FILE.exists():
        try:
            saved = json.loads(CONF_FILE.read_text("utf8"))
            for k, v in saved.items():
                if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                    cfg[k].update(v)
                else:
                    cfg[k] = v
        except Exception as e:  # uszkodzony plik nie może zablokować startu
            log.error("config.json nieczytelny: %s", e)
            shutil.copy(CONF_FILE, CONF_FILE.with_suffix(".broken"))
    return cfg


def save_config():
    DATA.mkdir(parents=True, exist_ok=True)
    tmp = CONF_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(CFG, indent=1, ensure_ascii=False), "utf8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, CONF_FILE)


CFG = {}


# ───────────────────────── hasła i sesje ─────────────────────────
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000)
    return {"salt": salt, "hash": h.hex()}


def check_pw(pw, rec):
    if not rec:
        return False
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(rec["salt"]), 200_000)
    return hmac.compare_digest(h.hex(), rec["hash"])


SESS = {}  # token -> {role, exp}


def load_sessions():
    try:
        d = json.loads(SESS_FILE.read_text("utf8"))
        now = time.time()
        SESS.update({k: v for k, v in d.items() if v["exp"] > now})
    except Exception:
        pass


def save_sessions():
    try:
        tmp = SESS_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(SESS), "utf8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, SESS_FILE)
    except OSError as e:
        log.warning("zapis sesji: %s", e)


def new_session(role):
    tok = secrets.token_urlsafe(32)
    SESS[tok] = {"role": role, "exp": time.time() + SESSION_TTL}
    save_sessions()
    return tok


def drop_sessions(role=None, keep=None):
    for k in [k for k, v in SESS.items() if k != keep and (role is None or v["role"] == role)]:
        del SESS[k]
    save_sessions()


FAILS = {}  # ip -> (liczba, do kiedy)


def role_of(request):
    """admin / view / None (z uwzględnieniem wyłączonego hasła podglądu)."""
    tok = request.cookies.get("ynvr")
    s = SESS.get(tok)
    if s and s["exp"] > time.time():
        return s["role"]
    if not CFG["auth"]["view_required"] and CFG["auth"]["admin"]:
        return "view"
    return None


def need(request, level):
    r = role_of(request)
    if level == "admin":
        if r != "admin":
            raise web.HTTPForbidden(text=json.dumps({"error": "Wymagane hasło administratora"}),
                                    content_type="application/json") if r else \
                web.HTTPUnauthorized(text=json.dumps({"error": "Zaloguj się"}),
                                     content_type="application/json")
    elif r is None:
        raise web.HTTPUnauthorized(text=json.dumps({"error": "Zaloguj się"}),
                                   content_type="application/json")
    return r


def jerr(msg, status=400):
    return web.json_response({"error": msg}, status=status)


@web.middleware
async def mw(request, handler):
    if request.method in ("POST", "PUT", "DELETE"):
        org = request.headers.get("Origin")
        if org and urlsplit(org).netloc != request.host:
            return jerr("Niedozwolone źródło żądania", 403)
        if request.content_length and "json" not in request.content_type:
            return jerr("Oczekiwano JSON", 415)
    try:
        resp = await handler(request)
    except web.HTTPException as e:
        if request.path.startswith("/api/") and not e.text:
            return jerr(e.reason, e.status)
        raise
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


async def body(request):
    try:
        d = await request.json()
    except Exception:
        raise web.HTTPBadRequest(text=json.dumps({"error": "Niepoprawny JSON"}),
                                 content_type="application/json")
    if not isinstance(d, dict):
        raise web.HTTPBadRequest(text=json.dumps({"error": "Oczekiwano obiektu"}),
                                 content_type="application/json")
    return d


# ───────────────────────── sesja / logowanie ─────────────────────────
async def h_session(request):
    a = CFG["auth"]
    return web.json_response({
        "role": role_of(request), "setup": a["admin"] is None,
        "view_required": a["view_required"], "version": VERSION,
        "grid": CFG["grid"], "grids": GRIDS,
    })


def set_cookie(resp, tok):
    resp.set_cookie("ynvr", tok, max_age=SESSION_TTL, httponly=True, samesite="Strict", path="/")


async def h_setup(request):
    if CFG["auth"]["admin"]:
        return jerr("Hasło administratora jest już ustawione", 403)
    pw = str((await body(request)).get("password", ""))
    if len(pw) < 6:
        return jerr("Hasło musi mieć co najmniej 6 znaków")
    with lock:
        CFG["auth"]["admin"] = hash_pw(pw)
        save_config()
    resp = web.json_response({"ok": True, "role": "admin"})
    set_cookie(resp, new_session("admin"))
    return resp


async def h_login(request):
    ip = request.remote or "?"
    n, until = FAILS.get(ip, (0, 0))
    if until > time.time():
        return jerr("Za dużo prób. Spróbuj za %d s" % (until - time.time()), 429)
    pw = str((await body(request)).get("password", ""))
    a = CFG["auth"]
    role = None
    if check_pw(pw, a["admin"]):
        role = "admin"
    elif a["view_required"] and check_pw(pw, a["view"]):
        role = "view"
    if not role:
        n += 1
        FAILS[ip] = (n, time.time() + (30 if n >= 5 else 0))
        await asyncio.sleep(1)
        return jerr("Nieprawidłowe hasło", 401)
    FAILS.pop(ip, None)
    resp = web.json_response({"ok": True, "role": role})
    set_cookie(resp, new_session(role))
    return resp


async def h_logout(request):
    tok = request.cookies.get("ynvr")
    if tok in SESS:
        del SESS[tok]
        save_sessions()
    resp = web.json_response({"ok": True})
    resp.del_cookie("ynvr", path="/")
    return resp


# ───────────────────────── kamery ─────────────────────────
def slug(s):
    s = unicodedata.normalize("NFKD", s.replace("ł", "l").replace("Ł", "L"))
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = re.sub(r"[^a-zA-Z0-9]+", "-", s).strip("-").lower()
    return s or "kamera"


def with_creds(url, user, pw):
    sp = urlsplit(url)
    if "@" in sp.netloc or not user:
        return url
    host = sp.netloc
    cred = quote(user, safe="") + (":" + quote(pw, safe="") if pw else "")
    return urlunsplit((sp.scheme, cred + "@" + host, sp.path, sp.query, sp.fragment))


def mask_url(url):
    sp = urlsplit(url)
    if "@" not in sp.netloc:
        return url
    cred, host = sp.netloc.rsplit("@", 1)
    user = cred.split(":", 1)[0]
    return urlunsplit((sp.scheme, user + ":***@" + host, sp.path, sp.query, sp.fragment))


def source_url(cam, sub=False):
    """Adres źródłowy RTSP dla go2rtc."""
    val = cam.get("sub" if sub else "main") or ""
    if not val:
        return ""
    if cam["type"] == "rtsp":
        return with_creds(val, cam.get("user", ""), cam.get("pass", ""))
    # go2rtc kamery yi-cam (GO2RTC_WEB): API na :1984, bez serwera RTSP; HTTP-FLV działa
    # stabilnie (stream.mp4 nie jest wspierany jako źródło przez go2rtc).
    host, port = cam["host"], int(cam.get("port") or 1984)
    url = "http://%s:%d/api/stream.flv?src=%s" % (host, port, quote(val.strip("/"), safe=""))
    return with_creds(url, cam.get("user", ""), cam.get("pass", ""))


def pub_cam(c, full=False):
    d = {"id": c["id"], "name": c["name"], "type": c["type"], "has_sub": bool(c.get("sub")),
         "ftp_dir": c["ftp_dir"], "enabled": bool(c.get("enabled", True))}
    if full:
        d.update({
            "main": mask_url(c["main"]) if c["type"] == "rtsp" else c["main"],
            "sub": (mask_url(c["sub"]) if c["type"] == "rtsp" else c.get("sub", "")) if c.get("sub") else "",
            "host": c.get("host", ""), "port": c.get("port", 8554),
            "user": c.get("user", ""), "has_pass": bool(c.get("pass")),
        })
    return d


def clean_cam(d, old=None):
    """Walidacja pól kamery; zwraca (cam, błąd)."""
    t = d.get("type")
    if t not in ("rtsp", "go2rtc"):
        return None, "Nieznany typ kamery"
    name = str(d.get("name", "")).strip()
    if not name or len(name) > 40:
        return None, "Podaj nazwę kamery (do 40 znaków)"
    en = d.get("enabled")
    enabled = (old.get("enabled", True) if old else True) if en is None else bool(en)
    cam = {"type": t, "name": name, "user": str(d.get("user", "")).strip(), "enabled": enabled}
    pw = d.get("pass")
    cam["pass"] = old.get("pass", "") if (pw in (None, "") and old) else str(pw or "")
    if d.get("clear_pass"):
        cam["pass"] = ""
    main, sub = str(d.get("main", "")).strip(), str(d.get("sub", "")).strip()
    if t == "rtsp":
        for k, v in (("main", main), ("sub", sub)):
            if k == "main" and not v:
                return None, "Podaj adres RTSP"
            if not v:
                continue
            if "***" in v:
                if old and mask_url(old.get(k, "")) == v:
                    v = old[k]
                else:
                    return None, "Adres ma zamaskowane hasło – wpisz go w całości"
            if not re.match(r"^rtsps?://[^\s]+$", v):
                return None, "Adres musi mieć postać rtsp://…"
            if k == "main":
                main = v
            else:
                sub = v
    else:
        host = str(d.get("host", "")).strip()
        if not re.match(r"^[A-Za-z0-9._-]+$", host):
            return None, "Podaj poprawny adres IP lub nazwę kamery"
        try:
            port = int(d.get("port") or 1984)
            assert 1 <= port <= 65535
        except Exception:
            return None, "Niepoprawny port RTSP"
        if not main:
            return None, "Podaj nazwę strumienia (np. cam_hd)"
        cam.update({"host": host, "port": port})
    cam["main"], cam["sub"] = main, sub
    return cam, None


def new_id():
    while True:
        i = "c" + secrets.token_hex(3)
        if not any(c["id"] == i for c in CFG["cameras"]):
            return i


def unique_dir(name, skip_id=None):
    base = slug(name)
    cand, n = base, 2
    used = {c["ftp_dir"] for c in CFG["cameras"] if c["id"] != skip_id}
    while cand in used:
        cand = "%s-%d" % (base, n)
        n += 1
    return cand


async def h_cams(request):
    need(request, "view")
    return web.json_response({"cameras": [pub_cam(c) for c in CFG["cameras"] if c.get("enabled", True)]})


async def h_cams_full(request):
    need(request, "admin")
    return web.json_response({"cameras": [pub_cam(c, True) for c in CFG["cameras"]]})


async def h_cam_add(request):
    need(request, "admin")
    d = await body(request)
    cam, err = clean_cam(d)
    if err:
        return jerr(err)
    if len(CFG["cameras"]) >= 32:
        return jerr("Maksymalnie 32 kamery")
    with lock:
        cam["id"] = new_id()
        cam["ftp_dir"] = unique_dir(cam["name"])
        (FTP_ROOT / cam["ftp_dir"]).mkdir(parents=True, exist_ok=True)
        CFG["cameras"].append(cam)
        save_config()
    await G2R.apply()
    return web.json_response({"ok": True, "camera": pub_cam(cam, True)})


def find_cam(cid):
    for c in CFG["cameras"]:
        if c["id"] == cid:
            return c
    raise web.HTTPNotFound(text=json.dumps({"error": "Nie ma takiej kamery"}),
                           content_type="application/json")


async def h_cam_put(request):
    need(request, "admin")
    old = find_cam(request.match_info["id"])
    cam, err = clean_cam(await body(request), old)
    if err:
        return jerr(err)
    with lock:
        old.update(cam)  # id i ftp_dir zostają (nagrania nie tracą folderu)
        save_config()
    await G2R.apply()
    return web.json_response({"ok": True, "camera": pub_cam(old, True)})


async def h_cam_del(request):
    need(request, "admin")
    c = find_cam(request.match_info["id"])
    with lock:
        CFG["cameras"].remove(c)
        save_config()
    await G2R.apply()
    return web.json_response({"ok": True, "note": "Nagrania w folderze /%s zostały zachowane" % c["ftp_dir"]})


async def h_cam_move(request):
    need(request, "admin")
    c = find_cam(request.match_info["id"])
    d = int((await body(request)).get("dir", 0))
    with lock:
        L = CFG["cameras"]
        i = L.index(c)
        j = max(0, min(len(L) - 1, i + (1 if d > 0 else -1)))
        L[i], L[j] = L[j], L[i]
        save_config()
    return web.json_response({"ok": True})


async def h_cam_toggle(request):
    need(request, "admin")
    c = find_cam(request.match_info["id"])
    d = await body(request)
    with lock:
        c["enabled"] = bool(d["enabled"]) if "enabled" in d else not c.get("enabled", True)
        save_config()
    await G2R.apply()
    return web.json_response({"ok": True, "camera": pub_cam(c, True)})


async def h_cam_test(request):
    need(request, "admin")
    d = await body(request)
    old = None
    if d.get("id"):
        old = find_cam(d["id"])
    cam, err = clean_cam(d, old)
    if err:
        return jerr(err)
    url = source_url(cam)
    out = {}
    tmp = "_test_" + secrets.token_hex(3)  # tymczasowy strumień; sondowanie działa tylko na nazwanych
    api = "http://%s/api/streams" % G2R_API
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as s:
            try:
                async with s.put(api, params={"name": tmp, "src": url}) as r:
                    if r.status >= 400:
                        raise RuntimeError("HTTP %d" % r.status)
                async with s.get(api, params={"src": tmp, "video": "all", "audio": "all"}) as r:
                    txt = await r.text()
            finally:
                try:
                    async with s.delete(api, params={"src": tmp}):
                        pass
                except Exception:
                    pass
        data = json.loads(txt)
    except Exception as e:
        return web.json_response({"ok": False, "detail": "go2rtc nie odpowiada: %s" % e})
    prods = data.get("producers") or []
    meds = [m for p in prods for m in (p.get("medias") or [])]
    err_txt = ""
    for p in prods:
        err_txt = err_txt or p.get("error", "")
    if meds:
        vids = [m for m in meds if str(m).startswith("video")]
        out = {"ok": True, "detail": "Połączono. Ścieżki: " + "; ".join(meds[:4]), "video": bool(vids)}
    else:
        out = {"ok": False, "detail": err_txt or data.get("error") or "Brak odpowiedzi od kamery (zły adres, login lub hasło?)"}
    return web.json_response(out)


# ───────────────────────── go2rtc ─────────────────────────
class Go2rtc:
    def __init__(self):
        self.proc = None
        self.stopping = False
        self.task = None
        self.started = 0

    def write_conf(self):
        cands = []
        pub = CFG["ftp"].get("public_ip") or os.environ.get("NVR_PUBLIC_IP", "")
        if pub:
            cands = ['    - "%s:%d"' % (pub, WEBRTC_PORT)]
        lines = [
            "api:", '  listen: "%s"' % G2R_API, '  origin: "*"',
            "rtsp:", '  listen: "%s"' % G2R_RTSP,
            "webrtc:", '  listen: ":%d"' % WEBRTC_PORT,
        ]
        if cands:
            lines += ["  candidates:"] + cands
        lines += ["log:", "  level: warn", "streams:"]
        n = 0
        for c in CFG["cameras"]:
            if not c.get("enabled", True):
                continue
            m = source_url(c)
            if m:
                lines.append("  %s: %s" % (c["id"], json.dumps(m)))
                n += 1
            s = source_url(c, sub=True)
            if s:
                lines.append("  %s_sd: %s" % (c["id"], json.dumps(s)))
                n += 1
        if not n:
            lines[-1] = "streams: {}"
        DATA.mkdir(parents=True, exist_ok=True)
        G2R_CONF.write_text("\n".join(lines) + "\n", "utf8")
        try:
            os.chmod(G2R_CONF, 0o600)
        except OSError:
            pass

    async def _run(self):
        while not self.stopping:
            try:
                self.proc = await asyncio.create_subprocess_exec(G2R_BIN, "-config", str(G2R_CONF))
                self.started = time.time()
                await self.proc.wait()
            except FileNotFoundError:
                log.error("Brak binarki go2rtc (%s)", G2R_BIN)
                await asyncio.sleep(30)
            except Exception as e:
                log.error("go2rtc: %s", e)
            if not self.stopping:
                await asyncio.sleep(2)

    async def start(self):
        self.write_conf()
        self.stopping = False
        self.task = asyncio.create_task(self._run())

    async def apply(self):
        self.write_conf()
        if self.proc and self.proc.returncode is None:
            self.proc.terminate()  # pętla _run uruchomi go ponownie z nowym configiem
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.kill()

    async def stop(self):
        self.stopping = True
        if self.proc and self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.kill()

    @property
    def running(self):
        return bool(self.proc and self.proc.returncode is None and time.time() - self.started > 0.5)


G2R = Go2rtc()
G2R_ALLOWED = re.compile(r"^(video-stream\.js|video-rtc\.js|api/ws|api/frame\.jpeg)$")


async def h_g2r(request):
    need(request, "view")
    tail = request.match_info["tail"]
    if not G2R_ALLOWED.match(tail):
        raise web.HTTPNotFound()
    q = {}
    if tail.startswith("api/"):
        src = request.query.get("src", "")
        valid = {c["id"] for c in CFG["cameras"] if c.get("enabled", True)} | {c["id"] + "_sd" for c in CFG["cameras"] if c.get("enabled", True)}
        if src not in valid:  # blokada SSRF: wyłącznie skonfigurowane strumienie
            raise web.HTTPNotFound()
        q = {"src": src}
    if tail == "api/ws":
        return await g2r_ws(request, q)
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as s:
            async with s.get("http://%s/%s" % (G2R_API, tail), params=q) as r:
                data = await r.read()
                return web.Response(body=data, status=r.status,
                                    content_type=r.content_type or "application/octet-stream",
                                    charset=None if "javascript" not in (r.content_type or "") else "utf-8")
    except Exception:
        raise web.HTTPBadGateway(text="go2rtc niedostępny")


async def g2r_ws(request, q):
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)
    try:
        async with aiohttp.ClientSession() as s:
            async with s.ws_connect("http://%s/api/ws" % G2R_API, params=q, max_msg_size=0) as up:
                async def c2u():
                    async for m in ws:
                        if m.type == aiohttp.WSMsgType.TEXT:
                            await up.send_str(m.data)
                        elif m.type == aiohttp.WSMsgType.BINARY:
                            await up.send_bytes(m.data)
                        else:
                            break

                async def u2c():
                    async for m in up:
                        if m.type == aiohttp.WSMsgType.TEXT:
                            await ws.send_str(m.data)
                        elif m.type == aiohttp.WSMsgType.BINARY:
                            await ws.send_bytes(m.data)
                        else:
                            break

                t1, t2 = asyncio.create_task(c2u()), asyncio.create_task(u2c())
                await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
                for t in (t1, t2):
                    t.cancel()
    except Exception as e:
        log.debug("ws proxy: %s", e)
    finally:
        await ws.close()
    return ws


# ───────────────────────── FTP ─────────────────────────
class FtpSrv:
    def __init__(self):
        self.thread = None
        self.stop_flag = threading.Event()
        self.error = ""
        self.listening = False
        self.events = []  # ostatnie wgrania

    def _note(self, path, size):
        rel = os.path.relpath(path, FTP_ROOT).replace("\\", "/")
        self.events.append({"t": int(time.time()), "path": rel, "size": size})
        del self.events[:-30]

    def _serve(self, cfg):
        from pyftpdlib.authorizers import DummyAuthorizer
        from pyftpdlib.handlers import FTPHandler
        from pyftpdlib.servers import FTPServer
        outer = self

        class H(FTPHandler):
            def on_file_received(self, file):
                try:
                    outer._note(file, os.path.getsize(file))
                except OSError:
                    pass

        FTP_ROOT.mkdir(parents=True, exist_ok=True)
        auth = DummyAuthorizer()
        auth.add_user(cfg["user"], cfg["pass"], str(FTP_ROOT), perm="elradfmw")
        H.authorizer = auth
        H.passive_ports = range(int(cfg["pasv_min"]), int(cfg["pasv_max"]) + 1)
        H.banner = "Yi-nvr FTP"
        if cfg.get("public_ip"):
            H.masquerade_address = cfg["public_ip"]
        try:
            srv = FTPServer(("0.0.0.0", int(cfg["port"])), H)
        except OSError as e:
            self.error = "Nie można otworzyć portu %s: %s" % (cfg["port"], e)
            log.error(self.error)
            return
        srv.max_cons = 64
        srv.max_cons_per_ip = 16
        self.error, self.listening = "", True
        log.info("FTP nasłuchuje na :%s", cfg["port"])
        try:
            while not self.stop_flag.is_set():
                srv.serve_forever(timeout=0.5, blocking=False, handle_exit=False)
        finally:
            srv.close_all()
            self.listening = False

    def start(self):
        self.stop()
        cfg = dict(CFG["ftp"])
        if not cfg["enabled"]:
            self.error = ""
            return
        if not cfg["user"] or not cfg["pass"]:
            self.error = "Ustaw użytkownika i hasło FTP"
            return
        self.stop_flag.clear()
        self.thread = threading.Thread(target=self._serve, args=(cfg,), daemon=True)
        self.thread.start()

    def stop(self):
        if self.thread and self.thread.is_alive():
            self.stop_flag.set()
            self.thread.join(5)
        self.thread = None
        self.listening = False


FTP = FtpSrv()


# ───────────────────────── nagrania ─────────────────────────
def safe_rel(rel):
    p = (FTP_ROOT / rel.strip("/\\")).resolve()
    if p != FTP_ROOT.resolve() and FTP_ROOT.resolve() not in p.parents:
        raise web.HTTPForbidden(text=json.dumps({"error": "Niedozwolona ścieżka"}),
                                content_type="application/json")
    return p


_scan = {"t": 0, "files": []}
EXT_VID = {".mp4", ".webm", ".mov", ".m4v"}
EXT_IMG = {".jpg", ".jpeg", ".png", ".gif", ".webp"}


def scan_files(force=False):
    if not force and time.time() - _scan["t"] < 10:
        return _scan["files"]
    out = []
    for dp, dn, fn in os.walk(FTP_ROOT):
        for f in fn:
            fp = os.path.join(dp, f)
            try:
                st = os.stat(fp)
            except OSError:
                continue
            out.append((os.path.relpath(fp, FTP_ROOT).replace("\\", "/"), st.st_size, st.st_mtime))
    out.sort(key=lambda x: -x[2])
    _scan.update(t=time.time(), files=out)
    return out


async def h_rec(request):
    need(request, "view")
    d = request.query.get("dir", "").strip("/")
    files = await asyncio.get_running_loop().run_in_executor(None, scan_files)
    dirs = {}
    for rel, size, mt in files:
        top = rel.split("/", 1)[0] if "/" in rel else ""
        e = dirs.setdefault(top, [0, 0])
        e[0] += 1
        e[1] += size
    names = {c["ftp_dir"]: c["name"] for c in CFG["cameras"]}
    for c in CFG["cameras"]:
        dirs.setdefault(c["ftp_dir"], [0, 0])
    if d:
        safe_rel(d)
        files = [f for f in files if f[0].startswith(d + "/")]
    lim = min(int(request.query.get("limit", 200) or 200), 1000)
    items = []
    for rel, size, mt in files[:lim]:
        ext = os.path.splitext(rel)[1].lower()
        items.append({"path": rel, "name": rel.rsplit("/", 1)[-1], "size": size, "mtime": int(mt),
                      "dir": rel.split("/", 1)[0] if "/" in rel else "",
                      "kind": "video" if ext in EXT_VID else "image" if ext in EXT_IMG else "file"})
    return web.json_response({
        "items": items, "total": len(files),
        "dirs": [{"dir": k, "name": names.get(k, k or "(katalog główny)"), "count": v[0], "size": v[1]}
                 for k, v in sorted(dirs.items())],
    })


async def h_rec_file(request):
    need(request, "view")
    p = safe_rel(request.query.get("path", ""))
    if not p.is_file():
        raise web.HTTPNotFound()
    resp = web.FileResponse(p)
    if request.query.get("dl"):
        resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % p.name.replace('"', "")
    if p.suffix.lower() in (".html", ".htm", ".svg", ".js", ".xml"):
        resp.content_type = "application/octet-stream"  # pliki z FTP nie mogą wykonać skryptu w panelu
    resp.headers["Content-Security-Policy"] = "sandbox"
    return resp


async def h_rec_del(request):
    need(request, "admin")
    paths = (await body(request)).get("paths") or []
    n = 0
    for rel in paths[:500]:
        p = safe_rel(str(rel))
        if p.is_file():
            try:
                p.unlink()
                n += 1
            except OSError:
                pass
    scan_files(True)
    return web.json_response({"ok": True, "deleted": n})


def dir_size():
    return sum(f[1] for f in scan_files())


def retention_pass():
    r = CFG["retention"]
    now = time.time()
    files = scan_files(True)
    removed = 0
    keep = []
    for rel, size, mt in files:
        if r["days"] and now - mt > r["days"] * 86400:
            try:
                (FTP_ROOT / rel).unlink()
                removed += 1
                continue
            except OSError:
                pass
        keep.append((rel, size, mt))
    if r["max_gb"]:
        limit = r["max_gb"] * 1024 ** 3
        total = sum(f[1] for f in keep)
        for rel, size, mt in reversed(keep):  # od najstarszych
            if total <= limit * 0.95:
                break
            if now - mt < 120:
                continue
            try:
                (FTP_ROOT / rel).unlink()
                total -= size
                removed += 1
            except OSError:
                pass
    for dp, dn, fn in os.walk(FTP_ROOT, topdown=False):  # puste podkatalogi (poza folderami kamer)
        if dp != str(FTP_ROOT) and not os.listdir(dp):
            rel = os.path.relpath(dp, FTP_ROOT).replace("\\", "/")
            if rel not in {c["ftp_dir"] for c in CFG["cameras"]} and now - os.path.getmtime(dp) > 300:
                try:
                    os.rmdir(dp)
                except OSError:
                    pass
    if removed:
        log.info("retencja: usunięto %d plików", removed)
        scan_files(True)
    return removed


async def retention_loop():
    while True:
        await asyncio.sleep(1800)
        try:
            await asyncio.get_running_loop().run_in_executor(None, retention_pass)
        except Exception as e:
            log.error("retencja: %s", e)


# ───────────────────────── ustawienia ─────────────────────────
def settings_view():
    a = CFG["auth"]
    return {
        "auth": {"view_required": a["view_required"], "view_set": bool(a["view"])},
        "ftp": dict(CFG["ftp"]), "retention": dict(CFG["retention"]), "grid": CFG["grid"],
    }


async def h_settings_get(request):
    need(request, "admin")
    return web.json_response(settings_view())


def to_int(v, lo, hi, name):
    try:
        v = int(v)
    except Exception:
        raise ValueError("Niepoprawna wartość: %s" % name)
    if not lo <= v <= hi:
        raise ValueError("%s musi być w zakresie %d–%d" % (name, lo, hi))
    return v


async def h_settings_put(request):
    need(request, "admin")
    d = await body(request)
    try:
        with lock:
            if "grid" in d:
                g = int(d["grid"])
                if g not in GRIDS:
                    raise ValueError("Niedozwolony rozmiar siatki")
                CFG["grid"] = g
            if "retention" in d:
                r = d["retention"]
                CFG["retention"] = {"days": to_int(r.get("days", 0), 0, 3650, "Dni"),
                                    "max_gb": to_int(r.get("max_gb", 0), 0, 100000, "Limit GB")}
            ftp_changed = False
            if "ftp" in d:
                f = d["ftp"]
                new = {
                    "enabled": bool(f.get("enabled")),
                    "port": to_int(f.get("port"), 1, 65535, "Port FTP"),
                    "user": str(f.get("user", "")).strip(),
                    "pass": str(f.get("pass", "")),
                    "pasv_min": to_int(f.get("pasv_min"), 1024, 65535, "Port pasywny od"),
                    "pasv_max": to_int(f.get("pasv_max"), 1024, 65535, "Port pasywny do"),
                    "public_ip": str(f.get("public_ip", "")).strip(),
                }
                if new["pasv_max"] < new["pasv_min"]:
                    raise ValueError("Zakres portów pasywnych jest odwrócony")
                if new["enabled"] and (not re.match(r"^[A-Za-z0-9._-]{1,32}$", new["user"]) or len(new["pass"]) < 4):
                    raise ValueError("Użytkownik FTP (litery/cyfry) i hasło (min. 4 znaki) są wymagane")
                if new["public_ip"] and not re.match(r"^[A-Za-z0-9.:_-]+$", new["public_ip"]):
                    raise ValueError("Niepoprawny adres publiczny")
                ftp_changed = new != CFG["ftp"]
                CFG["ftp"] = new
            save_config()
    except ValueError as e:
        return jerr(str(e))
    if "ftp" in d and ftp_changed:
        await asyncio.get_running_loop().run_in_executor(None, FTP.start)
        await G2R.apply()
    return web.json_response({"ok": True, **settings_view()})


async def h_auth_put(request):
    sess = need(request, "admin")
    tok = request.cookies.get("ynvr")
    d = await body(request)
    a = CFG["auth"]
    with lock:
        if "admin_new" in d:
            if not check_pw(str(d.get("admin_current", "")), a["admin"]):
                return jerr("Obecne hasło administratora jest nieprawidłowe", 403)
            if len(str(d["admin_new"])) < 6:
                return jerr("Nowe hasło musi mieć co najmniej 6 znaków")
            a["admin"] = hash_pw(str(d["admin_new"]))
            drop_sessions("admin", keep=tok)
        if "view_new" in d:
            v = str(d["view_new"])
            if v and len(v) < 4:
                return jerr("Hasło podglądu musi mieć co najmniej 4 znaki")
            a["view"] = hash_pw(v) if v else None
            if not v:
                a["view_required"] = False
            drop_sessions("view")
        if "view_required" in d:
            req = bool(d["view_required"])
            if req and not a["view"]:
                return jerr("Najpierw ustaw hasło podglądu")
            a["view_required"] = req
            if not req:
                drop_sessions("view")
        save_config()
    return web.json_response({"ok": True, **settings_view()})


def fmt_up(sec):
    return int(sec)


async def h_status(request):
    need(request, "admin")
    loop = asyncio.get_running_loop()
    used = await loop.run_in_executor(None, dir_size)
    FTP_ROOT.mkdir(parents=True, exist_ok=True)
    du = shutil.disk_usage(FTP_ROOT)
    return web.json_response({
        "go2rtc": G2R.running, "ftp": {"listening": FTP.listening, "error": FTP.error, "events": FTP.events[-10:][::-1]},
        "rec_bytes": used, "disk_total": du.total, "disk_free": du.free,
        "cameras": len(CFG["cameras"]), "version": VERSION,
        "files": len(_scan["files"]), "webrtc_port": WEBRTC_PORT,
    })


async def h_index(request):
    p = APP_DIR / "static" / "index.html"
    return web.Response(body=p.read_bytes(), content_type="text/html", charset="utf-8",
                        headers={"Cache-Control": "no-cache"})


# ───────────────────────── start ─────────────────────────
async def on_start(app):
    DATA.mkdir(parents=True, exist_ok=True)
    FTP_ROOT.mkdir(parents=True, exist_ok=True)
    CFG.update(load_config())
    for c in CFG["cameras"]:
        (FTP_ROOT / c["ftp_dir"]).mkdir(parents=True, exist_ok=True)
    if not CONF_FILE.exists():
        save_config()
    load_sessions()
    await G2R.start()
    await asyncio.get_running_loop().run_in_executor(None, FTP.start)
    app["ret"] = asyncio.create_task(retention_loop())


async def on_stop(app):
    app["ret"].cancel()
    await G2R.stop()
    FTP.stop()


def make_app():
    app = web.Application(middlewares=[mw], client_max_size=2 * 1024 ** 2)
    r = app.router
    r.add_get("/", h_index)
    r.add_get("/api/session", h_session)
    r.add_post("/api/setup", h_setup)
    r.add_post("/api/login", h_login)
    r.add_post("/api/logout", h_logout)
    r.add_get("/api/cameras", h_cams)
    r.add_get("/api/cameras/full", h_cams_full)
    r.add_post("/api/cameras", h_cam_add)
    r.add_post("/api/cameras/test", h_cam_test)
    r.add_put("/api/cameras/{id}", h_cam_put)
    r.add_delete("/api/cameras/{id}", h_cam_del)
    r.add_post("/api/cameras/{id}/move", h_cam_move)
    r.add_post("/api/cameras/{id}/toggle", h_cam_toggle)
    r.add_get("/api/settings", h_settings_get)
    r.add_put("/api/settings", h_settings_put)
    r.add_put("/api/auth", h_auth_put)
    r.add_get("/api/status", h_status)
    r.add_get("/api/rec", h_rec)
    r.add_get("/api/rec/file", h_rec_file)
    r.add_post("/api/rec/delete", h_rec_del)
    r.add_get("/go2rtc/{tail:.*}", h_g2r)
    app.on_startup.append(on_start)
    app.on_cleanup.append(on_stop)
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    logging.getLogger("aiohttp.access").setLevel(logging.WARNING)
    logging.getLogger("pyftpdlib").setLevel(logging.WARNING)
    web.run_app(make_app(), host="0.0.0.0", port=HTTP_PORT, print=None)
