"""Web dashboard: IDS olaylarını alır, WebSocket ile tarayıcılara canlı yayınlar ve
dashboard'dan verilen kontrol komutlarını IDS'e iletir.

Veri yolu (IDS -> dashboard):
  * HTTP POST /api/event   (Pi üzerindeki ids.realtime doğrudan gönderir, X-Token ile)
  * MQTT aboneliği         (MQTT_HOST ortam değişkeni verilirse; ör. buluttaki broker)

Kontrol yolu (dashboard -> IDS):
  * Tarayıcı POST /api/control ile komut verir (algılama modu, hassasiyet, duraklat/devam,
    simülasyonda saldırı senaryosu, istatistik sıfırlama).
  * IDS her saniye GET /api/config ile güncel ayarı çeker, uygular ve uyguladığı ayar sürümünü
    (config_version) her olayla geri bildirir. Dashboard komutu "uygulandı" olarak işaretler.

Çalıştırma:
    uvicorn dashboard.server:app --host 0.0.0.0 --port 8000
İnternete açma (Pi'de, ücretsiz geçici HTTPS adresi):
    cloudflared tunnel --url http://localhost:8000

Ortam değişkenleri (internete açarken üçü de önerilir; .env.example dosyasına bakın):
    DASH_USER, DASH_PASS  Dashboard'u görüntülemek için HTTP Basic kullanıcı adı/şifre
    DASH_ADMIN_TOKEN      Kontrol komutları için ayrı yönetici anahtarı
    DASH_TOKEN            IDS cihazının olay gönderme / ayar çekme anahtarı (X-Token başlığı)
    MQTT_HOST, MQTT_PORT, MQTT_USER, MQTT_PASS, MQTT_TLS=1, MQTT_TOPIC
"""
from __future__ import annotations

import asyncio
import base64
import json
import math
import os
import secrets
import time
from collections import Counter, deque
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

HERE = Path(__file__).parent
TOKEN = os.environ.get("DASH_TOKEN", "")
ADMIN_TOKEN = os.environ.get("DASH_ADMIN_TOKEN", "")
DASH_USER = os.environ.get("DASH_USER", "")
DASH_PASS = os.environ.get("DASH_PASS", "")
MAX_BODY = 16_384  # bayt; daha büyük olay gövdeleri reddedilir

MODES = ("hybrid", "unsupervised", "rf")
SIM_ATTACKS = ("auto", "normal", "dos", "fuzzy", "spoof", "replay")
SENS_RANGE = (-0.10, 0.10)

EVENTS: deque = deque(maxlen=900)  # ~3 dk (0,2 sn pencere)
ALERTS: deque = deque(maxlen=200)
COMMANDS: deque = deque(maxlen=30)
CLIENTS: set[WebSocket] = set()
CONFIG = dict(mode="hybrid", paused=False, sensitivity=0.0, sim_attack="auto", version=0, updated=None)
STATS: dict = {}
IDS_SEEN = dict(last_poll=None, last_event=None, applied_version=-1, simulated=None)


def _reset_stats() -> None:
    STATS.clear()
    STATS.update(windows=0, alerts=0, rejected=0, started=time.time(), by_type=Counter(), last_event=None)
    EVENTS.clear()
    ALERTS.clear()


_reset_stats()
app = FastAPI(title="CAN IDS Dashboard")
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")  # Chart.js yerel kopya
_loop: asyncio.AbstractEventLoop | None = None


# ---------------------------------------------------------------- kimlik doğrulama
def _basic_ok(auth_header: str | None) -> bool:
    if not (DASH_USER and DASH_PASS):
        return True  # yerel geliştirme: kimlik doğrulama kapalı
    if not auth_header or not auth_header.lower().startswith("basic "):
        return False
    try:
        user, _, pw = base64.b64decode(auth_header[6:]).decode("utf-8").partition(":")
    except Exception:
        return False
    return secrets.compare_digest(user, DASH_USER) and secrets.compare_digest(pw, DASH_PASS)


def _token_ok(given: str, expected: str) -> bool:
    return not expected or secrets.compare_digest(given or "", expected)


DEVICE_PATHS = ("/api/event", "/api/config")  # cihaz (IDS) uçları: X-Token ile korunur


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if request.url.path not in DEVICE_PATHS and not _basic_ok(request.headers.get("authorization")):
        return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="CAN IDS"'})
    return await call_next(request)


# ---------------------------------------------------------------- yayın
async def broadcast(payload: dict) -> None:
    msg = json.dumps(payload)
    dead = []
    for ws in list(CLIENTS):
        try:
            await ws.send_text(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        CLIENTS.discard(ws)


def _stats() -> dict:
    now = time.time()
    return dict(windows=STATS["windows"], alerts=STATS["alerts"], rejected=STATS["rejected"],
                uptime_s=round(now - STATS["started"]), by_type=dict(STATS["by_type"]),
                last_event=STATS["last_event"], ids_last_poll=IDS_SEEN["last_poll"],
                applied_version=IDS_SEEN["applied_version"], simulated=IDS_SEEN["simulated"], now=now)


# ---------------------------------------------------------------- olay doğrulama
REQUIRED_NUM = ("ts", "fps", "if_score", "if_threshold", "rf_conf", "infer_ms")


def validate_event(evt) -> dict:
    """Bozuk/eksik/uç değerli olayları reddeder; yalnızca bilinen alanları geçirir."""
    if not isinstance(evt, dict):
        raise ValueError("olay bir JSON nesnesi olmali")
    for k in REQUIRED_NUM:
        v = evt.get(k)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            raise ValueError(f"'{k}' sayisal ve sonlu olmali")
    if not isinstance(evt.get("alert"), bool):
        raise ValueError("'alert' true/false olmali")
    for k in ("attack_type", "rf_class"):
        if not isinstance(evt.get(k), str) or not 0 < len(evt[k]) <= 64:
            raise ValueError(f"'{k}' 1-64 karakterlik metin olmali")
    if not 0 <= evt["fps"] <= 100_000 or not 0 <= evt["rf_conf"] <= 1:
        raise ValueError("deger araligi disinda (fps / rf_conf)")
    if abs(evt["ts"] - time.time()) > 24 * 3600:
        raise ValueError("zaman damgasi gecersiz (saat ayari?)")
    keep = set(REQUIRED_NUM) | {"alert", "attack_type", "rf_class", "window_s", "n_frames", "n_unique",
                                "unknown_frac", "source", "rules", "if_alert", "mode", "paused",
                                "config_version", "simulated", "sim_attack", "sensitivity"}
    out = {k: v for k, v in evt.items() if k in keep}
    if not isinstance(out.get("rules", {}), dict):
        out.pop("rules")
    return out


async def ingest(evt: dict) -> None:
    evt["received"] = time.time()
    EVENTS.append(evt)
    STATS["windows"] += 1
    STATS["last_event"] = evt["received"]
    IDS_SEEN["last_event"] = evt["received"]
    if "simulated" in evt:
        IDS_SEEN["simulated"] = bool(evt["simulated"])
    v = evt.get("config_version")
    changed = False
    if isinstance(v, int) and v > IDS_SEEN["applied_version"]:
        IDS_SEEN["applied_version"] = v
        for c in COMMANDS:
            if c["status"] == "bekliyor" and c["version"] is not None and c["version"] <= v:
                c["status"], c["applied_at"] = "uygulandı", evt["received"]
                changed = True
    if evt.get("alert"):
        STATS["alerts"] += 1
        STATS["by_type"][evt.get("attack_type", "?")] += 1
        ALERTS.append(evt)
    await broadcast({"type": "event", "event": evt})
    if changed:
        await broadcast({"type": "config", "config": CONFIG, "commands": list(COMMANDS)})


# ---------------------------------------------------------------- uçlar
@app.on_event("startup")
async def _startup():
    global _loop
    _loop = asyncio.get_running_loop()
    if not (DASH_USER and DASH_PASS and ADMIN_TOKEN and TOKEN):
        print("[uyari] DASH_USER/DASH_PASS/DASH_ADMIN_TOKEN/DASH_TOKEN tanimli degil: dashboard yalnizca "
              "yerel agda kullanilmali. Internete acmadan once .env.example'a bakin.", flush=True)
    host = os.environ.get("MQTT_HOST")
    if host:
        import paho.mqtt.client as mqtt

        def on_message(_c, _u, m):
            try:
                evt = validate_event(json.loads(m.payload))
                asyncio.run_coroutine_threadsafe(ingest(evt), _loop)
            except Exception as e:
                STATS["rejected"] += 1
                print("mqtt mesaj reddedildi:", e)

        def on_connect(c, _u, _f, rc, _p=None):
            print(f"MQTT baglandi ({rc}), abone: {os.environ.get('MQTT_TOPIC', 'canids/events')}")
            c.subscribe(os.environ.get("MQTT_TOPIC", "canids/events"))

        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"canids-dash-{int(time.time())}")
        if os.environ.get("MQTT_USER"):
            c.username_pw_set(os.environ["MQTT_USER"], os.environ.get("MQTT_PASS", ""))
        if os.environ.get("MQTT_TLS") == "1":
            c.tls_set()
        c.on_message, c.on_connect = on_message, on_connect
        c.connect_async(host, int(os.environ.get("MQTT_PORT", "1883")), keepalive=30)
        c.loop_start()


@app.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)


@app.get("/")
async def index():
    return FileResponse(HERE / "index.html")


@app.get("/api/health")
async def health():
    return {"ok": True, "auth": bool(DASH_USER and DASH_PASS), "control_auth": bool(ADMIN_TOKEN)}


@app.post("/api/event")
async def post_event(request: Request, x_token: str = Header(default="")):
    if not _token_ok(x_token, TOKEN):
        raise HTTPException(status_code=401, detail="gecersiz token")
    body = await request.body()
    if len(body) > MAX_BODY:
        STATS["rejected"] += 1
        raise HTTPException(status_code=413, detail="olay cok buyuk")
    try:
        evt = validate_event(json.loads(body))
    except (ValueError, json.JSONDecodeError) as e:
        STATS["rejected"] += 1
        return JSONResponse(status_code=422, content={"ok": False, "error": str(e)})
    await ingest(evt)
    return {"ok": True, "config_version": CONFIG["version"]}


@app.get("/api/config")
async def get_config(x_token: str = Header(default="")):
    """IDS bu ucu her saniye çağırır; aynı zamanda IDS'in canlı olduğunu gösteren kalp atışıdır."""
    if not _token_ok(x_token, TOKEN):
        raise HTTPException(status_code=401, detail="gecersiz token")
    IDS_SEEN["last_poll"] = time.time()
    return CONFIG


@app.post("/api/control")
async def control(request: Request, x_admin_token: str = Header(default="")):
    if not _token_ok(x_admin_token, ADMIN_TOKEN):
        raise HTTPException(status_code=401, detail="yonetici anahtari gecersiz")
    try:
        body = await request.json()
        action, value = body.get("action"), body.get("value")
    except Exception:
        raise HTTPException(status_code=422, detail="gecersiz istek")
    label = None
    if action == "set_mode":
        if value not in MODES:
            raise HTTPException(status_code=422, detail=f"mod {MODES} olmali")
        CONFIG["mode"] = value
        label = f"Algılama modu: {value}"
    elif action in ("pause", "resume"):
        CONFIG["paused"] = action == "pause"
        label = "IDS duraklatıldı" if CONFIG["paused"] else "IDS devam ettirildi"
    elif action == "set_sensitivity":
        try:
            v = float(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="hassasiyet sayi olmali")
        if not (math.isfinite(v) and SENS_RANGE[0] <= v <= SENS_RANGE[1]):
            raise HTTPException(status_code=422, detail=f"hassasiyet {SENS_RANGE} araliginda olmali")
        CONFIG["sensitivity"] = round(v, 3)
        label = f"IF eşik kaydırma: {v:+.3f}"
    elif action == "sim_attack":
        if value not in SIM_ATTACKS:
            raise HTTPException(status_code=422, detail=f"senaryo {SIM_ATTACKS} olmali")
        CONFIG["sim_attack"] = value
        label = f"Simülasyon senaryosu: {value}"
    elif action == "reset_stats":
        _reset_stats()
        cmd = dict(id=len(COMMANDS) + 1, ts=time.time(), action=action, value=None, label="İstatistikler sıfırlandı",
                   version=None, status="uygulandı", applied_at=time.time())
        COMMANDS.append(cmd)
        await broadcast({"type": "reset", "stats": _stats(), "config": CONFIG, "commands": list(COMMANDS)})
        return {"ok": True, "command": cmd}
    else:
        raise HTTPException(status_code=422, detail="bilinmeyen komut")
    CONFIG["version"] += 1
    CONFIG["updated"] = time.time()
    cmd = dict(id=(COMMANDS[-1]["id"] + 1) if COMMANDS else 1, ts=time.time(), action=action, value=value,
               label=label, version=CONFIG["version"], status="bekliyor", applied_at=None)
    COMMANDS.append(cmd)
    await broadcast({"type": "config", "config": CONFIG, "commands": list(COMMANDS)})
    return {"ok": True, "command": cmd}


@app.get("/api/events")
async def get_events(limit: int = 300):
    return list(EVENTS)[-max(1, min(limit, 900)):]


@app.get("/api/alerts")
async def get_alerts(limit: int = 50):
    return list(ALERTS)[-max(1, min(limit, 200)):]


@app.get("/api/stats")
async def get_stats():
    return _stats()


@app.get("/api/commands")
async def get_commands():
    return {"config": CONFIG, "commands": list(COMMANDS)}


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    if not _basic_ok(ws.headers.get("authorization")):
        await ws.close(code=1008)
        return
    await ws.accept()
    CLIENTS.add(ws)
    await ws.send_text(json.dumps({"type": "init", "events": list(EVENTS)[-300:], "alerts": list(ALERTS)[-30:],
                                   "stats": _stats(), "config": CONFIG, "commands": list(COMMANDS)}))
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        CLIENTS.discard(ws)
