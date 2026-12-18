"""Otomatik testler: python -m pytest -q

Donanım gerektirmez. Kapsam: özellik çıkarımı, dedektör kararları, dashboard API'si
(kimlik doğrulama, hatalı veri, kontrol komutları ve geri bildirim), saldırı enjektörü.
"""
from __future__ import annotations

import base64
import threading
import time

import numpy as np
import pytest
from fastapi.testclient import TestClient

from dashboard import server
from ids import sim
from ids.detector import Detector
from ids.model import load_bundle
from ids.features import WINDOW, window_features

BUNDLE = load_bundle("models/ids_bundle.joblib")
KNOWN = BUNDLE["known_ids"]


def _window(schedule, t0=20.0):
    """Simülatörden tek bir 0,2 sn'lik pencere üret ve özellik vektörünü döndür."""
    fr = sim.generate(t0 + WINDOW, schedule, seed=3)
    m = fr["ts"] >= t0
    return window_features(fr["ts"][m], fr["ids"][m], fr["data"][m], KNOWN, WINDOW)


# ---------------------------------------------------------------- özellikler ve dedektör
def test_empty_window_is_safe():
    x = window_features(np.zeros(0), np.zeros(0, dtype=np.uint16), np.zeros((0, 8), dtype=np.uint8), KNOWN)
    assert x[0] == 0 and np.isfinite(x).all()


def test_normal_window_not_alarm():
    det = Detector(BUNDLE)
    assert det.predict(_window([]))["alert"] is False


@pytest.mark.parametrize("typ,rate", [("dos", 1200.0), ("fuzzy", 250.0), ("spoof", 60.0)])
def test_attacks_detected(typ, rate):
    seg = dict(type=typ, start=19.0, end=30.0, rate=rate, target=1)
    res = Detector(BUNDLE).predict(_window([seg]))
    assert res["alert"] is True and res["attack_type"] != "normal"


def test_corrupt_features_do_not_crash():
    x = _window([])
    x[2], x[4] = np.nan, np.inf
    res = Detector(BUNDLE).predict(x)
    assert isinstance(res["alert"], bool)


def test_threshold_offset_changes_threshold():
    det = Detector(BUNDLE)
    base = det.predict(_window([]))["if_threshold"]
    det.if_offset = 0.05
    assert det.predict(_window([]))["if_threshold"] == pytest.approx(base + 0.05, abs=1e-3)


# ---------------------------------------------------------------- dashboard API
def _event(**kw):
    e = dict(ts=time.time(), fps=1000.0, alert=False, attack_type="normal", if_score=0.05, if_threshold=-0.08,
             rf_class="normal", rf_conf=0.99, infer_ms=12.0, config_version=0, simulated=True)
    e.update(kw)
    return e


@pytest.fixture
def client(monkeypatch):
    for k, v in dict(TOKEN="cihaz", ADMIN_TOKEN="yonetici", DASH_USER="umut", DASH_PASS="sifre").items():
        monkeypatch.setattr(server, k, v)
    server._reset_stats()
    server.COMMANDS.clear()
    server.CONFIG.update(mode="hybrid", paused=False, sensitivity=0.0, sim_attack="auto", version=0)
    server.IDS_SEEN["applied_version"] = -1
    return TestClient(server.app)


BASIC = {"Authorization": "Basic " + base64.b64encode(b"umut:sifre").decode()}


def test_page_requires_login(client):
    assert client.get("/").status_code == 401
    assert client.get("/", headers=BASIC).status_code == 200


def test_event_requires_device_token(client):
    assert client.post("/api/event", json=_event()).status_code == 401
    assert client.post("/api/event", json=_event(), headers={"X-Token": "cihaz"}).status_code == 200


@pytest.mark.parametrize("bad", [
    _event(fps="cok"), _event(fps=float("nan")), _event(alert="evet"), _event(attack_type=""),
    _event(rf_conf=5), _event(ts=0), [1, 2, 3],
])
def test_bad_event_rejected(client, bad):
    import json

    r = client.post("/api/event", content=json.dumps(bad).encode(), headers={"X-Token": "cihaz"})
    assert r.status_code == 422
    assert client.get("/api/stats", headers=BASIC).json()["rejected"] == 1


def test_not_json_rejected(client):
    r = client.post("/api/event", content=b"{bozuk", headers={"X-Token": "cihaz"})
    assert r.status_code == 422


def test_control_requires_admin_token(client):
    r = client.post("/api/control", json={"action": "pause"}, headers=BASIC)
    assert r.status_code == 401


@pytest.mark.parametrize("cmd", [
    {"action": "set_mode", "value": "yanlis"}, {"action": "set_sensitivity", "value": 5},
    {"action": "sim_attack", "value": "rm -rf"}, {"action": "kapat"},
])
def test_invalid_commands_rejected(client, cmd):
    r = client.post("/api/control", json=cmd, headers={**BASIC, "X-Admin-Token": "yonetici"})
    assert r.status_code == 422


def test_command_roundtrip_marked_applied(client):
    """Dashboard komutu -> IDS ayarı çeker -> uygulanan sürümü bildirir -> komut 'uygulandı' olur."""
    h = {**BASIC, "X-Admin-Token": "yonetici"}
    assert client.post("/api/control", json={"action": "set_mode", "value": "rf"}, headers=h).status_code == 200
    cfg = client.get("/api/config", headers={"X-Token": "cihaz"}).json()
    assert cfg["mode"] == "rf" and cfg["version"] == 1
    assert client.get("/api/commands", headers=BASIC).json()["commands"][-1]["status"] == "bekliyor"
    client.post("/api/event", json=_event(config_version=cfg["version"], mode="rf"), headers={"X-Token": "cihaz"})
    assert client.get("/api/commands", headers=BASIC).json()["commands"][-1]["status"] == "uygulandı"


def test_reset_stats(client):
    client.post("/api/event", json=_event(alert=True, attack_type="dos"), headers={"X-Token": "cihaz"})
    assert client.get("/api/stats", headers=BASIC).json()["alerts"] == 1
    client.post("/api/control", json={"action": "reset_stats"}, headers={**BASIC, "X-Admin-Token": "yonetici"})
    assert client.get("/api/stats", headers=BASIC).json()["alerts"] == 0


# ---------------------------------------------------------------- saldırı enjektörü
def test_injector_follows_scenario():
    import can

    scenario = {"v": "dos"}
    tx = can.Bus(interface="virtual", channel="test-inj")
    rx = can.Bus(interface="virtual", channel="test-inj")
    inj = sim.AttackInjector(tx, lambda: scenario["v"])
    stop = threading.Event()
    th = threading.Thread(target=inj.run, args=(stop,), daemon=True)
    th.start()
    time.sleep(0.5)
    scenario["v"] = "normal"
    time.sleep(0.1)
    stop.set()
    th.join(1)
    got = []
    while (m := rx.recv(timeout=0.01)) is not None:
        got.append(m.arbitration_id)
    tx.shutdown(), rx.shutdown()
    assert len(got) > 200 and set(got) == {0x000}  # yalnızca DoS kareleri (ID 0x000)
    assert inj.current == "normal"
