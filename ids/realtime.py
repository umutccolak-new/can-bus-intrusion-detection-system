"""Gerçek zamanlı CAN IDS.

CAN veri yolunu dinler, her pencerede (varsayılan 0,2 sn) özellik çıkarır, kural + Isolation Forest +
Random Forest ile karar verir ve sonucu dashboard'a (HTTP) ve isteğe bağlı MQTT'ye gönderir.

Örnekler:
    # Gerçek donanım (Pi 5 + MCP2515)
    python -m ids.realtime --interface socketcan --channel can0

    # Sanal CAN (vcan0) - trafik başka terminalde: python -m ids.sim live --channel vcan0
    python -m ids.realtime --interface socketcan --channel vcan0

    # Tek komutla demo (donanım/vcan gerekmez, simülatör aynı süreçte çalışır)
    python -m ids.realtime --demo

    # Sanal CAN'da dashboard'dan saldırı başlatma (Pi'de, iki terminal)
    python -m ids.sim live --channel vcan0 --normal-only
    python -m ids.realtime --interface socketcan --channel vcan0 --inject

Dashboard'dan verilen komutlar (algılama modu, IF eşik kaydırma, duraklat/devam, simülasyon senaryosu)
her saniye GET /api/config ile çekilir ve uygulanan ayar sürümü (config_version) her olayla geri bildirilir.

    # MQTT (ör. HiveMQ Cloud) ile birlikte
    python -m ids.realtime --channel can0 --mqtt-host xxx.hivemq.cloud --mqtt-port 8883 --mqtt-tls \
        --mqtt-user kullanici --mqtt-pass sifre
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import socket
import threading
import time

import numpy as np

from .detector import Detector
from .model import load_bundle
from .features import window_features


class Publisher:
    """Olayları arka planda dashboard'a (HTTP POST) ve MQTT'ye gönderir; IDS döngüsünü bloklamaz."""

    def __init__(self, a):
        self.q: queue.Queue = queue.Queue(maxsize=2000)
        self.url = a.dashboard.rstrip("/") + "/api/event" if a.dashboard else None
        self.token = a.token or os.environ.get("DASH_TOKEN", "")
        self.mqtt = None
        self.topic = a.mqtt_topic
        if a.mqtt_host:
            import paho.mqtt.client as mqtt

            c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"canids-pi-{socket.gethostname()}")
            if a.mqtt_user:
                c.username_pw_set(a.mqtt_user, a.mqtt_pass)
            if a.mqtt_tls:
                c.tls_set()
            c.connect_async(a.mqtt_host, a.mqtt_port, keepalive=30)
            c.loop_start()
            self.mqtt = c
        threading.Thread(target=self._run, daemon=True).start()

    def send(self, evt: dict) -> None:
        try:
            self.q.put_nowait(evt)
        except queue.Full:
            pass

    def _run(self):
        import httpx

        client = httpx.Client(timeout=1.0)
        headers = {"X-Token": self.token} if self.token else {}
        warned = False
        while True:
            evt = self.q.get()
            if self.url:
                try:
                    client.post(self.url, json=evt, headers=headers)
                    warned = False
                except Exception as e:  # dashboard kapalıysa IDS çalışmaya devam eder
                    if not warned:
                        print(f"[uyari] dashboard'a gonderilemedi: {e}", flush=True)
                        warned = True
            if self.mqtt is not None:
                self.mqtt.publish(self.topic, json.dumps(evt), qos=0)


class ControlClient:
    """Dashboard'daki ayarları (GET /api/config) her saniye çeker. Dashboard'a ulaşılamazsa son bilinen
    ayarlarla çalışmaya devam eder; IDS hiçbir zaman dashboard yüzünden durmaz."""

    DEFAULT = dict(mode=None, paused=False, sensitivity=0.0, sim_attack="auto", version=0)

    def __init__(self, a):
        self.url = a.dashboard.rstrip("/") + "/api/config" if a.dashboard else None
        self.token = a.token or os.environ.get("DASH_TOKEN", "")
        self.config = dict(self.DEFAULT)
        self.online = False
        if self.url:
            threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        import httpx

        client = httpx.Client(timeout=1.0)
        headers = {"X-Token": self.token} if self.token else {}
        warned = False
        while True:
            try:
                r = client.get(self.url, headers=headers)
                r.raise_for_status()
                cfg = r.json()
                if isinstance(cfg, dict) and isinstance(cfg.get("version"), int):
                    self.config = cfg
                self.online, warned = True, False
            except Exception as e:
                self.online = False
                if not warned:
                    print(f"[uyari] dashboard ayarlari alinamadi, son ayarlarla devam: {e}", flush=True)
                    warned = True
            time.sleep(1.0)


def _open_bus(interface: str, channel: str):
    import can

    while True:
        try:
            return can.Bus(interface=interface, channel=channel)
        except (can.CanError, OSError) as e:
            print(f"[hata] CAN arayuzu acilamadi ({interface}:{channel}): {e} - 2 sn sonra tekrar", flush=True)
            time.sleep(2.0)


def run(a) -> None:
    import can

    bundle = load_bundle(a.bundle)
    det = Detector(bundle, mode=a.mode)
    known, win = bundle["known_ids"], bundle["window"]
    pub = Publisher(a)
    os.makedirs(os.path.dirname(a.log) or ".", exist_ok=True)
    logf = open(a.log, "a")

    stop = threading.Event()
    ctl = ControlClient(a)
    tx = inj_bus = injector = None
    simulated = a.demo or a.channel.startswith("vcan") or a.inject
    if a.demo:
        from . import sim

        a.interface, a.channel = "virtual", "canids-demo"
        tx = can.Bus(interface="virtual", channel=a.channel)
        base = sim.TrafficSim([], seed=0)  # normal ECU trafiği; saldırıları enjektör ekler
        threading.Thread(target=sim.stream, args=(tx, base, a.max_seconds or 10 ** 7),
                         kwargs=dict(stop=stop, verbose=False), daemon=True).start()
        inj_bus = can.Bus(interface="virtual", channel=a.channel)
        injector = sim.AttackInjector(inj_bus, lambda: ctl.config.get("sim_attack", "auto"), history_sim=base,
                                      normal=a.demo_normal, attack=a.demo_attack)
    elif a.inject:
        from . import sim

        inj_bus = can.Bus(interface=a.interface, channel=a.channel)
        injector = sim.AttackInjector(inj_bus, lambda: ctl.config.get("sim_attack", "normal"),
                                      normal=a.demo_normal, attack=a.demo_attack)
    if injector is not None:
        threading.Thread(target=injector.run, args=(stop,), daemon=True).start()

    bus = _open_bus(a.interface, a.channel)
    print(f"IDS dinliyor: {a.interface}:{a.channel} | pencere {win}s | mod {a.mode} | "
          f"dashboard {a.dashboard or '-'} | mqtt {a.mqtt_host or '-'} | "
          f"{'SIMULASYON' if simulated else 'gercek CAN'}{' + enjektor' if injector else ''}", flush=True)

    t_begin = time.time()
    w_start = time.time()
    buf_t, buf_id, buf_d = [], [], []
    n_win = n_alert = 0
    try:
        while True:
            now = time.time()
            if a.max_seconds and now - t_begin > a.max_seconds:
                break
            try:
                msg = bus.recv(timeout=max(0.0, w_start + win - now))
            except (can.CanError, OSError) as e:  # arayüz düştü / kablo çıktı: IDS çökmez, yeniden bağlanır
                print(f"[hata] CAN okuma hatasi: {e} - arayuz yeniden aciliyor", flush=True)
                try:
                    bus.shutdown()
                except Exception:
                    pass
                time.sleep(1.0)
                bus = _open_bus(a.interface, a.channel)
                w_start, msg = time.time(), None
                buf_t.clear(), buf_id.clear(), buf_d.clear()
            if msg is not None and not msg.is_error_frame and not msg.is_remote_frame:
                d = bytes(msg.data).ljust(8, b"\x00")[:8]
                if injector is not None and a.inject:
                    injector.observe(msg.arbitration_id, d)
                buf_t.append(msg.timestamp or time.time())
                buf_id.append(msg.arbitration_id)
                buf_d.append(d)
            if time.time() < w_start + win:
                continue

            ts = np.asarray(buf_t, dtype=np.float64)
            ids = np.asarray(buf_id, dtype=np.uint16)
            data = (np.frombuffer(b"".join(buf_d), dtype=np.uint8).reshape(-1, 8)
                    if buf_d else np.zeros((0, 8), dtype=np.uint8))
            cfg = ctl.config
            if cfg.get("mode") in ("hybrid", "unsupervised", "rf"):
                det.mode = cfg["mode"]
            try:
                det.if_offset = float(cfg.get("sensitivity", 0.0))
            except (TypeError, ValueError):
                pass
            paused = bool(cfg.get("paused"))
            t0 = time.perf_counter()
            x = window_features(ts, ids, data, known, win)
            if paused:  # duraklatıldı: trafik sayılır ama karar verilmez
                res = dict(alert=False, attack_type="duraklatildi", rules={}, if_score=0.0,
                           if_threshold=round(float(det.b["if_threshold"]) + det.if_offset, 4), if_alert=False,
                           rf_class="-", rf_conf=0.0)
            else:
                res = det.predict(x)
            infer_ms = (time.perf_counter() - t0) * 1000
            n_win += 1
            n_alert += res["alert"]
            evt = dict(ts=round(w_start, 3), window_s=win, n_frames=int(x[0]), fps=round(x[0] / win, 1),
                       n_unique=int(x[1]), unknown_frac=round(float(x[3]), 3), infer_ms=round(infer_ms, 2),
                       source=f"{socket.gethostname()}:{a.channel}", mode=det.mode, paused=paused,
                       sensitivity=det.if_offset, config_version=int(cfg.get("version", 0)), simulated=simulated,
                       sim_attack=injector.current if injector is not None else None, **res)
            pub.send(evt)
            logf.write(json.dumps(evt) + "\n")
            if res["alert"] or a.verbose:
                flag = "ALARM " if res["alert"] else "normal"
                print(f"{time.strftime('%H:%M:%S')} {flag} {res['attack_type']:<28} fps={evt['fps']:>7} "
                      f"if={res['if_score']:+.3f} rf={res['rf_class']}({res['rf_conf']:.2f}) {infer_ms:.1f}ms",
                      flush=True)
            buf_t.clear(), buf_id.clear(), buf_d.clear()
            w_start += win
            if time.time() - w_start > win:  # geride kaldıysak yakala
                w_start = time.time()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        bus.shutdown()
        time.sleep(0.05)
        for b in (tx, inj_bus):
            if b is not None:
                b.shutdown()
        logf.close()
        print(f"\nbitti: {n_win} pencere, {n_alert} alarm", flush=True)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--interface", default="socketcan")
    p.add_argument("--channel", default="can0")
    p.add_argument("--bundle", default="models/ids_bundle.joblib")
    p.add_argument("--mode", choices=["hybrid", "unsupervised", "rf"], default="hybrid")
    p.add_argument("--dashboard", default="http://127.0.0.1:8000", help="bos birakilirsa HTTP gonderimi kapali")
    p.add_argument("--token", default="", help="dashboard DASH_TOKEN (varsa)")
    p.add_argument("--mqtt-host", default="")
    p.add_argument("--mqtt-port", type=int, default=1883)
    p.add_argument("--mqtt-user", default="")
    p.add_argument("--mqtt-pass", default="")
    p.add_argument("--mqtt-tls", action="store_true")
    p.add_argument("--mqtt-topic", default="canids/events")
    p.add_argument("--log", default="logs/events.jsonl")
    p.add_argument("--max-seconds", type=float, default=0.0, help="0 = sinirsiz")
    p.add_argument("--demo", action="store_true", help="donanimsiz demo: simulator ayni surecte")
    p.add_argument("--inject", action="store_true",
                   help="dashboard'dan secilen saldiri senaryosunu bu arayuze enjekte et (yalnizca vcan0/test)")
    p.add_argument("--demo-normal", type=float, default=12.0)
    p.add_argument("--demo-attack", type=float, default=8.0)
    p.add_argument("-v", "--verbose", action="store_true", help="normal pencereleri de yazdir")
    run(p.parse_args(argv))


if __name__ == "__main__":
    main()
