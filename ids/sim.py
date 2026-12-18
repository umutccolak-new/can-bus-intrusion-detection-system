"""CAN trafik simülatörü: normal ECU trafiği + saldırı enjeksiyonu.

Gerçek araç/ESP32 olmadan IDS hattını (özellik çıkarımı, model, dashboard) uçtan uca
çalıştırmak ve etiketli veri seti üretmek için kullanılır. Aynı mesaj tanımları ESP32
firmware'inde (firmware/esp32_ecu) de kullanılır; böylece sanal ve gerçek trafik benzer olur.

Kullanım:
    # Etiketli veri seti üret
    python -m ids.sim generate --out data/train.csv --duration 900 --seed 1

    # Canlı trafik gönder (vcan0 / can0 / python-can sanal veri yolu)
    python -m ids.sim live --interface socketcan --channel vcan0
"""
from __future__ import annotations

import argparse
import csv
import heapq
import json
import math
import random
import sys
import threading
import time
from collections import deque

import numpy as np

# Her ECU mesajı: sabit ID, periyot ve sinyal şekli.
# Yük (8 bayt): [değer_hi, değer_lo, sayaç(0-15), kontrol_toplamı, 4 sabit/az değişen bayt]
ECUS = [
    dict(name="rpm", id=0x0C0, period=0.010, base=2200.0, amp=800.0, freq=0.05),
    dict(name="speed", id=0x1A0, period=0.020, base=60.0, amp=40.0, freq=0.02),
    dict(name="steer", id=0x2B0, period=0.050, base=300.0, amp=250.0, freq=0.10),
    dict(name="pedal", id=0x3C0, period=0.050, base=30.0, amp=25.0, freq=0.07),
    dict(name="body", id=0x4D0, period=0.100, base=1.0, amp=0.0, freq=0.0),
    dict(name="temp", id=0x5E0, period=0.200, base=90.0, amp=5.0, freq=0.01),
]
KNOWN_IDS = [e["id"] for e in ECUS]
ATTACKS = ("dos", "fuzzy", "spoof")
# "replay" eğitimde yok; yalnızca testte kullanılarak modelin görmediği saldırıya genellemesi ölçülür
ALL_ATTACKS = ATTACKS + ("replay",)
# Saldırı hızları (kare/sn) aralığı: log-uniform örneklenir
ATTACK_RATES = {"dos": (300.0, 2000.0), "fuzzy": (60.0, 500.0), "spoof": (15.0, 120.0), "replay": (15.0, 120.0)}
JITTER = 0.01  # periyot sapması (standart sapma oranı)


def _payload(ecu: dict, t: float, counter: int, rng: random.Random, value: float | None = None) -> bytes:
    if value is None:
        value = ecu["base"] + ecu["amp"] * math.sin(2 * math.pi * ecu["freq"] * t)
        value += rng.gauss(0.0, ecu["amp"] * 0.01 + 0.5)
    v = int(max(0, min(65535, value)))
    b0, b1, b2 = v >> 8, v & 0xFF, counter & 0x0F
    b3 = b0 ^ b1 ^ b2
    tail = bytes([ecu["id"] & 0xFF, 0xA5, 0x00, rng.randint(0, 3)])
    return bytes([b0, b1, b2, b3]) + tail


class TrafficSim:
    """Zaman sıralı CAN kareleri üreten tembel (lazy) simülatör."""

    def __init__(self, schedule=(), seed: int = 0):
        self.rng = random.Random(seed)
        self.schedule = sorted(schedule, key=lambda s: s["start"])
        self.counters = [0] * len(ECUS)
        self.att_counters = [0] * len(self.schedule)
        self.history = [deque(maxlen=200) for _ in ECUS]  # replay saldırısı için dinlenen kareler
        self.heap: list = []
        self._seq = 0
        for i, e in enumerate(ECUS):
            self._push(self.rng.uniform(0.0, e["period"]), ("ecu", i))
        for j, seg in enumerate(self.schedule):
            self._push(seg["start"] + self.rng.expovariate(seg["rate"]), ("atk", j))

    def _push(self, t: float, what: tuple) -> None:
        self._seq += 1
        heapq.heappush(self.heap, (t, self._seq, what))

    def _attack_frame(self, seg: dict, j: int, t: float) -> tuple[int, bytes]:
        rng = self.rng
        typ = seg["type"]
        if typ == "dos":
            return 0x000, bytes(8)
        if typ == "fuzzy":
            return rng.randint(0, 0x7FF), bytes(rng.getrandbits(8) for _ in range(8))
        if typ == "replay":
            # daha önce dinlenmiş meşru bir kareyi aynen tekrar gönder
            k = seg.get("target", 1)
            if self.history[k]:
                return ECUS[k]["id"], rng.choice(self.history[k])
            return ECUS[k]["id"], _payload(ECUS[k], t, 0, rng)
        # spoof: meşru bir ID, aralık dışı değer, geçerli kontrol toplamı, kendi sayacı
        e = ECUS[seg.get("target", 1)]
        value = e["base"] + 3.5 * e["amp"] + rng.gauss(0.0, 2.0)
        c = self.att_counters[j]
        self.att_counters[j] = (c + 1) & 0x0F
        return e["id"], _payload(e, t, c, rng, value=value)

    def frames(self, duration: float):
        """(t, can_id, data, label, attack_type) üretir."""
        rng = self.rng
        while self.heap:
            t, _, (kind, i) = heapq.heappop(self.heap)
            if t >= duration:
                break
            if kind == "ecu":
                e = ECUS[i]
                data = _payload(e, t, self.counters[i], rng)
                self.counters[i] = (self.counters[i] + 1) & 0x0F
                self.history[i].append(data)
                nxt = t + e["period"] * (1.0 + rng.gauss(0.0, JITTER))
                self._push(max(nxt, t + 1e-4), ("ecu", i))
                yield t, e["id"], data, 0, "normal"
            else:
                seg = self.schedule[i]
                if t >= seg["end"]:
                    continue
                cid, data = self._attack_frame(seg, i, t)
                nxt = t + rng.expovariate(seg["rate"])
                if nxt < seg["end"]:
                    self._push(nxt, ("atk", i))
                yield t, cid, data, 1, seg["type"]


def random_schedule(duration: float, seed: int = 0, first: float = 10.0, types=ATTACKS) -> list[dict]:
    """Rastgele hızlı, tür döngüsünde saldırı dilimleri (eğitim/test verisi için)."""
    rng = random.Random(seed)
    sched, t, k = [], first, rng.randrange(len(types))
    while True:
        typ = types[k % len(types)]
        k += 1
        dur = rng.uniform(5.0, 14.0)
        if t + dur > duration - 2.0:
            break
        lo, hi = ATTACK_RATES[typ]
        rate = math.exp(rng.uniform(math.log(lo), math.log(hi)))
        seg = dict(type=typ, start=round(t, 3), end=round(t + dur, 3), rate=round(rate, 1))
        if typ in ("spoof", "replay"):
            seg["target"] = rng.choice([0, 1, 2, 3])
        sched.append(seg)
        t += dur + rng.uniform(6.0, 18.0)
    return sched


def cyclic_schedule(total: float, normal: float = 12.0, attack: float = 8.0) -> list[dict]:
    """Demo için tekrarlayan döngü: normal -> DoS -> normal -> fuzzy -> normal -> spoof ..."""
    rates = {"dos": 1200.0, "fuzzy": 250.0, "spoof": 60.0}
    sched, t, k = [], normal, 0
    while t + attack < total:
        typ = ATTACKS[k % 3]
        seg = dict(type=typ, start=t, end=t + attack, rate=rates[typ])
        if typ == "spoof":
            seg["target"] = 1
        sched.append(seg)
        k += 1
        t += attack + normal
    return sched


def generate(duration: float, schedule: list[dict], seed: int = 0) -> dict:
    sim = TrafficSim(schedule, seed=seed)
    ts, ids, data, label, attack = [], [], [], [], []
    for t, cid, d, lab, typ in sim.frames(duration):
        ts.append(t)
        ids.append(cid)
        data.append(d)
        label.append(lab)
        attack.append(typ)
    return dict(
        ts=np.asarray(ts, dtype=np.float64),
        ids=np.asarray(ids, dtype=np.uint16),
        data=np.frombuffer(b"".join(data), dtype=np.uint8).reshape(-1, 8),
        label=np.asarray(label, dtype=np.uint8),
        attack=np.asarray(attack),
    )


def write_csv(path: str, frames: dict, schedule: list[dict] | None = None) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "can_id", "dlc", "data", "label", "attack"])
        for t, cid, d, lab, typ in zip(frames["ts"], frames["ids"], frames["data"], frames["label"], frames["attack"]):
            w.writerow([f"{t:.6f}", f"{int(cid):03X}", 8, bytes(d).hex(), int(lab), typ])
    if schedule is not None:
        with open(path.rsplit(".", 1)[0] + ".schedule.json", "w") as f:
            json.dump(schedule, f, indent=2)


def read_csv(path: str) -> tuple[dict, list[dict]]:
    import pandas as pd

    df = pd.read_csv(path, dtype={"can_id": str, "data": str})
    ids = np.asarray([int(x, 16) for x in df["can_id"]], dtype=np.uint16)
    data = np.frombuffer(bytes.fromhex("".join(df["data"])), dtype=np.uint8).reshape(-1, 8)
    frames = dict(
        ts=df["timestamp"].to_numpy(dtype=np.float64),
        ids=ids,
        data=data,
        label=df["label"].to_numpy(dtype=np.uint8),
        attack=df["attack"].to_numpy(dtype=str),
    )
    sched_path = path.rsplit(".", 1)[0] + ".schedule.json"
    schedule = []
    try:
        with open(sched_path) as f:
            schedule = json.load(f)
    except FileNotFoundError:
        pass
    return frames, schedule


def stream(bus, sim: TrafficSim, duration: float, speed: float = 1.0, stop: threading.Event | None = None,
           verbose: bool = True) -> None:
    """Simülatör karelerini gerçek zamanlı olarak bir python-can veri yoluna yazar."""
    import can

    start = time.time()
    events = sorted([(s["start"], f"SALDIRI basladi: {s['type']} ({s['rate']:.0f} kare/sn)") for s in sim.schedule]
                    + [(s["end"], f"saldiri bitti: {s['type']}") for s in sim.schedule])
    ev_i = 0
    sent = 0
    for t, cid, data, _label, typ in sim.frames(duration):
        if stop is not None and stop.is_set():
            break
        delay = start + t / speed - time.time()
        if delay > 0.002:
            time.sleep(delay)
        while verbose and ev_i < len(events) and events[ev_i][0] <= t:
            print(f"[sim t={events[ev_i][0]:7.1f}s] {events[ev_i][1]}", flush=True)
            ev_i += 1
        try:
            bus.send(can.Message(arbitration_id=cid, data=data, is_extended_id=False))
            sent += 1
        except can.CanError:
            time.sleep(0.001)
    if verbose:
        print(f"[sim] bitti, gonderilen kare: {sent}", flush=True)


class AttackInjector:
    """Dashboard'dan seçilen saldırı senaryosunu canlı olarak bir CAN veri yoluna enjekte eder.

    senaryo: "auto" (normal 12 sn / saldırı 8 sn döngüsü: DoS -> fuzzing -> spoof), "normal" (saldırı yok)
    ya da tek bir saldırı türü ("dos", "fuzzy", "spoof", "replay"; seçildiği sürece devam eder).
    Yalnızca simülasyon/sanal CAN (vcan0) ile kullanım içindir; gerçek araçta kullanılmamalıdır.
    """

    RATES = {"dos": 1200.0, "fuzzy": 250.0, "spoof": 60.0, "replay": 60.0}

    def __init__(self, bus, get_scenario, history_sim: "TrafficSim | None" = None, seed: int = 7,
                 normal: float = 12.0, attack: float = 8.0):
        self.bus, self.get_scenario = bus, get_scenario
        self.rng = random.Random(seed)
        self.sim = history_sim or TrafficSim([], seed=seed)  # replay için dinlenen meşru kareler buradan
        self.sim.att_counters = [0]
        self.normal, self.attack = normal, attack
        self.current = "normal"  # şu an enjekte edilen gerçek saldırı (doğrulama için olaylara eklenir)
        self.t0 = time.time()
        self.sent = 0

    def observe(self, cid: int, data: bytes) -> None:
        """Gerçek/sanal veri yolundan okunan meşru kareleri replay saldırısı için sakla."""
        for i, e in enumerate(ECUS):
            if e["id"] == cid:
                self.sim.history[i].append(bytes(data))
                return

    def _effective(self) -> str:
        sc = self.get_scenario()
        if sc == "auto":
            cyc = self.normal + self.attack
            k, ph = divmod(time.time() - self.t0, cyc)
            return ATTACKS[int(k) % 3] if ph >= self.normal else "normal"
        return sc if sc in self.RATES else "normal"

    def run(self, stop: threading.Event) -> None:
        import can

        next_t = time.time()
        while not stop.is_set():
            typ = self._effective()
            self.current = typ
            if typ == "normal":
                time.sleep(0.02)
                next_t = time.time()
                continue
            now = time.time()
            seg = dict(type=typ, target=1)
            while next_t <= now:  # gecikmeyi telafi et, ama tek seferde en fazla 50 kare
                cid, data = self.sim._attack_frame(seg, 0, now)
                try:
                    self.bus.send(can.Message(arbitration_id=cid, data=data, is_extended_id=False))
                    self.sent += 1
                except can.CanError:
                    pass
                next_t += self.rng.expovariate(self.RATES[typ])
                if now - next_t > 0.25:
                    next_t = now
            time.sleep(min(0.005, max(0.0, next_t - time.time())))


def _cmd_generate(a):
    types = ALL_ATTACKS if a.with_replay else ATTACKS
    sched = random_schedule(a.duration, seed=a.seed, types=types)
    frames = generate(a.duration, sched, seed=a.seed)
    write_csv(a.out, frames, sched)
    n_att = int(frames["label"].sum())
    print(f"{a.out}: {len(frames['ts'])} kare, {n_att} saldiri karesi, {len(sched)} saldiri dilimi")


def _cmd_live(a):
    import can

    kw = {"interface": a.interface, "channel": a.channel}
    bus = can.Bus(**kw)
    sched = [] if a.normal_only else cyclic_schedule(a.duration, normal=a.normal, attack=a.attack)
    sim = TrafficSim(sched, seed=a.seed)
    print(f"Canli trafik: {a.interface}:{a.channel}, {len(sched)} saldiri dilimi planli", flush=True)
    try:
        stream(bus, sim, a.duration, speed=a.speed)
    except KeyboardInterrupt:
        pass
    finally:
        bus.shutdown()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="etiketli CSV veri seti uret")
    g.add_argument("--out", required=True)
    g.add_argument("--duration", type=float, default=600.0)
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--with-replay", action="store_true", help="egitimde olmayan replay saldirisini da ekle (test icin)")
    g.set_defaults(fn=_cmd_generate)
    l = sub.add_parser("live", help="canli trafik gonder")
    l.add_argument("--interface", default="socketcan")
    l.add_argument("--channel", default="vcan0")
    l.add_argument("--duration", type=float, default=3600.0)
    l.add_argument("--normal", type=float, default=12.0, help="normal trafik suresi (sn)")
    l.add_argument("--attack", type=float, default=8.0, help="saldiri suresi (sn)")
    l.add_argument("--speed", type=float, default=1.0)
    l.add_argument("--seed", type=int, default=0)
    l.add_argument("--normal-only", action="store_true",
                   help="yalnizca normal trafik; saldirilari dashboard uzerinden (ids.realtime --inject) baslatin")
    l.set_defaults(fn=_cmd_live)
    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
