"""Gerçek CAN trafiğini etiketli CSV olarak kaydeder (sim.py ile aynı format).

Her kayıt tek bir moda aittir. ESP32'yi seri monitörden ilgili moda alıp kaydı başlatın:

    python -m ids.record --channel can0 --label normal --seconds 120 --out data/hw_normal.csv
    python -m ids.record --channel can0 --label dos    --seconds 30  --out data/hw_dos.csv
    python -m ids.record --channel can0 --label fuzzy  --seconds 30  --out data/hw_fuzzy.csv
    python -m ids.record --channel can0 --label spoof  --seconds 30  --out data/hw_spoof.csv

Saldırı kayıtlarında bütün kareler o saldırı etiketini alır; pencere düzeyinde değerlendirme için
yeterlidir (saldırı kayıt boyunca sürer). Sonra:
    python -m ids.evaluate data/hw_*.csv
    python -m ids.train --train data/train.csv,data/hw_normal.csv,data/hw_dos.csv,...
"""
from __future__ import annotations

import argparse
import time

import numpy as np

from .sim import write_csv


def main(argv=None):
    import can

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--interface", default="socketcan")
    p.add_argument("--channel", default="can0")
    p.add_argument("--label", required=True, choices=["normal", "dos", "fuzzy", "spoof", "replay"])
    p.add_argument("--seconds", type=float, default=60.0)
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)

    bus = can.Bus(interface=a.interface, channel=a.channel)
    ts, ids, data = [], [], []
    t0 = time.time()
    print(f"kayit: {a.interface}:{a.channel}, etiket={a.label}, {a.seconds:.0f} sn ...", flush=True)
    try:
        while time.time() - t0 < a.seconds:
            m = bus.recv(timeout=0.5)
            if m is None or m.is_error_frame or m.is_remote_frame:
                continue
            ts.append(m.timestamp or time.time())
            ids.append(m.arbitration_id)
            data.append(bytes(m.data).ljust(8, b"\x00")[:8])
    except KeyboardInterrupt:
        pass
    finally:
        bus.shutdown()
    if not ts:
        print("HIC KARE ALINMADI: kablolama, bitrate, kristal ve 'ip link' durumunu kontrol edin.")
        return
    tsa = np.asarray(ts) - ts[0]
    lab = 0 if a.label == "normal" else 1
    frames = dict(ts=tsa, ids=np.asarray(ids, dtype=np.uint16),
                  data=np.frombuffer(b"".join(data), dtype=np.uint8).reshape(-1, 8),
                  label=np.full(len(ts), lab, dtype=np.uint8), attack=np.full(len(ts), a.label))
    write_csv(a.out, frames)
    uniq, cnt = np.unique(frames["ids"], return_counts=True)
    print(f"{a.out}: {len(ts)} kare, {len(ts) / max(tsa[-1], 1e-9):.0f} kare/sn")
    for u, c in sorted(zip(uniq, cnt), key=lambda x: -x[1])[:10]:
        print(f"  ID 0x{int(u):03X}: {c}")


if __name__ == "__main__":
    main()
