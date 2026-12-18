"""Kayıtlı CSV dosyalarını eğitilmiş modelle değerlendirir (ör. gerçek donanım kayıtları).

    python -m ids.evaluate data/hw_normal.csv data/hw_dos.csv data/hw_fuzzy.csv data/hw_spoof.csv

Normal kayıtta düşük alarm oranı (yanlış alarm), saldırı kayıtlarında yüksek alarm oranı (yakalama) beklenir.
"""
from __future__ import annotations

import argparse
import json

import numpy as np

from .detector import predict_batch
from .features import build_windows
from .model import load_bundle
from .sim import read_csv


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("csv", nargs="+")
    p.add_argument("--bundle", default="models/ids_bundle.joblib")
    p.add_argument("--out", default="results/hw_eval.json")
    a = p.parse_args(argv)
    b = load_bundle(a.bundle)
    rows = {}
    print(f"{'dosya':32s} {'etiket':8s} {'pencere':>7s} {'kural':>7s} {'IF':>7s} {'RF':>7s} {'hibrit':>7s}  RF tur dagilimi")
    for path in a.csv:
        fr, _ = read_csv(path)
        X, yb, yt, _ = build_windows(fr, b["known_ids"], b["window"])
        pr = predict_batch(b, X)
        lab = str(fr["attack"][0])
        rates = {k: round(float(pr[k].mean()), 4) for k in ("rules", "iforest", "rf", "hybrid")}
        types, cnt = np.unique(pr["rf_type"], return_counts=True)
        dist = {str(t): int(c) for t, c in zip(types, cnt)}
        rows[path] = dict(label=lab, windows=len(X), alarm_rate=rates, rf_types=dist)
        print(f"{path:32s} {lab:8s} {len(X):7d} " + " ".join(f"{100 * rates[k]:6.1f}%" for k in
                                                         ("rules", "iforest", "rf", "hybrid")) + f"  {dist}")
    with open(a.out, "w") as f:
        json.dump(rows, f, indent=2)
    print(f"\nnormal kayitta alarm orani = yanlis alarm orani; saldiri kayitlarinda = yakalama orani. -> {a.out}")


if __name__ == "__main__":
    main()
