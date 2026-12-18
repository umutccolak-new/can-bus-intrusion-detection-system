"""Model paketini yükler; yüklenemezse (ör. farklı scikit-learn sürümü) otomatik olarak yeniden eğitir.

Eğitim verisi sabit tohumla üretildiği için yeniden eğitim aynı sonuçları verir (~10 sn, Pi 5'te ~1 dk).
"""
from __future__ import annotations

import os

import joblib


def load_bundle(path: str = "models/ids_bundle.joblib") -> dict:
    try:
        return joblib.load(path)
    except Exception as e:  # dosya yok, bozuk ya da scikit-learn sürümü uyumsuz
        print(f"[uyari] model yuklenemedi ({type(e).__name__}: {e}); yeniden egitiliyor...", flush=True)
    from . import train

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    train.main(["--models", os.path.dirname(path) or "."])
    return joblib.load(path)
