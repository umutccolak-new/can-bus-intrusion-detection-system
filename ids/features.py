"""Pencere bazlı özellik çıkarımı (eğitimde ve gerçek zamanlıda aynı kod kullanılır)."""
from __future__ import annotations

import numpy as np

WINDOW = 0.2  # saniye


def feature_names(known_ids) -> list[str]:
    base = [
        "n_frames", "n_unique_ids", "id_entropy", "frac_unknown",
        "iat_mean", "iat_std", "iat_max", "iat_min",
        "byte_mean", "byte_std", "counter_viol_frac", "checksum_fail_frac",
    ]
    return base + [f"cnt_{k:03X}" for k in known_ids]


def window_features(ts: np.ndarray, ids: np.ndarray, data: np.ndarray, known_ids, window: float = WINDOW) -> np.ndarray:
    """Tek bir zaman penceresindeki kareler için özellik vektörü."""
    k = len(known_ids)
    out = np.zeros(12 + k, dtype=np.float64)
    n = len(ts)
    if n == 0:
        out[4] = out[6] = out[7] = window  # sessiz veri yolu: aralıklar pencere boyu kadar
        return out
    uniq, counts = np.unique(ids, return_counts=True)
    p = counts / n
    known_mask = np.isin(ids, known_ids)
    out[0] = n
    out[1] = len(uniq)
    out[2] = float(-(p * np.log2(p)).sum())
    out[3] = 1.0 - float(known_mask.mean())
    if n > 1:
        iat = np.diff(ts)
        out[4], out[5], out[6], out[7] = iat.mean(), iat.std(), iat.max(), iat.min()
    else:
        out[4] = out[6] = out[7] = window
    out[8] = float(data.mean())
    out[9] = float(data.std())

    kd = data[known_mask].astype(np.int32)
    if len(kd):
        out[11] = float(np.mean(kd[:, 3] != (kd[:, 0] ^ kd[:, 1] ^ kd[:, 2])))
    kid = ids[known_mask]
    viol = checked = 0
    for j, cid in enumerate(known_ids):
        m = kid == cid
        c = int(m.sum())
        out[12 + j] = c
        if c > 1:
            counters = kd[m, 2]
            diffs = (counters[1:] - counters[:-1]) % 16
            viol += int(np.sum(diffs != 1))
            checked += c - 1
    out[10] = viol / checked if checked else 0.0
    return out


def build_windows(frames: dict, known_ids, window: float = WINDOW, duration: float | None = None):
    """Kare dizilerini ardışık pencerelere böl; X, ikili etiket, tür etiketi, pencere başlangıçları döndür."""
    ts, ids, data = frames["ts"], frames["ids"], frames["data"]
    label, attack = frames["label"], frames["attack"]
    end = duration if duration is not None else float(ts[-1])
    n_win = int(end // window)
    edges = np.searchsorted(ts, window * np.arange(n_win + 1))
    X = np.zeros((n_win, 12 + len(known_ids)))
    y_bin = np.zeros(n_win, dtype=np.int8)
    y_type = np.empty(n_win, dtype=object)
    for w in range(n_win):
        a, b = edges[w], edges[w + 1]
        X[w] = window_features(ts[a:b], ids[a:b], data[a:b], known_ids, window)
        lab = label[a:b]
        if lab.any():
            y_bin[w] = 1
            types, cnt = np.unique(attack[a:b][lab == 1], return_counts=True)
            y_type[w] = str(types[np.argmax(cnt)])
        else:
            y_type[w] = "normal"
    t_start = window * np.arange(n_win)
    return X, y_bin, y_type, t_start
