"""Model eğitimi ve değerlendirmesi.

İki model:
  * Isolation Forest  : yalnızca normal trafikle eğitilir (öğretmensiz, bilinmeyen saldırıları da yakalayabilir)
  * Random Forest     : etiketli veriyle eğitilir (öğretmenli, saldırı türünü de söyler)

Kullanım:
    python -m ids.train --train data/train.csv --test data/test.csv
    # CSV yoksa simülatörden otomatik üretir.
    # Gerçek CAN kaydıyla (ids.record çıktısı) da çalışır.
"""
from __future__ import annotations

import argparse
import json
import os
import time

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score, precision_score, recall_score

from . import sim
from .detector import predict_batch
from .features import WINDOW, build_windows, feature_names, window_features


def _load_or_generate(path: str, duration: float, seed: int, types=sim.ATTACKS):
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        sched = sim.random_schedule(duration, seed=seed, types=types)
        sim.write_csv(path, sim.generate(duration, sched, seed=seed), sched)
        print(f"uretildi: {path}")
    return sim.read_csv(path)


def _binary_metrics(y_true, y_pred) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return dict(
        precision=round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        recall=round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        f1=round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        fpr=round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
        tp=int(tp), fp=int(fp), tn=int(tn), fn=int(fn),
    )


def _per_type_recall(y_type, y_pred_bin) -> dict:
    out = {}
    for t in sorted(set(y_type)):
        if t == "normal":
            continue
        m = y_type == t
        out[t] = round(float(y_pred_bin[m].mean()), 4)
    return out


def _latency(schedule, t_start, y_pred_bin, window) -> dict:
    """Her saldırı dilimi için: saldırı başlangıcından ilk alarm veren pencerenin bitişine kadar geçen süre."""
    lat, missed = [], 0
    t_end = t_start + window
    for seg in schedule:
        idx = np.where((t_end > seg["start"]) & (t_start < seg["end"]) & (y_pred_bin == 1))[0]
        if len(idx) == 0:
            missed += 1
            continue
        lat.append(max(0.0, float(t_end[idx[0]] - seg["start"])))
    if not lat:
        return dict(mean_s=None, median_s=None, max_s=None, detected=0, missed=missed)
    return dict(mean_s=round(float(np.mean(lat)), 3), median_s=round(float(np.median(lat)), 3),
                max_s=round(float(np.max(lat)), 3), detected=len(lat), missed=missed)


def _plots(out_dir, t_start, X, y_bin, if_score, thr, rf_bin, y_type, rf_type, classes, names):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fps = X[:, names.index("n_frames")] / WINDOW
    fig, ax = plt.subplots(3, 1, figsize=(12, 7), sharex=True)
    for a in ax:
        on = False
        for i, v in enumerate(y_bin):
            if v and not on:
                s, on = t_start[i], True
            if on and (not v or i == len(y_bin) - 1):
                a.axvspan(s, t_start[i], color="tab:red", alpha=0.12, lw=0)
                on = False
    ax[0].plot(t_start, fps, lw=0.8)
    ax[0].set_ylabel("kare/sn")
    ax[0].set_yscale("log")
    ax[0].set_title("Test trafigi (kirmizi alanlar: gercek saldiri)")
    ax[1].plot(t_start, if_score, lw=0.8, color="tab:purple")
    ax[1].axhline(thr, color="k", ls="--", lw=0.8, label="esik")
    ax[1].set_ylabel("IF skoru")
    ax[1].legend(loc="lower right")
    ax[2].step(t_start, rf_bin, where="post", lw=0.8, color="tab:green")
    ax[2].set_ylabel("hibrit alarm")
    ax[2].set_xlabel("zaman (sn)")
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "timeline.png"), dpi=130)
    plt.close(fig)

    cm = confusion_matrix(y_type, rf_type, labels=classes)
    fig, a = plt.subplots(figsize=(5, 4.2))
    a.imshow(cm, cmap="Blues")
    a.set_xticks(range(len(classes)), classes)
    a.set_yticks(range(len(classes)), classes)
    a.set_xlabel("tahmin")
    a.set_ylabel("gercek")
    for i in range(len(classes)):
        for j in range(len(classes)):
            a.text(j, i, cm[i, j], ha="center", va="center", color="white" if cm[i, j] > cm.max() / 2 else "black")
    a.set_title("Random Forest karisiklik matrisi")
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "confusion_rf.png"), dpi=130)
    plt.close(fig)


def _bench(bundle, frames, n=300) -> dict:
    """Pencere başına özellik çıkarımı + iki modelin çıkarım süresi (ms). Pi'de tekrar çalıştırın."""
    ts, ids, data = frames["ts"], frames["ids"], frames["data"]
    edges = np.searchsorted(ts, WINDOW * np.arange(n + 1))
    t_feat = t_if = t_rf = 0.0
    for w in range(n):
        a, b = edges[w], edges[w + 1]
        t0 = time.perf_counter()
        x = window_features(ts[a:b], ids[a:b], data[a:b], bundle["known_ids"]).reshape(1, -1)
        t1 = time.perf_counter()
        bundle["iforest"].decision_function(x)
        t2 = time.perf_counter()
        bundle["rf"].predict_proba(x)
        t3 = time.perf_counter()
        t_feat, t_if, t_rf = t_feat + t1 - t0, t_if + t2 - t1, t_rf + t3 - t2
    return dict(features_ms=round(1000 * t_feat / n, 3), iforest_ms=round(1000 * t_if / n, 3),
                rf_ms=round(1000 * t_rf / n, 3), windows=n)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--train", default="data/train.csv")
    p.add_argument("--test", default="data/test.csv")
    p.add_argument("--models", default="models")
    p.add_argument("--results", default="results")
    p.add_argument("--fpr-target", type=float, default=1.0, help="IF esigi: normal egitim skorlarinin yuzdeligi")
    p.add_argument("--seed", type=int, default=42)
    a = p.parse_args(argv)
    os.makedirs(a.models, exist_ok=True)
    os.makedirs(a.results, exist_ok=True)

    # --train virgülle ayrılmış birden çok CSV alabilir (ör. simülasyon + gerçek donanım kayıtları)
    trains = [_load_or_generate(pth, 900, 1)[0] for pth in a.train.split(",")]
    te, te_sched = _load_or_generate(a.test, 400, 2, types=sim.ALL_ATTACKS)
    known = sorted({int(x) for tr in trains for x in np.unique(tr["ids"][tr["label"] == 0])})
    names = feature_names(known)
    print(f"bilinen ID'ler: {[hex(k) for k in known]}")

    parts = [build_windows(tr, known) for tr in trains]
    Xtr = np.vstack([p_[0] for p_ in parts])
    ytr = np.concatenate([p_[1] for p_ in parts])
    ttr = np.concatenate([p_[2] for p_ in parts])
    Xte, yte, tte, t_start = build_windows(te, known)
    print(f"egitim pencereleri: {len(Xtr)} (saldiri %{100 * ytr.mean():.1f}) | test: {len(Xte)} (saldiri %{100 * yte.mean():.1f})")

    t0 = time.time()
    iforest = IsolationForest(n_estimators=200, contamination="auto", random_state=a.seed).fit(Xtr[ytr == 0])
    thr = float(np.percentile(iforest.decision_function(Xtr[ytr == 0]), a.fpr_target))
    rf = RandomForestClassifier(n_estimators=100, max_depth=12, class_weight="balanced", random_state=a.seed,
                                n_jobs=-1).fit(Xtr, ttr)
    rf.set_params(n_jobs=1)  # tek pencere tahmininde iş parçacığı açma maliyetini önler
    print(f"egitim suresi: {time.time() - t0:.1f} sn")

    bundle = dict(known_ids=known, window=WINDOW, feature_names=names, iforest=iforest,
                  if_threshold=thr, rf=rf, created=time.strftime("%Y-%m-%d %H:%M"))
    joblib.dump(bundle, os.path.join(a.models, "ids_bundle.joblib"))

    pr = predict_batch(bundle, Xte)
    if_score, rf_type = pr["if_score"], pr["rf_type"]
    classes = [c for c in ["normal", "dos", "fuzzy", "spoof", "replay"] if c in set(tte) | set(rf_type)]

    def block(key):
        b = pr[key].astype(int)
        return dict(**_binary_metrics(yte, b), recall_by_type=_per_type_recall(tte, b),
                    latency=_latency(te_sched, t_start, b, WINDOW))

    metrics = dict(
        data=dict(train_windows=len(Xtr), test_windows=len(Xte), window_s=WINDOW,
                  test_attack_ratio=round(float(yte.mean()), 4), test_segments=len(te_sched),
                  note="replay saldirisi egitimde yok, yalnizca testte"),
        rules=block("rules"),
        isolation_forest=dict(**block("iforest"), threshold=round(thr, 5)),
        unsupervised=block("unsupervised"),
        random_forest=dict(**block("rf"),
                           report=classification_report(tte, rf_type, labels=classes, output_dict=True, zero_division=0)),
        hybrid=block("hybrid"),
        feature_importance=dict(sorted(zip(names, np.round(rf.feature_importances_, 4).tolist()),
                                       key=lambda kv: -kv[1])),
        inference_benchmark_this_host=_bench(bundle, te),
    )
    with open(os.path.join(a.results, "metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2, ensure_ascii=False)
    _plots(a.results, t_start, Xte, yte, if_score, thr, pr["hybrid"].astype(int), tte, rf_type, classes, names)

    for k in ("rules", "isolation_forest", "unsupervised", "random_forest", "hybrid"):
        m = metrics[k]
        print(f"{k:17s} P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} FPR={m['fpr']:.3f} "
              f"tur-recall={m['recall_by_type']} gecikme(ort)={m['latency']['mean_s']}s kacan={m['latency']['missed']}")
    print(classification_report(tte, rf_type, labels=classes, zero_division=0))
    print(f"kaydedildi: {a.models}/ids_bundle.joblib, {a.results}/metrics.json, timeline.png, confusion_rf.png")


if __name__ == "__main__":
    main()
