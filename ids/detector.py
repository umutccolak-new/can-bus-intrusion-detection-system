"""Üç katmanlı tespit: kural tabanlı bütünlük kontrolleri + Isolation Forest + Random Forest.

  1. Kurallar (bilgi gerektirmez): bilinmeyen CAN ID, sayaç (rolling counter) ihlali, checksum hatası
  2. Isolation Forest (öğretmensiz): frekans/zamanlama anomalisi, bilinmeyen saldırılar
  3. Random Forest (öğretmenli): saldırı türü (dos / fuzzy / spoof)

Not: Normal trafikte bilinmeyen ID, sayaç ihlali ve checksum hatası hep 0 olduğu için
Isolation Forest bu sabit özellikleri bölemez; bu yüzden onları açık kurallarla kontrol ediyoruz.
"""
from __future__ import annotations

import numpy as np

COUNTER_VIOL_THR = 0.05  # gerçek veri yolunda ara sıra kaçan kareler için tolerans


def rule_flags(X: np.ndarray, names: list[str]) -> dict[str, np.ndarray]:
    X = np.atleast_2d(X)
    return {
        "bilinmeyen_id": X[:, names.index("frac_unknown")] > 0,
        "sayac_ihlali": X[:, names.index("counter_viol_frac")] > COUNTER_VIOL_THR,
        "checksum_hatasi": X[:, names.index("checksum_fail_frac")] > 0,
    }


def predict_batch(bundle: dict, X: np.ndarray) -> dict[str, np.ndarray]:
    names = bundle["feature_names"]
    flags = rule_flags(X, names)
    rule_bin = np.zeros(len(X), dtype=bool)
    for v in flags.values():
        rule_bin |= v
    if_score = bundle["iforest"].decision_function(X)
    if_bin = if_score < bundle["if_threshold"]
    rf_type = bundle["rf"].predict(X)
    rf_bin = rf_type != "normal"
    return dict(rules=rule_bin, iforest=if_bin, unsupervised=rule_bin | if_bin, rf=rf_bin,
                hybrid=rule_bin | if_bin | rf_bin, if_score=if_score, rf_type=rf_type)


class Detector:
    """Gerçek zamanlı kullanım için tek pencere tahmini."""

    def __init__(self, bundle: dict, mode: str = "hybrid"):
        self.b = bundle
        self.mode = mode
        self.names = bundle["feature_names"]
        bundle["rf"].set_params(n_jobs=1)
        bundle["iforest"].set_params(n_jobs=1)
        self.if_offset = 0.0  # dashboard'dan ayarlanan eşik kaydırma (+: daha hassas, -: daha az yanlış alarm)
        self._prev_if = False  # yalnızca-IF alarmları için art arda 2 pencere şartı (yanlış alarmı azaltır)

    def predict(self, x: np.ndarray) -> dict:
        x = np.nan_to_num(x.reshape(1, -1), nan=0.0, posinf=1e6, neginf=-1e6)  # bozuk pencereye karşı koruma
        thr = float(self.b["if_threshold"]) + self.if_offset
        flags = {k: bool(v[0]) for k, v in rule_flags(x, self.names).items()}
        rule_hit = any(flags.values())
        if_score = float(self.b["iforest"].decision_function(x)[0])
        if_alert = if_score < thr
        proba = self.b["rf"].predict_proba(x)[0]
        i = int(np.argmax(proba))
        rf_class = str(self.b["rf"].classes_[i])
        rf_alert = rf_class != "normal"
        if_confirmed = if_alert and self._prev_if
        self._prev_if = if_alert

        if self.mode == "rf":
            alert = rf_alert
        elif self.mode == "unsupervised":
            alert = rule_hit or if_confirmed
        else:
            alert = rule_hit or if_confirmed or rf_alert

        if not alert:
            attack_type = "normal"
        elif rf_alert:
            attack_type = rf_class
        elif rule_hit:
            attack_type = "+".join(k for k, v in flags.items() if v)
        else:
            attack_type = "anomali"
        return dict(alert=bool(alert), attack_type=attack_type, rules=flags, if_score=round(if_score, 4),
                    if_threshold=round(thr, 4), if_alert=bool(if_alert),
                    rf_class=rf_class, rf_conf=round(float(proba[i]), 3))
