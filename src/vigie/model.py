"""Verdict par fichier : règles explicables + modèle ML léger.

Le modèle (forêt aléatoire, ~quelques centaines de Ko) prend le vecteur de
``features.FEATURE_NAMES`` et renvoie P(fichier chiffré par un ransomware).
Les règles servent de repli sans modèle et d'explication lisible par un
analyste SOC : chaque alerte cite les signaux qui l'ont déclenchée.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import joblib
import numpy as np

from .features import (FEATURE_NAMES, NON_UNIFORM_FORMATS, ContentProfile, feature_vector,
                       format_shift)

DEFAULT_MODEL = Path(__file__).resolve().parents[2] / "models" / "vigie_rf.joblib"


@dataclass
class Verdict:
    score: float  # 0..1
    reasons: list[str] = field(default_factory=list)

    @property
    def suspicious(self) -> bool:
        return self.score >= 0.5


def always_random(p: ContentProfile, baseline: Optional[ContentProfile]) -> bool:
    """Le fichier était déjà aussi « aléatoire » avant : son contenu ne prouve rien."""
    return (baseline is not None and not format_shift(baseline, p)
            and baseline.frac_uniform_blocks >= p.frac_uniform_blocks - 0.2)


def heuristic_verdict(p: ContentProfile, baseline: Optional[ContentProfile] = None) -> Verdict:
    """Règles transparentes. Chaque règle répond à une limite précise."""
    s, why = 0.0, []
    was_random = always_random(p, baseline)
    legit_ok = p.legit_high_entropy and p.structure_ok == 1.0 and p.deep_valid != 0.0

    if baseline is not None and format_shift(baseline, p):
        s += 0.5
        why.append(f"format réel modifié ({baseline.magic_format} -> {p.magic_format})")
    if baseline is not None and baseline.structure_ok == 1.0 and p.structure_ok == 0.0:
        s += 0.35
        why.append("structure interne du format cassée")
    elif p.structure_ok == 0.0 and p.magic_known:
        s += 0.25
        why.append(f"{p.magic_format} : structure incohérente")
    if p.deep_valid == 0.0 and p.magic_known:
        s += 0.2
        why.append("somme de contrôle interne invalide")
    if p.frac_uniform_blocks >= 0.15 and not legit_ok and not was_random:
        s += 0.35
        why.append(f"{p.frac_uniform_blocks:.0%} des blocs statistiquement aléatoires (chi²)")
    if p.magic_format in NON_UNIFORM_FORMATS and p.frac_uniform_blocks > 0:
        s += 0.5
        why.append(f"bloc(s) aléatoire(s) dans un {p.magic_format}, format jamais uniforme")
    if p.expected_format and p.magic_format == "unknown" and p.expected_format != "unknown":
        s += 0.15
        why.append(f"extension .{p.ext} sans en-tête {p.expected_format}")
    if p.base64_ratio > 0.98 and p.sampled_entropy > 5.8 and p.printable_ratio > 0.98:
        if baseline is not None and baseline.base64_ratio < 0.9:
            s += 0.5
            why.append("fichier converti en Base64 à entropie maximale (masquage d'entropie)")
        elif baseline is None:
            # Base64 légitime : .pem, .b64, pièces jointes... dont l'extension est textuelle.
            s += 0.35 if p.expected_format == "text" else 0.5
            why.append("contenu entièrement Base64 à entropie maximale pour cet alphabet")
    if not p.magic_known and p.frac_uniform_blocks > 0 and not was_random:
        ents = p.block_entropies or [8.0]
        if p.frac_uniform_blocks < 1.0 and min(ents) < 7.0:
            s += 0.5
            why.append("blocs aléatoires mêlés à des blocs structurés, format inconnu (chiffrement partiel)")
        elif p.frac_uniform_blocks >= 0.15:
            s += 0.2
            why.append("données aléatoires sans format identifiable")
    if baseline is not None and p.sampled_entropy - baseline.sampled_entropy > 1.0 and not legit_ok:
        s += 0.15
        why.append(f"entropie +{p.sampled_entropy - baseline.sampled_entropy:.1f} bit/octet")
    if legit_ok:
        s -= 0.4
        why.append(f"{p.magic_format} valide (compression légitime)")
    return Verdict(float(min(1.0, max(0.0, s))), why)


class FileClassifier:
    """Règles d'abord, modèle ML en renfort.

    Le banc d'essai montre que les deux se complètent : les règles généralisent aux
    modes d'attaque inédits, le modèle rattrape les cas ténus (en-tête épargné)."""

    def __init__(self, model_path: Optional[Path] = None, use_ml: bool = True):
        self.model = None
        self.meta: dict = {}
        path = Path(model_path) if model_path else DEFAULT_MODEL
        if use_ml and path.exists():
            self.model = joblib.load(path)
            if hasattr(self.model, "n_jobs"):
                self.model.n_jobs = 1  # prédiction unitaire : le parallélisme coûte plus qu'il ne rapporte
            meta_path = path.with_suffix(".json")
            if meta_path.exists():
                self.meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if self.meta.get("features", FEATURE_NAMES) != FEATURE_NAMES:
                raise RuntimeError("modèle incompatible avec la version des caractéristiques")

    @property
    def mode(self) -> str:
        return "règles + ML" if self.model is not None else "règles"

    def verdict(self, p: ContentProfile, baseline: Optional[ContentProfile] = None) -> Verdict:
        h = heuristic_verdict(p, baseline)
        if self.model is None or h.suspicious or (not p.magic_known and always_random(p, baseline)):
            return h
        prob = self.ml_score(p, baseline)
        return Verdict(max(h.score, prob), [f"modèle ML : p={prob:.2f}"] + h.reasons)

    def ml_score(self, p: ContentProfile, baseline: Optional[ContentProfile] = None) -> float:
        x = np.asarray([feature_vector(p, baseline)], dtype=np.float64)
        return float(self.model.predict_proba(x)[0, 1])


def train_model(X: np.ndarray, y: np.ndarray, out: Path, seed: int = 0, extra_meta: Optional[dict] = None):
    from sklearn.ensemble import RandomForestClassifier

    clf = RandomForestClassifier(n_estimators=150, min_samples_leaf=2, class_weight="balanced",
                                 n_jobs=-1, random_state=seed)
    clf.fit(X, y)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(clf, out, compress=3)
    meta = {
        "features": FEATURE_NAMES,
        "n_samples": int(len(y)),
        "positives": int(y.sum()),
        "importances": dict(sorted(zip(FEATURE_NAMES, map(float, clf.feature_importances_)),
                                   key=lambda kv: -kv[1])),
        **(extra_meta or {}),
    }
    out.with_suffix(".json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    return clf
