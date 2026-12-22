"""Banc d'essai reproductible.

Deux niveaux d'évaluation :

A. **Par fichier** — chaque fichier du corpus est décliné en variantes
   légitimes (édition, gzip, zip, xz, ré-encodage image, ré-enregistrement
   bureautique) et en variantes chiffrées (5 modes). On compare :
     * B1 « entropie globale > 7,5 » (approche historique),
     * B2 « entropie > 7,5 sauf format compressé connu » (filtrage par type),
     * règles seules, ML seul, et Vigie (règles + ML).
   Deux réglages : pré-image connue / inconnue. Plus un test de
   **généralisation** : le modèle est entraîné SANS un mode d'attaque puis
   testé sur ce mode inédit (leave-one-attack-out).

B. **Par processus** — scénarios complets dans des bacs à sable vierges
   (corpus de graines différentes de l'entraînement : pas de fuite). Mesures :
   détection oui/non, fichiers perdus avant gel du processus, faux positifs
   sur 10 charges de travail légitimes « qui ressemblent à un ransomware ».
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import lzma
import os
import random
import shutil
import statistics
import tempfile
import time
import zipfile
import zlib
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np

from .corpus import generate_corpus
from .engine import DetectionEngine, EngineConfig
from .features import FEATURE_NAMES, HIGH_ENTROPY_FORMATS, ContentProfile, analyze, feature_vector, shannon_entropy
from .model import ML_THRESHOLD, FileClassifier, Verdict, heuristic_verdict, train_model
from .sandbox import INTERNAL_FILES, init_sandbox
from .simulator import MODES, VirtualClock, SafeRansomwareSimulator, _apply, _regions, _wrap
from .workloads import WORKLOADS, run_workload

ENTROPY_THRESHOLD = 7.5
# Suffixes inconnus appliqués aux DEUX classes : l'extension ne doit pas révéler l'étiquette.
NEUTRAL_EXT = (".bak", ".old", ".x7k2", ".data1")


# ---------------------------------------------------------------------------
# A. Jeu de données par fichier
# ---------------------------------------------------------------------------
@dataclass
class Sample:
    group: str
    kind: str
    label: int
    x_with: list[float]
    x_without: list[float]
    full_entropy: float
    profile: ContentProfile
    baseline: ContentProfile


def _encrypt_bytes(data: bytes, mode: str, key: bytes, name: str = "f") -> tuple[bytes, bool]:
    buf = bytearray(data)
    regions = [(a, b) for a, b in _regions(mode, len(buf)) if b > a]
    nonce = os.urandom(16)
    _apply(buf, key, nonce, regions)
    return _wrap(mode, bytes(buf), name), bool(regions)


def _benign_variants(path: Path, data: bytes, rng: random.Random) -> list[tuple[str, str, bytes]]:
    """(type, nom_de_fichier, contenu)"""
    name, ext = path.name, path.suffix.lower()
    out = []
    out.append(("benin:intact", name, data))
    if ext in (".txt", ".md", ".csv", ".log", ".json", ".html"):
        out.append(("benin:edition", name, data + b"\nmodification utilisateur\n"))
    elif ext == ".dat":
        out.append(("benin:cache-binaire", name, zlib.compress(zlib.decompress(data)[::-1])))
    out.append(("benin:gzip", name + ".gz", gzip.compress(data)))
    out.append(("benin:xz", name + ".xz", lzma.compress(data)))
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    out.append(("benin:zip", name + ".zip", zbuf.getvalue()))
    if ext in (".jpg", ".png", ".bmp"):
        from PIL import Image

        b = io.BytesIO()
        try:
            Image.open(io.BytesIO(data)).convert("RGB").save(b, "JPEG", quality=rng.choice([70, 80, 90]))
            out.append(("benin:reencodage-jpeg", path.stem + ".jpg", b.getvalue()))
        except (OSError, ValueError, SyntaxError):
            pass  # image réelle abîmée : pas de variante ré-encodée
    if ext in (".docx", ".xlsx", ".pptx"):
        src = zipfile.ZipFile(io.BytesIO(data))
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            for it in src.infolist():
                z.writestr(it, src.read(it).replace(b"</doc>", b"<p>v2</p></doc>"))
        out.append(("benin:office", name, b.getvalue()))
    return out


def build_file_dataset(corpus: Path, seed: int = 0, log=print, keep=lambda p: True) -> tuple[list[Sample], int]:
    rng = random.Random(seed)
    key = os.urandom(32)
    samples: list[Sample] = []
    skipped = 0
    work = Path(tempfile.mkdtemp(prefix="vigie_ds_"))
    originals = [p for p in corpus.rglob("*") if p.is_file() and p.name not in INTERNAL_FILES and keep(p)]
    for i, src in enumerate(originals):
        data = src.read_bytes()
        base = analyze(str(src))
        if base is None:
            continue
        variants = _benign_variants(src, data, rng)
        for mode in MODES:
            enc, touched = _encrypt_bytes(data, mode, key, src.name)
            if not touched:
                skipped += 1  # fichier trop petit : ce mode n'en chiffre aucun octet
                continue
            variants.append((f"attaque:{mode}", src.name, enc))
        d = work / f"{i:05d}"
        d.mkdir()
        for kind, fname, content in variants:
            fp = d / (fname + rng.choice(NEUTRAL_EXT) if rng.random() < 0.5 else fname)
            fp.write_bytes(content)
            prof = analyze(str(fp))
            if prof is None:
                continue
            samples.append(Sample(
                group=str(src), kind=kind, label=int(kind.startswith("attaque")),
                x_with=feature_vector(prof, base), x_without=feature_vector(prof, None),
                full_entropy=shannon_entropy(content), profile=prof, baseline=base,
            ))
        shutil.rmtree(d, ignore_errors=True)
        if log and (i + 1) % 100 == 0:
            log(f"  … {i + 1}/{len(originals)} fichiers déclinés")
    shutil.rmtree(work, ignore_errors=True)
    return samples, skipped


def _b1(s: Sample) -> int:
    return int(s.full_entropy > ENTROPY_THRESHOLD)


def _b2(s: Sample) -> int:
    return int(s.full_entropy > ENTROPY_THRESHOLD and s.profile.magic_format not in HIGH_ENTROPY_FORMATS)


def _rates(y: np.ndarray, pred: np.ndarray) -> dict:
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": prec, "rappel": rec, "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
            "tfp": fp / (fp + tn) if fp + tn else 0.0, "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def evaluate_file_level(samples: list[Sample], seed: int = 0) -> tuple[dict, object]:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import GroupShuffleSplit

    groups = np.array([s.group for s in samples])
    y = np.array([s.label for s in samples])
    kinds = np.array([s.kind for s in samples])
    Xw = np.array([s.x_with for s in samples])
    Xo = np.array([s.x_without for s in samples])
    tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=seed).split(Xw, y, groups))

    def fit(idx):
        clf = RandomForestClassifier(n_estimators=150, min_samples_leaf=2, class_weight="balanced",
                                     n_jobs=-1, random_state=seed)
        clf.fit(np.vstack([Xw[idx], Xo[idx]]), np.concatenate([y[idx], y[idx]]))
        return clf

    def rules(idx, with_b):
        return np.array([int(heuristic_verdict(samples[i].profile, samples[i].baseline if with_b else None).suspicious)
                         for i in idx])

    def ml(c, idx, with_b):
        return (c.predict_proba((Xw if with_b else Xo)[idx])[:, 1] >= 0.5).astype(int)

    def hybrid(c, idx, with_b):  # même logique que FileClassifier.verdict, vectorisée
        if with_b:
            return rules(idx, True)
        return np.maximum(rules(idx, False), (c.predict_proba(Xo[idx])[:, 1] >= ML_THRESHOLD).astype(int))

    clf = fit(tr)
    res: dict = {"n_echantillons": len(samples), "n_test": int(len(te)), "reglages": {}}
    for setting, with_b in (("pre-image connue", True), ("pre-image inconnue", False)):
        preds = {
            "B1 entropie globale": np.array([_b1(samples[i]) for i in te]),
            "B2 entropie + type": np.array([_b2(samples[i]) for i in te]),
            "Règles seules": rules(te, with_b),
            "ML seul": ml(clf, te, with_b),
            "**Vigie**": hybrid(clf, te, with_b),
        }
        block = {"global": {k: _rates(y[te], p) for k, p in preds.items()}, "par_type": {}}
        for kind in sorted(set(kinds[te])):
            m = kinds[te] == kind
            block["par_type"][kind] = {"n": int(m.sum()),
                                       **{k: float(p[m].mean()) for k, p in preds.items()}}
        res["reglages"][setting] = block

    # Généralisation à un mode d'attaque jamais vu à l'entraînement
    loao = {}
    for mode in MODES:
        idx_tr = np.array([i for i in tr if kinds[i] != f"attaque:{mode}"])
        c = fit(idx_tr)
        m_att = np.array([i for i in te if kinds[i] == f"attaque:{mode}"])
        m_ben = np.array([i for i in te if y[i] == 0])
        loao[mode] = {f"{name}, {'avec' if wb else 'sans'} pré-image": float(f(c, m_att, wb).mean())
                      for name, f in (("ML seul", ml), ("Vigie", hybrid)) for wb in (False, True)}
        loao[mode]["TFP Vigie, avec pré-image"] = float(hybrid(c, m_ben, True).mean())
    res["generalisation_mode_inedit"] = loao
    return res, clf


# ---------------------------------------------------------------------------
# Vrais fichiers
# ---------------------------------------------------------------------------
REAL_FEATURES = Path(__file__).resolve().parents[2] / "models" / "real_features.npz"
REAL_LOTS = 8  # découpage pour le calcul en parallèle


def _lot(p: Path) -> int:
    return int(hashlib.md5(p.name.encode(), usedforsecurity=False).hexdigest(), 16) % REAL_LOTS


def _real_lot(args: tuple[str, int]) -> list[Sample]:
    root, k = args
    return build_file_dataset(Path(root), seed=k, log=None, keep=lambda p: _lot(p) == k)[0]


def build_real_dataset(root: Path, log=print) -> list[Sample]:
    log(f"      corpus réel {root} : déclinaison en variantes (plusieurs minutes)")
    with ProcessPoolExecutor(max_workers=4) as ex:
        lots = list(ex.map(_real_lot, [(str(root), k) for k in range(REAL_LOTS)]))
    return [s for lot in lots for s in lot]


def _matrix(samples: list[Sample]) -> tuple[np.ndarray, np.ndarray]:
    return (np.array([s.x_with for s in samples] + [s.x_without for s in samples]),
            np.array([s.label for s in samples] * 2))


def evaluate_real(samples: list[Sample], clf: FileClassifier) -> dict:
    """Détecteurs comparés sur des vrais fichiers jamais utilisés pour le réglage."""
    y = np.array([s.label for s in samples])
    kinds = np.array([s.kind for s in samples])
    res: dict = {"n_fichiers": len({s.group for s in samples}), "n_echantillons": len(samples), "reglages": {}}
    clf.model.n_jobs = -1
    ml = clf.model.predict_proba(np.array([s.x_without for s in samples]))[:, 1] >= ML_THRESHOLD
    for setting, wb in (("connue", True), ("inconnue", False)):
        rules = np.array([int(heuristic_verdict(s.profile, s.baseline if wb else None).suspicious) for s in samples])
        preds = {"B1 entropie globale": np.array([_b1(s) for s in samples]),
                 "B2 entropie + type": np.array([_b2(s) for s in samples]),
                 "Règles seules": rules,
                 "**Vigie**": rules if wb else np.maximum(rules, ml.astype(int))}  # = FileClassifier.verdict
        res["reglages"][setting] = {
            "global": {k: _rates(y, p) for k, p in preds.items()},
            "par_type": {k: {"n": int((kinds == k).sum()), **{n: float(p[kinds == k].mean()) for n, p in preds.items()}}
                         for k in sorted(set(kinds))}}
    return res


# ---------------------------------------------------------------------------
# B. Scénarios par processus
# ---------------------------------------------------------------------------
class EntropyOnlyClassifier:
    """Détecteur de référence B1 branché sur le même moteur comportemental :
    isole l'apport de l'analyse de contenu de Vigie."""

    mode = "entropie"

    def verdict(self, p: ContentProfile, baseline: Optional[ContentProfile] = None) -> Verdict:
        return Verdict(1.0 if p.sampled_entropy > ENTROPY_THRESHOLD else 0.0, ["entropie > 7.5"])


class EntropyTypeClassifier:
    """Référence B2 : entropie, sauf format compressé reconnu par son en-tête."""

    mode = "entropie + type"

    def verdict(self, p: ContentProfile, baseline: Optional[ContentProfile] = None) -> Verdict:
        hit = p.sampled_entropy > ENTROPY_THRESHOLD and p.magic_format not in HIGH_ENTROPY_FORMATS
        return Verdict(float(hit), ["entropie > 7.5, format inconnu"])


class MlOnlyClassifier(FileClassifier):
    def verdict(self, p: ContentProfile, baseline: Optional[ContentProfile] = None) -> Verdict:
        return Verdict(self.ml_score(p, baseline), [])


def _fresh(template: Path, dest: Path) -> Path:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(template, dest)
    return init_sandbox(dest)


def run_scenario(template: Path, workdir: Path, classifier, scenario: dict,
                 honeyfiles: bool = False, index_cache: Optional[dict] = None) -> dict:
    from .response import deploy_honeyfiles

    sb = _fresh(template, workdir / "sb")
    honey = deploy_honeyfiles(sb) if honeyfiles else set()
    engine = DetectionEngine(classifier, EngineConfig(), honeyfiles=honey)
    if index_cache:
        engine.baseline = dict(index_cache)  # même modèle de bac à sable, mêmes chemins
    else:
        engine.index(sb)
        if index_cache is not None:
            index_cache.update(engine.baseline)
    clock = VirtualClock()
    t0 = clock.now()
    if scenario["type"] == "attaque":
        sim = SafeRansomwareSimulator(sb, mode=scenario["mode"], strategy=scenario["strategy"],
                                      delay=scenario.get("delay", 0.0), on_event=engine.handle, clock=clock,
                                      should_stop=lambda: bool(engine.alerts), order=scenario.get("order", "sorted"),
                                      seed=scenario.get("seed", 0),
                                      ext=scenario.get("ext", ".vigie"), drop_notes=scenario.get("notes", True))
        rep = sim.run()
        lost = len([f for f in rep.files_encrypted if f not in honey])
    else:
        run_workload(scenario["name"], sb, on_event=engine.handle, clock=clock)
        lost = 0
    a = engine.alerts[0] if engine.alerts else None
    return {
        "detecte": a is not None,
        "fichiers_perdus": lost,
        "delai_s": (a.ts - t0) if a else None,
        "regle": a.rule if a else None,
        "raisons": a.reasons if a else [],
        "analyse_ms": engine.analysis_ms,
    }


def attack_scenarios(seed: int) -> list[dict]:
    sc = [{"type": "attaque", "mode": m, "strategy": s, "id": f"{m}/{s}"} for m in MODES for s in ("inplace", "copy")]
    sc.append({"type": "attaque", "mode": "intermittent", "strategy": "inplace", "delay": 180.0,
               "id": "intermittent/lent (1 fichier / 3 min)"})
    sc.append({"type": "attaque", "mode": "full", "strategy": "inplace", "order": "random", "seed": seed,
               "id": "full/ordre aléatoire"})
    # Pire cas : ni extension ajoutée, ni note, ordre aléatoire.
    sc += [{"type": "attaque", "mode": m, "strategy": "inplace", "order": "random", "seed": seed, "ext": "",
            "notes": False, "id": f"{m}/furtif"} for m in ("intermittent", "skip-header")]
    return sc


def _classifiers(model_path: Path) -> dict:
    return {"B1 entropie": EntropyOnlyClassifier(), "B2 entropie + type": EntropyTypeClassifier(),
            "Règles seules": FileClassifier(use_ml=False), "ML seul": MlOnlyClassifier(model_path),
            "**Vigie**": FileClassifier(model_path)}


def _run_seed(seed: int, n_files: int, model_path: Path) -> dict:
    out: dict = {"attaques": {}, "benins": {}, "honeyfiles": {}}
    classifiers = _classifiers(model_path)
    root = Path(tempfile.mkdtemp(prefix="vigie_proc_"))
    cache: dict = {}

    def add(section, sid, label, r):
        r.pop("analyse_ms")
        out[section].setdefault(sid, {}).setdefault(label, []).append(r)

    try:
        template = generate_corpus(root / "tpl", n_files, seed=seed)
        (template / ".vigie-sandbox").unlink()
        for cname, clf in classifiers.items():
            for sc in attack_scenarios(seed):
                add("attaques", sc["id"], cname, run_scenario(template, root, clf, sc, index_cache=cache))
            for name in WORKLOADS:
                add("benins", name, cname,
                    run_scenario(template, root, clf, {"type": "benin", "name": name}, index_cache=cache))
        # Apport des fichiers-pièges, face à un attaquant qui parcourt au hasard
        for mode in ("full", "intermittent"):
            sc = {"type": "attaque", "mode": mode, "strategy": "inplace", "order": "random", "seed": seed}
            for label, clf, honey in (("pièges seuls", _NeverClassifier(), True),
                                      ("Vigie sans pièges", classifiers["**Vigie**"], False),
                                      ("Vigie + pièges", classifiers["**Vigie**"], True)):
                add("honeyfiles", f"{mode}/aléatoire", label,
                    run_scenario(template, root, clf, sc, honeyfiles=honey, index_cache=cache))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return out


def evaluate_process_level(model_path: Path, seeds: list[int], n_files: int, log=print) -> dict:
    merged: dict = {"attaques": {}, "benins": {}, "honeyfiles": {}}
    with ProcessPoolExecutor(max_workers=min(len(seeds), 4)) as ex:
        for seed, part in zip(seeds, ex.map(_run_seed, seeds, [n_files] * len(seeds), [model_path] * len(seeds))):
            for section, rows in part.items():
                for sid, runs in rows.items():
                    for label, lst in runs.items():
                        merged[section].setdefault(sid, {}).setdefault(label, []).extend(lst)
            log(f"  … graine {seed} terminée")
    return merged


class _NeverClassifier:
    mode = "aucun"

    def verdict(self, p, baseline=None) -> Verdict:
        return Verdict(0.0, [])


# ---------------------------------------------------------------------------
# Rapport
# ---------------------------------------------------------------------------
def _pct(x: float) -> str:
    return f"{100 * x:.1f} %"


def _summ(runs: list[dict]) -> str:
    # Une attaque non détectée compte avec TOUS ses fichiers perdus.
    lost = [r["fichiers_perdus"] for r in runs]
    return f"{sum(r['detecte'] for r in runs)}/{len(runs)} · méd. {statistics.median(lost):g} · max {max(lost)}"


def _tables(block: dict) -> list[str]:
    L = ["| Détecteur | Précision | Rappel | F1 | Taux de faux positifs |", "|---|---|---|---|---|"]
    for k, r in block["global"].items():
        L.append(f"| {k} | {_pct(r['precision'])} | {_pct(r['rappel'])} | {_pct(r['f1'])} | {_pct(r['tfp'])} |")
    names = list(block["global"])
    L.append("\n**Taux de signalement par type de variante** (attaque : plus haut = mieux ; bénin : plus bas = mieux)\n")
    L.append("| Variante | n | " + " | ".join(names) + " |")
    L.append("|---|---|" + "---|" * len(names))
    for kind, r in block["par_type"].items():
        L.append(f"| {kind} | {r['n']} | " + " | ".join(_pct(r[n]) for n in names) + " |")
    return L + [""]


def render_markdown(meta: dict, file_res: dict, proc_res: dict, real_res: Optional[dict] = None) -> str:
    L = [f"# Résultats du banc d'essai Vigie\n",
         f"_Généré le {meta['date']} — corpus d'entraînement graine {meta['train_seed']} "
         f"({meta['train_files']} fichiers), scénarios graines {meta['proc_seeds']} "
         f"({meta['proc_files']} fichiers chacun). Reproduire : `{meta['cmd']}`_\n"]
    if real_res:
        L.append("## Vrais fichiers (corpus public Govdocs1, fichiers jamais utilisés pour le réglage)\n")
        L.append(f"{real_res['n_fichiers']} fichiers réels, {real_res['n_echantillons']} variantes. Reproduire : "
                 "`vigie bench --real-dir <thread0> --valid-dir <thread1>` (archives `thread0.zip` et `thread1.zip` "
                 "de Govdocs1, décompressées, fichiers de 15 Mo au plus).\n")
        for setting, block in real_res["reglages"].items():
            L += [f"### Pré-image {setting}\n", *_tables(block)]
    L.append("## A. Classification par fichier, corpus synthétique (fichiers jamais vus)\n")
    L.append(f"{file_res['n_echantillons']} échantillons, dont {file_res['n_test']} en test "
             f"(séparation par fichier d'origine). {meta['skipped']} variantes écartées : fichiers trop petits "
             f"pour que le mode concerné en chiffre un octet.\n")
    for setting, block in file_res["reglages"].items():
        L += [f"### Pré-image {setting.split()[-1]}\n", *_tables(block)]
    L.append("### Généralisation : mode d'attaque absent de l'entraînement\n")
    gen = file_res["generalisation_mode_inedit"]
    cols = list(next(iter(gen.values())))
    L.append("| Mode retiré de l'entraînement | " + " | ".join(cols) + " |")
    L.append("|---|" + "---|" * len(cols))
    for m, r in gen.items():
        L.append(f"| {m} | " + " | ".join(_pct(r[c]) for c in cols) + " |")
    L.append("\n## B. Scénarios complets par processus\n")
    L.append("Le processus est gelé dès la première alerte. Cellule : `détectés/essais · médiane · max` "
             "de fichiers utilisateur perdus avant gel.\n")
    cl = list(next(iter(proc_res["attaques"].values())).keys())
    L.append("| Attaque | " + " | ".join(cl) + " |")
    L.append("|---|" + "---|" * len(cl))
    for sid, runs in proc_res["attaques"].items():
        L.append(f"| {sid} | " + " | ".join(_summ(runs[c]) for c in cl) + " |")
    L.append("\n**Faux positifs sur charges de travail légitimes** (`alertes/essais`, plus bas = mieux)\n")
    L.append("| Charge légitime | " + " | ".join(cl) + " |")
    L.append("|---|" + "---|" * len(cl))
    tot = {c: 0 for c in cl}
    n_runs = 0
    for name, runs in proc_res["benins"].items():
        cells = []
        for c in cl:
            fp = sum(r["detecte"] for r in runs[c])
            tot[c] += fp
            cells.append(f"{fp}/{len(runs[c])}")
        n_runs += len(runs[cl[0]])
        L.append(f"| {name} | " + " | ".join(cells) + " |")
    L.append("| **Total** | " + " | ".join(f"**{tot[c]}/{n_runs}**" for c in cl) + " |")
    L.append("\n**Apport des fichiers-pièges** (attaquant parcourant les fichiers dans un ordre aléatoire)\n")
    hl = list(next(iter(proc_res["honeyfiles"].values())).keys())
    L.append("| Attaque | " + " | ".join(hl) + " |")
    L.append("|---|" + "---|" * len(hl))
    for sid, runs in proc_res["honeyfiles"].items():
        L.append(f"| {sid} | " + " | ".join(_summ(runs[c]) for c in hl) + " |")
    L.append("\n**Coût d'analyse par fichier écrit**\n")
    L.append("| Détecteur | médiane | p95 |")
    L.append("|---|---|---|")
    for c, v in meta["perf"].items():
        L.append(f"| {c} | {v['median']:.2f} ms | {v['p95']:.2f} ms |")
    return "\n".join(L) + "\n"


def run_benchmark(out_dir: str | Path = "results", model_out: str | Path = "models/vigie_rf.joblib",
                  train_files: int = 300, proc_files: int = 120, proc_seeds=(41, 42, 43),
                  train_seed: int = 2, real_dir: Optional[str] = None, valid_dir: Optional[str] = None,
                  log=print) -> dict:
    out_dir, model_out = Path(out_dir), Path(model_out)
    out_dir.mkdir(parents=True, exist_ok=True)
    t_start = time.time()
    tmp = Path(tempfile.mkdtemp(prefix="vigie_train_"))
    try:
        log(f"[1/4] Corpus d'entraînement ({train_files} fichiers, graine {train_seed})")
        corpus = generate_corpus(tmp / "corpus", train_files, seed=train_seed)
        log("[2/4] Déclinaison en variantes bénignes et chiffrées")
        samples, skipped = build_file_dataset(corpus, seed=train_seed, log=log)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    log(f"[3/4] Évaluation par fichier ({len(samples)} échantillons)")
    file_res, _ = evaluate_file_level(samples, seed=train_seed)
    X, y = _matrix(samples)
    if real_dir:
        rx, ry = _matrix(build_real_dataset(Path(real_dir), log))
        np.savez_compressed(REAL_FEATURES, X=rx.astype(np.float32), y=ry.astype(np.int8), names=np.array(FEATURE_NAMES))
    if REAL_FEATURES.exists():  # mesures numériques seulement : les fichiers réels ne sont pas redistribués
        with np.load(REAL_FEATURES) as z:
            if list(z["names"]) != FEATURE_NAMES:
                raise RuntimeError("real_features.npz périmé : relancer « vigie bench --real-dir »")
            X, y = np.vstack([X, z["X"]]), np.concatenate([y, z["y"]])
    train_model(X, y, model_out, seed=train_seed,
                extra_meta={"train_seed": train_seed, "train_files": train_files, "created": time.time()})
    real_json = out_dir / "reel.json"
    if valid_dir:
        real_res = evaluate_real(build_real_dataset(Path(valid_dir), log), FileClassifier(model_out))
        real_json.write_text(json.dumps(real_res, indent=1, ensure_ascii=False), encoding="utf-8")
    real_res = json.loads(real_json.read_text(encoding="utf-8")) if real_json.exists() else None
    log(f"      modèle final enregistré : {model_out}")

    log(f"[4/4] Scénarios par processus (graines {list(proc_seeds)})")
    proc_res = evaluate_process_level(model_out, list(proc_seeds), proc_files, log=log)
    perf = {}
    # Mesure de performance dédiée (les durées sont retirées des résultats détaillés)
    tmp2 = Path(tempfile.mkdtemp(prefix="vigie_perf_"))
    try:
        tpl = generate_corpus(tmp2 / "tpl", 80, seed=99)
        (tpl / ".vigie-sandbox").unlink()
        for name, clf in _classifiers(model_out).items():
            r = run_scenario(tpl, tmp2, clf, {"type": "benin", "name": "bulk_copy"})
            ms = sorted(r["analyse_ms"])
            perf[name] = {"median": statistics.median(ms), "p95": ms[int(0.95 * (len(ms) - 1))]}
    finally:
        shutil.rmtree(tmp2, ignore_errors=True)

    meta = {"date": time.strftime("%Y-%m-%d %H:%M"), "train_seed": train_seed, "train_files": train_files,
            "proc_seeds": list(proc_seeds), "proc_files": proc_files, "skipped": skipped, "perf": perf,
            "duree_s": round(time.time() - t_start, 1), "cmd": "vigie bench"}  # valeurs par défaut
    result = {"meta": meta, "par_fichier": file_res, "par_processus": proc_res, "reel": real_res}
    (out_dir / "benchmark.json").write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
    (out_dir / "BENCHMARK.md").write_text(render_markdown(meta, file_res, proc_res, real_res), encoding="utf-8")
    log(f"Terminé en {meta['duree_s']} s -> {out_dir / 'BENCHMARK.md'}")
    return result
