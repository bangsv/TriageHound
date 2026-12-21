#!/usr/bin/env python3
"""Train TriageHound's compact command-line risk and KNN models.

Usage:
    python tools/train_command_model.py
    python tools/train_command_model.py --data triagehound/data/command_training.jsonl \
        --out triagehound/data/command_model.json --report docs/ml_model_metrics.json

The script uses only the Python standard library and is deterministic. It saves
the learned hashed-feature logistic regression weights, benign prototype
embeddings for cosine/KNN novelty, and evaluation metrics into one small JSON
file that is loaded by triagehound.ml at runtime.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from triagehound.ml import (  # noqa: E402
    _feature_bag,
    embed_command,
    normalize_command,
    risk_indicators,
)


DEFAULT_DATA = ROOT / "triagehound" / "data" / "command_training.jsonl"
DEFAULT_OUT = ROOT / "triagehound" / "data" / "command_model.json"
DEFAULT_REPORT = ROOT / "docs" / "ml_model_metrics.json"
DEFAULT_DIM = 1024
DEFAULT_EMBED_DIM = 64

# Common, expected Windows process transitions used as the benign prior for
# the host-profile anomaly stage. They are intentionally generic: rare pairs
# outside this set are candidates for review, not automatic verdicts.
COMMON_TRANSITIONS = [
    ("explorer.exe", "cmd.exe"), ("explorer.exe", "powershell.exe"), ("explorer.exe", "pwsh.exe"),
    ("explorer.exe", "chrome.exe"), ("explorer.exe", "msedge.exe"), ("explorer.exe", "firefox.exe"),
    ("explorer.exe", "winword.exe"), ("explorer.exe", "excel.exe"), ("explorer.exe", "outlook.exe"),
    ("explorer.exe", "notepad.exe"), ("explorer.exe", "control.exe"), ("explorer.exe", "msiexec.exe"),
    ("explorer.exe", "rundll32.exe"), ("explorer.exe", "wscript.exe"), ("explorer.exe", "cscript.exe"),
    ("cmd.exe", "ipconfig.exe"), ("cmd.exe", "whoami.exe"), ("cmd.exe", "net.exe"), ("cmd.exe", "net1.exe"),
    ("cmd.exe", "ping.exe"), ("cmd.exe", "nslookup.exe"), ("cmd.exe", "tasklist.exe"), ("cmd.exe", "systeminfo.exe"),
    ("cmd.exe", "dir.exe"), ("cmd.exe", "where.exe"), ("cmd.exe", "findstr.exe"), ("cmd.exe", "sc.exe"),
    ("cmd.exe", "schtasks.exe"), ("cmd.exe", "reg.exe"), ("cmd.exe", "powershell.exe"), ("cmd.exe", "wmic.exe"),
    ("cmd.exe", "chcp.com"), ("cmd.exe", "chkdsk.exe"), ("cmd.exe", "sfc.exe"), ("cmd.exe", "gpupdate.exe"),
    ("cmd.exe", "certutil.exe"), ("cmd.exe", "msiexec.exe"), ("cmd.exe", "robocopy.exe"),
    ("powershell.exe", "cmd.exe"), ("powershell.exe", "conhost.exe"), ("powershell.exe", "wmic.exe"),
    ("powershell.exe", "net.exe"), ("powershell.exe", "ipconfig.exe"), ("powershell.exe", "whoami.exe"),
    ("pwsh.exe", "cmd.exe"), ("pwsh.exe", "conhost.exe"), ("winword.exe", "splwow64.exe"),
    ("services.exe", "svchost.exe"), ("svchost.exe", "taskhostw.exe"), ("svchost.exe", "runtimebroker.exe"),
    ("svchost.exe", "msiexec.exe"), ("svchost.exe", "wuauclt.exe"), ("svchost.exe", "usoclient.exe"),
    ("winlogon.exe", "userinit.exe"), ("userinit.exe", "explorer.exe"), ("userinit.exe", "logonui.exe"),
    ("taskeng.exe", "taskhostw.exe"), ("taskhostw.exe", "schtasks.exe"), ("taskhostw.exe", "powershell.exe"),
    ("searchprotocolhost.exe", "searchfilterhost.exe"), ("runtimebroker.exe", "cmd.exe"),
    ("ccmexec.exe", "powershell.exe"), ("msiexec.exe", "cmd.exe"), ("msiexec.exe", "powershell.exe"),
    ("msiexec.exe", "rundll32.exe"), ("notepad.exe", "cmd.exe"), ("code.exe", "cmd.exe"),
    ("code.exe", "powershell.exe"), ("firefox.exe", "cmd.exe"), ("chrome.exe", "cmd.exe"),
    ("msedge.exe", "cmd.exe"), ("outlook.exe", "cmd.exe"), ("excel.exe", "cmd.exe"),
]


def load_examples(path: Path) -> list[dict]:
    examples = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            item = json.loads(line)
            cmd = str(item["cmd"])
            label = int(item["label"])
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f"{path}:{line_no}: {exc}") from exc
        if label not in (0, 1) or not cmd.strip():
            raise ValueError(f"{path}:{line_no}: invalid label or empty command")
        examples.append({
            "cmd": cmd, "label": label, "category": str(item.get("category") or ""),
            "normalized": normalize_command(cmd),
        })
    return examples


def split_examples(examples: list[dict], seed: int = 42) -> tuple[list[dict], list[dict], list[dict]]:
    """Stratified train/validation/test split; test commands are never trained."""
    rng = random.Random(seed)
    by_label: dict[int, list[dict]] = {0: [], 1: []}
    for example in examples:
        by_label[example["label"]].append(example)
    train: list[dict] = []
    val: list[dict] = []
    test: list[dict] = []
    for label, items in by_label.items():
        items = list(items)
        rng.shuffle(items)
        n = len(items)
        n_train = max(1, int(n * 0.70))
        n_val = max(1, int(n * 0.15))
        if n_train + n_val >= n:
            n_train = max(1, n - 2)
            n_val = 1
        train.extend(items[:n_train])
        val.extend(items[n_train:n_train + n_val])
        test.extend(items[n_train + n_val:])
    rng.shuffle(train)
    rng.shuffle(val)
    rng.shuffle(test)
    return train, val, test


def sigmoid(value: float) -> float:
    if value >= 0:
        z = math.exp(-value)
        return 1.0 / (1.0 + z)
    z = math.exp(value)
    return z / (1.0 + z)


def train_logistic(examples: list[dict], dim: int, epochs: int = 260, lr: float = 0.35,
                   l2: float = 0.0025) -> tuple[dict[int, float], float, list[dict]]:
    bags = [(example, _feature_bag(example["normalized"], dim, example["cmd"])) for example in examples]
    labels = [example["label"] for example in examples]
    positives = sum(labels)
    negatives = len(labels) - positives
    weight_pos = len(labels) / (2.0 * positives) if positives else 1.0
    weight_neg = len(labels) / (2.0 * negatives) if negatives else 1.0
    weights: dict[int, float] = {}
    bias = 0.0
    for epoch in range(epochs):
        grad: dict[int, float] = {}
        bias_grad = 0.0
        for example, bag in bags:
            logit = bias + sum(weights.get(index, 0.0) * value for index, value in bag.items())
            probability = sigmoid(logit)
            label = example["label"]
            sample_weight = weight_pos if label == 1 else weight_neg
            error = (probability - label) * sample_weight
            bias_grad += error
            for index, value in bag.items():
                grad[index] = grad.get(index, 0.0) + error * value
        # Small learning-rate decay makes the final epochs stable.
        step = lr / (1.0 + epoch * 0.004)
        bias -= step * (bias_grad / max(1, len(bags)))
        touched = set(grad) | set(weights)
        for index in touched:
            value = weights.get(index, 0.0) * (1.0 - step * l2) - step * (grad.get(index, 0.0) / max(1, len(bags)))
            if abs(value) < 1e-5:
                weights.pop(index, None)
            else:
                weights[index] = value
    return weights, bias, bags


def predict_bag(weights: dict[int, float], bias: float, bag: dict[int, float]) -> float:
    return sigmoid(bias + sum(weights.get(index, 0.0) * value for index, value in bag.items()))


def metrics(y_true: list[int], scores: list[float], threshold: float) -> dict[str, float | int]:
    y_pred = [1 if score >= threshold else 0 for score in scores]
    tp = sum(1 for y, p in zip(y_true, y_pred) if y == 1 and p == 1)
    fp = sum(1 for y, p in zip(y_true, y_pred) if y == 0 and p == 1)
    tn = sum(1 for y, p in zip(y_true, y_pred) if y == 0 and p == 0)
    fn = sum(1 for y, p in zip(y_true, y_pred) if y == 1 and p == 0)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (tp + tn) / max(1, len(y_true))
    # ROC AUC via the pairwise Mann-Whitney statistic (small test set).
    pos = [score for y, score in zip(y_true, scores) if y == 1]
    neg = [score for y, score in zip(y_true, scores) if y == 0]
    auc = 0.0
    if pos and neg:
        wins = sum(1.0 if p > n else 0.5 if p == n else 0.0 for p in pos for n in neg)
        auc = wins / (len(pos) * len(neg))
    return {
        "samples": len(y_true), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "f1": round(f1, 4), "accuracy": round(accuracy, 4), "roc_auc": round(auc, 4),
        "threshold": round(threshold, 4),
    }


def choose_threshold(y_true: list[int], scores: list[float]) -> float:
    best = (0.65, -1.0)
    for i in range(20, 91):
        threshold = i / 100.0
        f1 = float(metrics(y_true, scores, threshold)["f1"])
        if f1 > best[1]:
            best = (threshold, f1)
    return best[0]


def build_artifacts(train: list[dict], val: list[dict], test: list[dict], *,
                    dim: int, embed_dim: int, epochs: int) -> tuple[dict, dict]:
    weights, bias, _ = train_logistic(train, dim, epochs=epochs)
    val_scores = [predict_bag(weights, bias, _feature_bag(ex["normalized"], dim, ex["cmd"])) for ex in val]
    # Never operate below 0.5: validation sets are small, and a lower cutoff
    # makes dual-use admin commands look suspicious in the hybrid fusion.
    threshold = max(0.50, choose_threshold([ex["label"] for ex in val], val_scores))
    val_metrics = metrics([ex["label"] for ex in val], val_scores, threshold)

    # Refit on train+validation only; the held-out test split is never trained.
    fit_examples = train + val
    final_weights, final_bias, _ = train_logistic(fit_examples, dim, epochs=epochs)
    test_scores = [predict_bag(final_weights, final_bias, _feature_bag(ex["normalized"], dim, ex["cmd"])) for ex in test]
    test_metrics = metrics([ex["label"] for ex in test], test_scores, threshold)
    train_scores = [predict_bag(final_weights, final_bias, _feature_bag(ex["normalized"], dim, ex["cmd"])) for ex in fit_examples]
    train_metrics = metrics([ex["label"] for ex in fit_examples], train_scores, threshold)

    # Benign prototypes are the compact memorized "normal" profile used by KNN.
    prototypes: list[list[float]] = []
    prototype_commands: list[str] = []
    seen_shapes: set[str] = set()
    for example in fit_examples:
        if example["label"] != 0:
            continue
        shape = example["normalized"]
        if not shape or shape in seen_shapes:
            continue
        seen_shapes.add(shape)
        prototypes.append([round(v, 5) for v in embed_command(shape, embed_dim)])
        prototype_commands.append(shape)

    common_tokens = Counter()
    for example in fit_examples:
        if example["label"] == 0:
            for token in re.findall(r"[a-z0-9_<>.:-]+", example["normalized"]):
                if len(token) >= 3:
                    common_tokens[token] += 1

    artifact = {
        "version": "1.1.0",
        "model_family": "triagehound-command-hybrid",
        "type": "hashed-logistic-regression+cosine-knn-prototypes",
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "training_examples": len(train) + len(val) + len(test),
        "train_examples": len(fit_examples),
        "dim": dim,
        "embedding_dim": embed_dim,
        "bias": round(final_bias, 7),
        "weights": {str(index): round(value, 6) for index, value in sorted(final_weights.items())},
        "prototypes": prototypes,
        "prototype_commands": prototype_commands,
        "known_transitions": [list(pair) for pair in COMMON_TRANSITIONS],
        "common_tokens": [token for token, count in common_tokens.most_common(700) if count >= 2],
        "risk_threshold": threshold,
        "anomaly_threshold": 0.55,
        "metrics": {
            "train": train_metrics, "validation": val_metrics, "test": test_metrics,
            "split": {"train": len(train), "validation": len(val), "test": len(test)},
            "labels": dict(Counter(int(ex["label"]) for ex in (train + val + test))),
        },
    }
    report = {
        "trained_at": artifact["trained_at"],
        "dataset": str(DEFAULT_DATA.relative_to(ROOT)).replace("\\", "/"),
        "examples": len(train) + len(val) + len(test),
        "labels": artifact["metrics"]["labels"],
        "split": artifact["metrics"]["split"],
        "train": train_metrics,
        "validation": val_metrics,
        "test": test_metrics,
        "risk_threshold": threshold,
        "feature_dim": dim,
        "embedding_dim": embed_dim,
        "prototypes": len(prototypes),
        "nonzero_weights": len(final_weights),
        "model_size_bytes": 0,
    }
    return artifact, report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", default=str(DEFAULT_DATA))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--report", default=str(DEFAULT_REPORT))
    parser.add_argument("--dim", type=int, default=DEFAULT_DIM)
    parser.add_argument("--embed-dim", type=int, default=DEFAULT_EMBED_DIM)
    parser.add_argument("--epochs", type=int, default=260)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    examples = load_examples(Path(args.data))
    train, val, test = split_examples(examples, seed=args.seed)
    artifact, report = build_artifacts(train, val, test, dim=args.dim, embed_dim=args.embed_dim, epochs=args.epochs)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(artifact, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    report["model_size_bytes"] = out.stat().st_size
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
