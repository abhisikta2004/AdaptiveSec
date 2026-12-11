"""Measure four protection approaches. Numbers written here are produced by this run."""

from __future__ import annotations

import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from benchmarks.corpus import build_corpus
from ml.sensitivity_model import estimate_from_bundle, train_classifier
from ml.sensitivity_rules import rule_estimate
from security.crypto import decrypt_aes_gcm, encrypt_aes_gcm, generate_key
from security.policy import (
    SHARE_WIDTH,
    Thresholds,
    CostWeights,
    mandatory_floors,
    optimize,
    policy_meets,
    sensitivity_rank,
    static_decision,
    tier_rank,
)

APPROACHES = (
    "static_aes256_fixed",
    "rule_based_no_uncertainty",
    "ml_adaptive_no_uncertainty",
    "uncertainty_aware_optimizer",
)


def _decide(text: str, risk: float, approach: str, bundle: dict, thresholds: Thresholds, weights: CostWeights):
    if approach in {"static_aes256_fixed", "rule_based_no_uncertainty"}:
        estimate = rule_estimate(text, thresholds)
    else:
        estimate = estimate_from_bundle(bundle, text, thresholds)
    if approach == "static_aes256_fixed":
        return static_decision(
            predicted_label=estimate["label"],
            sensitivity_source=estimate["source"],
            uncertain=bool(estimate["uncertain"]),
            uncertainty_detail=estimate,
        )
    return optimize(
        predicted_label=estimate["label"],
        sensitivity_source=estimate["source"],
        uncertain=bool(estimate["uncertain"]),
        uncertainty_detail={"reasons": estimate["reasons"], "max_probability": estimate["max_probability"]},
        risk_score=risk,
        risk_source="benchmark_fixture",
        risk_is_calibrated=False,
        security_requirement="auto",
        weights=weights,
        thresholds=thresholds,
        uncertainty_aware=approach == "uncertainty_aware_optimizer",
    )


def _time_crypto(payload: bytes, bits: int) -> dict:
    data_key = generate_key(bits)
    wrap_key = generate_key(256)
    started = time.perf_counter()
    nonce, ciphertext = encrypt_aes_gcm(data_key, payload, b"adaptivesec-benchmark")
    wrap_nonce, wrapped = encrypt_aes_gcm(wrap_key, data_key, b"adaptivesec-benchmark-wrap")
    encrypt_s = time.perf_counter() - started
    started = time.perf_counter()
    opened = decrypt_aes_gcm(wrap_key, wrap_nonce, wrapped, b"adaptivesec-benchmark-wrap")
    plain = decrypt_aes_gcm(opened, nonce, ciphertext, b"adaptivesec-benchmark")
    retrieve_s = time.perf_counter() - started
    if plain != payload:
        raise RuntimeError("benchmark decryption did not return the original payload")
    overhead = (len(ciphertext) + len(nonce) + len(wrapped) + len(wrap_nonce) - len(payload)) / len(payload)
    return {
        "encrypt_ms": encrypt_s * 1000,
        "retrieve_ms": retrieve_s * 1000,
        "storage_overhead_ratio": overhead,
        "ciphertext_bytes": len(ciphertext),
    }


def _throughput(bits: int) -> float:
    payload = os.urandom(256 * 1024)
    key = generate_key(bits)
    count = 12
    started = time.perf_counter()
    for _ in range(count):
        encrypt_aes_gcm(key, payload, b"throughput")
    elapsed = time.perf_counter() - started
    return (count * len(payload) / 1_000_000) / elapsed


def run_benchmark(output_dir: Path, *, n_per_class: int = 8, seed: int = 7) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    corpus = build_corpus(n_per_class=n_per_class, seed=seed)
    from sklearn.model_selection import train_test_split

    train_rows, test_rows = train_test_split(
        corpus,
        test_size=0.30,
        random_state=seed,
        stratify=[row["reference_label"] for row in corpus],
    )
    bundle = train_classifier(
        [row["text"] for row in train_rows],
        [row["reference_label"] for row in train_rows],
        n_estimators=40,
        trained_on="synthetic_fixture",
        minimum_rows=8,
        holdout=False,
    )
    thresholds = Thresholds()
    weights = CostWeights()
    _time_crypto(b"warmup " * 32, 128)
    _time_crypto(b"warmup " * 32, 256)
    per_doc = []
    grouped: dict[str, list[dict]] = defaultdict(list)
    for approach in APPROACHES:
        for row in test_rows:
            decision = _decide(row["text"], row["risk_score"], approach, bundle, thresholds, weights)
            timing = _time_crypto(row["text"].encode(), decision.aes_bits)
            floors = mandatory_floors(row["reference_label"], row["risk_score"], "auto", thresholds)
            under = int(tier_rank(decision.tier) < sensitivity_rank(row["reference_label"]))
            violation = int(
                not policy_meets(decision.aes_bits, decision.tier, decision.require_mfa, decision.share_scope, floors)
            )
            overbroad = int(SHARE_WIDTH[decision.share_scope] > SHARE_WIDTH[floors.max_share])
            record = {
                "approach": approach,
                "doc_id": row["doc_id"],
                "slice": row["slice"],
                "reference_label": row["reference_label"],
                "label_source": "synthetic_generator",
                "predicted_label": decision.predicted_label or "",
                "applied_tier": decision.tier,
                "policy_id": decision.policy_id,
                "aes_bits": decision.aes_bits,
                "review_required": int(decision.review_required),
                "under_protected": under,
                "policy_violation": violation,
                "overbroad_share": overbroad,
                **timing,
            }
            per_doc.append(record)
            grouped[approach].append(record)
    aes128 = _throughput(128)
    aes256 = _throughput(256)
    summary = []
    for approach, rows in grouped.items():
        count = len(rows)
        summary.append(
            {
                "approach": approach,
                "documents": count,
                "label_source": "synthetic_generator",
                "model_training_corpus": "synthetic_fixture_holdout_complement",
                "unsafe_under_classification_rate": sum(row["under_protected"] for row in rows) / count,
                "policy_violation_rate": sum(row["policy_violation"] for row in rows) / count,
                "review_rate": sum(row["review_required"] for row in rows) / count,
                "overbroad_share_rate": sum(row["overbroad_share"] for row in rows) / count,
                "mean_encrypt_ms": sum(row["encrypt_ms"] for row in rows) / count,
                "mean_retrieve_ms": sum(row["retrieve_ms"] for row in rows) / count,
                "mean_storage_overhead_ratio": sum(row["storage_overhead_ratio"] for row in rows) / count,
                "documents_per_second": count / (sum(row["encrypt_ms"] for row in rows) / 1000),
            }
        )
    _write_csv(output_dir / "benchmark_documents.csv", per_doc)
    _write_csv(output_dir / "benchmark_summary.csv", summary)
    system = {
        "aes128_throughput_mb_s": aes128,
        "aes256_throughput_mb_s": aes256,
        "label_source": "synthetic_generator",
        "note": "Throughput is a separate measured loop over 256 KiB buffers, not a copy of the per-document mean.",
    }
    _write_csv(output_dir / "crypto_throughput.csv", [system])
    definitions = {
        "corpus": "Synthetic texts generated by benchmarks/corpus.py. Not Enron and not the RBA dataset.",
        "unsafe_under_classification_rate": "Share of holdout documents whose applied storage tier ranks below the fixture reference label.",
        "policy_violation_rate": "Share whose AES size, tier, MFA, or share scope fails the mandatory floor of the reference label and fixture risk.",
        "review_rate": "Share flagged for human review by the decision path.",
        "false_access": "Measured separately by the API authorization tests and, when included, system_access_control.csv. It is not inferred from the synthetic labels.",
        "costs": "Optimizer costs are estimates. Encrypt and retrieve times in the CSV are measured.",
        "no_performance_claim": "This harness does not declare a winning approach.",
        "template_repetition": "Each slice repeats a small set of sentence templates. A bag-of-words model can memorize those templates. A zero error on this fixture is not an Enron result.",
        "timing": "AES-GCM is warmed up before the timed loop. Per-document times are for short texts. Throughput uses a separate 256 KiB loop.",
    }
    (output_dir / "benchmark_definitions.json").write_text(json.dumps(definitions, indent=2), encoding="utf-8")
    _plots(output_dir / "figures", summary)
    return {"summary": summary, "system": system, "holdout_documents": len(test_rows), "train_documents": len(train_rows)}


def _write_csv(path: Path, rows: list[dict]) -> None:
    import csv

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _plots(directory: Path, summary: list[dict]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    names = [row["approach"] for row in summary]
    for metric, filename in (
        ("unsafe_under_classification_rate", "under_classification.png"),
        ("policy_violation_rate", "policy_violations.png"),
        ("review_rate", "review_rate.png"),
        ("mean_encrypt_ms", "encrypt_ms.png"),
    ):
        figure, axis = plt.subplots(figsize=(8, 4))
        axis.bar(names, [row[metric] for row in summary])
        axis.set_title(f"{metric} — synthetic fixture, this run")
        axis.tick_params(axis="x", rotation=20)
        figure.tight_layout()
        figure.savefig(directory / filename)
        plt.close(figure)


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Run the four-approach AdaptiveSec benchmark")
    parser.add_argument("--output", default="results")
    parser.add_argument("--n-per-class", type=int, default=8)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    output = Path(args.output)
    if not output.is_absolute():
        output = root / output
    result = run_benchmark(output, n_per_class=args.n_per_class, seed=args.seed)
    print(json.dumps({"output": str(output), "holdout_documents": result["holdout_documents"], "label_source": "synthetic_generator"}, indent=2))
    print("Measured summary:")
    for row in result["summary"]:
        print(
            f"{row['approach']}: under={row['unsafe_under_classification_rate']:.3f} "
            f"violation={row['policy_violation_rate']:.3f} review={row['review_rate']:.3f} "
            f"encrypt_ms={row['mean_encrypt_ms']:.3f}"
        )
    print("These figures are measurements of this run on the synthetic fixture. They are not Enron or RBA results.")


if __name__ == "__main__":
    main()
