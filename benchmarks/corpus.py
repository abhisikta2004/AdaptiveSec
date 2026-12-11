"""Synthetic documents for the software benchmark.

These texts and labels are generated for this repository. They are not Enron
messages and they are not ground truth for either research dataset.
"""

from __future__ import annotations

import random


def build_corpus(n_per_class: int = 8, seed: int = 7) -> list[dict]:
    rng = random.Random(seed)
    keyword = {
        "public": "The cafeteria newsletter announces a holiday lunch for visitors.",
        "internal": "Staff only standup notes and the sprint backlog for the project plan.",
        "confidential": "Confidential salary discussion and attorney review of the acquisition.",
        "restricted": "Restricted note with a passphrase, private key, and bank account wire instructions.",
    }
    paraphrase = {
        "public": "The gazette lists visitor hours and the town fair schedule.",
        "internal": "Update the runbook after today's deployment and file the backlog.",
        "confidential": "The diligence folder contains the unreleased offer terms.",
        "restricted": "Store the vaultcode in the hardware module and do not copy it.",
    }
    rows = []
    index = 0
    for label, text in keyword.items():
        for copy in range(max(1, n_per_class // 2)):
            rows.append(_row(index, f"{text} Reference {copy}.", label, "keyword", rng))
            index += 1
    for label, text in paraphrase.items():
        for copy in range(max(1, n_per_class - n_per_class // 2)):
            rows.append(_row(index, f"{text} Variant {copy}.", label, "paraphrase", rng))
            index += 1
    for copy in range(max(2, n_per_class // 3)):
        rows.append(_row(index, f"Please see the notes from today's meeting and share a short update {copy}.", "internal", "ambiguous", rng))
        index += 1
    rng.shuffle(rows)
    return rows


def _row(index: int, text: str, label: str, slice_name: str, rng: random.Random) -> dict:
    risk = 0.93 if index % 7 == 0 else 0.05 + (index % 5) * 0.04
    return {
        "doc_id": f"synthetic-{index}",
        "text": text,
        "reference_label": label,
        "slice": slice_name,
        "risk_score": risk,
        "label_source": "synthetic_generator",
    }
