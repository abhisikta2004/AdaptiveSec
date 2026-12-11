"""64-bit SimHash for near-duplicate review. Candidates are not deleted."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict


def simhash(text: str, bits: int = 64) -> int:
    tokens = re.findall(r"[a-z0-9]{3,}", text.lower())
    if len(tokens) < 3:
        shingles = tokens or ["empty"]
    else:
        shingles = [" ".join(tokens[index : index + 3]) for index in range(len(tokens) - 2)]
    accumulator = [0] * bits
    for shingle in shingles:
        digest = hashlib.blake2b(shingle.encode(), digest_size=8).digest()
        value = int.from_bytes(digest, "big")
        for bit in range(bits):
            accumulator[bit] += 1 if (value >> bit) & 1 else -1
    fingerprint = 0
    for bit, score in enumerate(accumulator):
        if score > 0:
            fingerprint |= 1 << bit
    return fingerprint


def hamming(left: int, right: int) -> int:
    return (left ^ right).bit_count()


def near_duplicate_map(items: list[tuple[str, str]], *, max_distance: int = 3, bucket_cap: int = 80) -> tuple[dict[str, str], dict]:
    """Map a message id to an earlier id when the SimHash distance is small.

    Large buckets are truncated and counted. Truncation can miss a pair; it does not invent one.
    """

    fingerprints = [(message_id, simhash(text)) for message_id, text in items]
    bands: dict[int, list[tuple[str, int]]] = defaultdict(list)
    for message_id, fingerprint in fingerprints:
        bands[fingerprint >> 48].append((message_id, fingerprint))
    mapping: dict[str, str] = {}
    truncated = 0
    for bucket in bands.values():
        working = bucket
        if len(working) > bucket_cap:
            truncated += 1
            working = working[:bucket_cap]
        for index, (left_id, left_hash) in enumerate(working):
            for right_id, right_hash in working[index + 1 :]:
                if hamming(left_hash, right_hash) <= max_distance and right_id not in mapping:
                    mapping[right_id] = left_id
    report = {"compared_messages": len(items), "near_duplicate_candidates": len(mapping), "truncated_buckets": truncated}
    return mapping, report
