# Evaluation

Run the comparison from `AdaptiveSec_G4_Final`:

```bash
python benchmarks/evaluate.py --output results --n-per-class 8 --seed 7
```

The command prints the path it wrote and a one-line measurement per approach. Read the CSV for the numbers. Do not copy numbers from memory or from an earlier machine into a paper. Each run overwrites `results/benchmark_summary.csv`, `results/benchmark_documents.csv`, `results/crypto_throughput.csv`, `results/benchmark_definitions.json`, and the PNG files in `results/figures/`.

## Corpus

`benchmarks/corpus.py` builds three slices:

- Keyword texts that contain the prototype phrases.
- Paraphrases that use tokens outside the prototype lexicon (`gazette`, `runbook`, `diligence`, `vaultcode`).
- A small ambiguous slice.

`label_source` is `synthetic_generator`. The reference labels are fixture labels for measuring under-protection against a known stand-in. They are not human labels and they are not Enron labels.

Approaches 3 and 4 train a Random Forest on the complement of the holdout, in memory, with `trained_on` set to `synthetic_fixture`. That bundle is not saved to `models/`. The product loader would reject it if it were.

## Metrics

Definitions are also written to `benchmark_definitions.json`.

- Unsafe under-classification: the applied storage tier ranks below the fixture reference label.
- Policy violation: AES size, tier, MFA, or share scope fails the mandatory floor of the reference label and the fixture risk, evaluated without the uncertainty upgrade.
- Review rate: the decision flagged the document for a person.
- Over-broad share: the selected share scope is wider than the reference floor.
- Encryption and retrieval time: `time.perf_counter` around AES-GCM encrypt-and-wrap, then unwrap-and-decrypt, on that document’s bytes. The decrypted bytes are compared with the original.
- Throughput: a separate loop of 12 encryptions of a 256 KiB random buffer, reported in `crypto_throughput.csv` for AES-128-GCM and AES-256-GCM. It is not a copy of the per-document mean.
- Storage overhead: extra nonce, tag, and wrapped-key bytes divided by the plaintext length.
- False access approvals: measured by the API tests. An employee who is not the owner, and an administrator without a grant, must not receive plaintext. The benchmark CSV does not invent this count. `tests/test_api.py` checks the denials, including a restricted file before and after TOTP.

Key-encryption-key rotation is timed by the API test that rotates a key and then downloads through an existing grant. That duration is a functional check, not a per-approach score. The four approaches share the same wrapping construction.

## How to read a difference

A keyword document that the prototype calls public is raised one level when uncertainty handling is on, so it becomes internal and is reviewed. A paraphrase whose reference label is two or more levels above the prototype prediction can remain under-protected after a one-level upgrade. That outcome is visible as a non-zero under-classification rate together with a review flag. The upgrade was not tuned to hide it.

The synthetic slices repeat a handful of templates. Approaches 3 and 4 can therefore look stronger on this fixture than they would on unseen email. Treat the CSV as a software measurement of the harness, and train on verified Enron annotations before writing about classification quality.

The static AES-256 confidential policy is often above the floor for public and internal fixtures and below the restricted floor, because restricted protection also requires MFA and the restricted tier. Both facts can appear in the same summary row.

## Application measurements

The administrator performance page reads `files.encrypt_ms` and the latency recorded on authorized decryption audits. Those figures exist only after real uploads and downloads. The page also shows `results/benchmark_summary.csv` when that file exists. An empty queue, an empty audit log, or a missing CSV is shown as empty. The page does not substitute sample numbers.

## Locust

`benchmarks/locustfile.py` logs in as `BENCH_USERNAME` and then lists files and uploads a small document. It does not embed a password. Run it only against an API you started yourself.

## Tests that guard the evaluation claims

- Unverified Enron suggestions are not treated as labels.
- A missing account-takeover column aborts RBA training rather than switching targets.
- A model whose metadata is not `human_verified_annotations` is not loaded for product predictions.
- The benchmark test checks that a run writes finite measured times and the synthetic label, and that all four approach names are present. It does not assert which approach wins.
