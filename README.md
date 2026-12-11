# AdaptiveSec

Adaptive encryption based on data sensitivity and access risk, using uncertainty-aware security policy optimization.

This is a local research demonstration for a MacBook Air. It runs on CPU. It does not require an NVIDIA GPU. The live path is:

employee login → file upload → sensitivity estimate → uncertainty assessment → constrained policy → AES-GCM → ciphertext storage → authorized retrieval and decryption → administrator monitoring → measured comparison of four protection approaches.

## What this repository does and does not claim

The application implements the workflow above with real AES-GCM, Argon2id passwords, server-side authorization, and an optimizer that selects the lowest-cost policy among candidates that meet mandatory floors.

It does not invent sensitivity labels. Keyword suggestions stay unverified until a person confirms them. A classifier is trained only on rows whose `is_verified` flag is true and whose `human_label` is one of `public`, `internal`, `confidential`, or `restricted`. Until that model exists, classification uses a keyword prototype that the API and dashboard label as `rule_prototype`.

It does not invent benchmark numbers. `python benchmarks/evaluate.py` writes the CSVs and plots from the run that produced them. Those rows are labeled `synthetic_generator`. They are not Enron results and they are not Risk-Based Authentication results. The harness does not declare a winning approach.

Cost weights inside the optimizer are ranking estimates. Encryption time, retrieval time, and throughput in the result files are measurements.

## Layout

```text
app.py                  launcher: init, api, dashboard
backend/                FastAPI, SQLite models, authorization services
dashboard/              Browser interface served by the API
security/               AES-GCM, Argon2id, policy optimizer, key files
ml/                     Enron and RBA pipelines, models, uncertainty
storage/                MinIO and the local ciphertext fallback
scripts/                init, preprocess, train
benchmarks/             synthetic corpus, Locust workload, evaluation
datasets/               local research data, not committed
models/                 human-verified model artifacts, not committed
results/                measured benchmark output, not committed
tests/                  pytest
docs/                   architecture, threat model, methodology, evaluation
```

## Setup

Python 3.12 is the version used to develop this tree. Python 3.11 is also suitable.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r AdaptiveSec_G4_Final/requirements.txt
cd AdaptiveSec_G4_Final
cp .env.example .env
```

Edit `.env` and set `ADAPTIVESEC_ADMIN_PASSWORD` and `ADAPTIVESEC_EMPLOYEE_PASSWORD` to different passwords of at least 12 characters. `python app.py init` refuses the placeholder values.

```bash
python app.py init
python app.py api
```

In a browser, open `http://127.0.0.1:8000`.

The API listens on `http://127.0.0.1:8000`. Open that address in a browser for the employee and administrator pages. The pages call the API. Hiding a navigation item does not grant access.

Self-registration creates an employee. A `role` field sent to registration is ignored. The security-administrator account is created by `init`.

## Datasets

Download the corpora yourself. The scripts do not fetch them, and they do not delete a source archive.

Enron email, Carnegie Mellon:

https://www.cs.cmu.edu/~enron/

```bash
python scripts/preprocess_enron.py --input /path/to/maildir-or-archive
```

The script accepts an extracted maildir or a tar archive. It parses subject and body, cleans text, drops exact duplicate bodies, flags near-duplicates for review, and writes `datasets/processed/enron_messages.csv`. Every suggestion has `is_verified` false. Import that CSV from the annotation API or the dashboard, then confirm labels one by one. A CSV column named `is_verified` is ignored unless the import request sets `accept_verified` and the row also has a valid `human_label`.

Risk-Based Authentication dataset, Zenodo record 6782156:

https://zenodo.org/records/6782156

Wiefling, Jørgensen, Thunem, and Lo Iacono, “Is This Really You? An Empirical Study on Risk-Based Authentication Applied in the Wild,” ACM Transactions on Privacy and Security, 2022, doi:10.1145/3546069. The authors state that the feature values are synthetic and should not be used as a production intrusion-detection system. The preprocessor prints that warning and drops raw IP addresses, user-agent strings, region, and city from the feature file.

```bash
python scripts/preprocess_rba.py --input /path/to/rba.csv --max-rows 200000
```

Files larger than 500 MB require `--max-rows` or `--allow-full-scan`. Features for a login are computed from that user’s earlier logins only. The target is `Is Account Takeover` when that column is present. The script stops if the column is absent. It does not substitute `Login Successful`.

## Training

```bash
python scripts/train_sensitivity.py
python scripts/train_risk.py --features datasets/processed/rba_features.csv
```

Sensitivity training reads verified annotations from the database, or a CSV passed with `--csv`. It refuses to train when there are fewer than 20 verified rows, fewer than two classes, or fewer than four examples of a class. The saved bundle is loaded by the API only when its metadata says `trained_on` is `human_verified_annotations`.

Risk training uses a chronological split, `scale_pos_weight` on the training slice, and isotonic calibration only when the calibration slice contains both classes and at least two positives. The saved model predicts `is_account_takeover`. Applying it to this application’s local logins is out of domain. The API records that warning. Without a trained risk model, login risk is a labeled rule baseline, not a calibrated probability.

## Storage

```bash
docker compose up -d
```

The official `minio/minio` image is no longer published on Docker Hub, and anonymous pulls of `quay.io/minio/minio` are rejected. `docker-compose.yml` uses the pinned Pigsty SILO image, which speaks the same S3 API and the same `MINIO_ROOT_USER` settings. The Python client is still the `minio` package. The bucket is `adaptivesec`. Object keys are `{tier}/{file-id}.bin`. The object store receives ciphertext. Filenames and policies stay in SQLite.

Tiers are `standard`, `internal`, `confidential`, and `restricted`.

If MinIO is disabled or unreachable, uploads go to `data/ciphertext` through the backend named `local_encrypted_fallback`. That directory holds ciphertext files with mode `0600`. The storage page names the backend actually used.

Set `MINIO_ENABLED=false` in `.env` to force the local fallback.

## Encryption and keys

AES-128-GCM and AES-256-GCM come from the `cryptography` library. Each file has a random data-encryption key. Each encryption uses a fresh 12-byte nonce. The authentication tag is checked on decrypt. The data key is wrapped with AES-GCM under a key-encryption key stored in `secrets/kek_vN.bin` with mode `0600`. SQLite stores a SHA-256 fingerprint of the key-encryption key, not the key. Nonces are unique per key-encryption-key version.

Rotation creates a staging key, rewraps data keys and any TOTP secret, then marks the previous key retired. A security administrator can start rotation from the dashboard. Rotation does not grant that administrator decryption rights.

CPython cannot reliably wipe immutable `bytes` objects. The code deletes references after use and does not claim that process memory was zeroized.

## Authorization

Roles are `employee` and `security_admin`. Passwords use Argon2id. Sessions store a SHA-256 of a random token. Failed logins lock the account after the configured threshold.

A security administrator can view file metadata, the review queue, audit logs, and key fingerprints. The administrator cannot decrypt a file unless they are the owner or hold an explicit read grant. Restricted files also require a verified TOTP session. MFA is optional until a policy requires it.

Sharing is an explicit grant. `share_scope` limits which grants the owner may create. It does not publish the file to every employee.

## Benchmarks and load

```bash
python benchmarks/evaluate.py --output results
```

The four approaches are:

1. `static_aes256_fixed` — AES-256-GCM and the confidential tier, ignoring the estimate.
2. `rule_based_no_uncertainty` — keyword sensitivity and risk floors, without the uncertainty upgrade.
3. `ml_adaptive_no_uncertainty` — a Random Forest trained on the synthetic fixture, without the uncertainty upgrade.
4. `uncertainty_aware_optimizer` — the same model, with the uncertainty upgrade and review flag.

The live application always uses approach 4. Approaches 1–3 exist for this comparison. The fixture model is not written to `models/`.

The fixture repeats a few sentence templates. A bag-of-words model can memorize them, so a low error on this run is not evidence about Enron. Per-document encryption times are for those short strings after a warmup call. Throughput is the separate 256 KiB measurement.

Locust drives the API. Set `BENCH_USERNAME` and `BENCH_PASSWORD` to an existing employee, then:

```bash
locust -f benchmarks/locustfile.py --host http://127.0.0.1:8000
```

## Tests

```bash
pytest
```

Tests cover the policy floors, AES-GCM tampering, Enron suggestion handling, RBA chronological features, the training guards, and an API flow in which a second employee and a security administrator are denied plaintext.

## Further reading

- [docs/architecture.md](docs/architecture.md)
- [docs/threat_model.md](docs/threat_model.md)
- [docs/methodology.md](docs/methodology.md)
- [docs/evaluation.md](docs/evaluation.md)
