# Architecture

AdaptiveSec is a local research service. The browser interface is static HTML served by FastAPI at `/`. FastAPI enforces authentication, authorization, policy, and cryptography. SQLite holds metadata. Ciphertext lives in MinIO or in the local fallback directory.

## Processes

`app.py init` creates directories, the SQLite schema, an active key-encryption key, the default policy row, and the two local accounts.

`app.py api` starts Uvicorn with the application factory `backend.main:create_app`. The same process serves the browser interface at `http://127.0.0.1:8000/`. The page stores the session token in `sessionStorage` and sends it as a bearer token. The factory does not build the app at import time, so tests can set environment variables first.

## Request path for a protected file

1. The session is loaded by hashing the bearer token. Unknown, expired, and locked sessions fail before any file logic.
2. Text is extracted from the upload. A null byte, or a file that is not mostly printable text, is treated as unreadable. Unreadable content has no predicted class.
3. Sensitivity comes from the human-verified model when one is loaded. Otherwise it comes from the keyword prototype, which is always marked uncertain.
4. Login risk is the caller’s latest recorded score. A missing score raises the protection floor to at least internal.
5. `security.policy.optimize` is called with `uncertainty_aware=True`. An uncertain class is raised one level and flagged for review. Unreadable content stays at the confidential handling floor and is flagged for review.
6. Mandatory floors set the minimum tier, AES size, MFA requirement, and maximum share scope. The optimizer keeps only candidate policies that meet every floor and selects the lowest estimated cost.
7. A random data-encryption key of the selected length encrypts the original bytes with AES-GCM. Associated data binds the file id, owner id, and policy id.
8. The data key is wrapped with AES-GCM under the active key-encryption key. Associated data binds the data-key id and the file id, not the key version, so a later rewrap can decrypt the old wrapping and write a new one.
9. Ciphertext is stored. The database row is written only after the object put succeeds. A failure deletes the object and rolls back the row.
10. Download checks ownership or an explicit grant, then MFA when the policy requires it. The administrator role is not a decrypt permission. The tag check fails closed if the ciphertext or associated data changes.

## Data stored where

| Item | Location |
| --- | --- |
| Password hash | `users.password_hash` (Argon2id) |
| Session secret | SHA-256 only, in `sessions.token_hash` |
| Key-encryption key | `secrets/kek_vN.bin`, mode 0600 |
| Key fingerprint | `kek_metadata.fingerprint` |
| Wrapped data key | `wrapped_deks`, ciphertext and nonce |
| TOTP secret | wrapped blob on the user row |
| File bytes | ciphertext object only |
| Filename, policy, explanation | `files` |
| Audit | action, actor, target, latency, short detail |

Plaintext keys, session tokens, and TOTP secrets are not written to the database or the audit detail.

## Storage backends

`StorageRouter.put` tries MinIO when `MINIO_ENABLED` is true. If MinIO is disabled or the put fails, it writes the same ciphertext through `LocalEncryptedFallback`. Reads and deletes use the backend name recorded on the file row, so a file stored locally is not looked up in MinIO after MinIO later becomes available.

Object keys do not contain the original filename. The dashboard storage page counts rows in SQLite. A MinIO listing is capped and reports `listing_truncated` when the cap is hit. SQLite remains the source of counts.

## Models

`ml/sensitivity.py` loads `models/sensitivity.joblib` only after `models/sensitivity.json` says `trained_on` is `human_verified_annotations`. Any other metadata, including a model trained on the synthetic benchmark fixture, is refused.

`ml/login_risk.py` loads the XGBoost bundle the same way for the account-takeover target. Scoring a local AdaptiveSec login with that model is documented as a domain shift. The rule baseline used when no model is present is not described as a calibrated probability.

## Policy configuration

One row, `policy_config.id = 1`, stores cost weights and uncertainty thresholds. An administrator may change those numbers. The service does not expose a switch that turns the floors off. The cost note shown in the API is fixed text and is not taken from the client.
