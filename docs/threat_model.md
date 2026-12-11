# Threat model

This document describes what the local demonstration is built to resist and what it leaves to the operator. It is not a certification claim.

## Assets

- Plaintext documents uploaded by employees.
- Data-encryption keys and the key-encryption key.
- Password verifiers, session tokens, and TOTP secrets.
- Sensitivity labels, policy decisions, and the audit trail.

## Actors

- An employee who owns files and may grant named access when the policy allows it.
- A security administrator who monitors the system, reviews uncertain documents, rotates the key-encryption key, and changes cost weights. The administrator is not a universal decryptor.
- A second employee without a grant.
- An attacker who can submit requests to the API, including a stolen password without the authenticator code.

The demonstration assumes the operator’s account, the `secrets/` directory, and the SQLite file are protected by the machine. Anyone who can read `secrets/kek_vN.bin` and the database can unwrap data keys. Anyone who can read a ciphertext object without those keys still needs the key-encryption key.

## Protections that are enforced

- Passwords are hashed with Argon2id. Unknown usernames still run a verifier so the response does not skip the hash.
- Registration cannot create a security administrator.
- Session tokens are random and stored only as SHA-256. Logout deletes the server-side row.
- Repeated failures lock the account.
- AES-GCM authentication tags are verified. A wrong key, a wrong nonce, or wrong associated data raises an error and returns no plaintext.
- Nonces are recorded per key-encryption-key version and rejected if reused.
- Download authorization is decided in `security/authorization.py` and applied in the file service. The dashboard cannot bypass it.
- Restricted policies require a TOTP code that has been checked in the current session.
- Grants are explicit. A share scope of `owner` rejects new grants. A scope of `named` does not mean every employee can read the file.
- Audit details are truncated and are not given key material.

## Accepted limitations

- The keyword prototype can miss sensitive text that does not contain its phrases, and it can flag harmless text that happens to contain one. Uncertainty handling raises the protection one level and requests review. A miss of more than one level is not corrected by that upgrade. The review flag is the mitigation, not a claim of correct classification.
- Cost weights are estimates. An operator who sets them poorly changes which feasible policy is cheapest. The floors still apply.
- Login-risk scores from the RBA model are not calibrated for this application’s own login events. The response says so.
- The local fallback directory is ciphertext, but it is not a separate trust domain from the API process.
- MinIO in `docker-compose.yml` is a single-node research service with the password from `.env`. It is not a hardened object-storage deployment.
- TLS is not terminated by this process. The defaults bind to `127.0.0.1`.
- The process cannot reliably zeroize Python `bytes` after use.
- Optional TOTP is not required for every account. It is required when the selected policy says so.

## Out of scope

Network attacks against a public deployment, side channels, physical access to an unlocked laptop, and malicious modification of the Python environment are outside the demonstration. Do not expose the default MinIO or API ports on an untrusted network.
