# Cryptographic chain of custody

Each case has an independent sequence of entries beginning at 1. The API appends custody
records in the same database transaction as the corresponding case, evidence, or checkpoint
changes. A transaction-scoped PostgreSQL advisory lock serializes appends for the same case.
The case authorization lock also coordinates membership and lifecycle changes with the API.
Custody records are independent of attributed case activity and security audit events.

Migration `0004_custody_evidence` writes one `HISTORICAL_IMPORT` record per existing case,
attributed to `migration:0004`. Cryptographic protection begins with that record. The snapshot
contains the previous activity count and SHA-256 of the UTF-8 PostgreSQL `to_jsonb(row)::text`
representations joined by LF, ordered by `occurred_at, id` with the migration time zone set to
UTC. The empty snapshot uses SHA-256 of zero bytes. This anchors the observed history at migration
time. Prior actions retain their original attribution and assurance level. Custody details use
server-selected event codes, identifiers, status values, and hashes. Notes, reasons, filenames,
and source descriptions remain in the corresponding domain records.

## Version 1 serialization

Hash compact ASCII JSON. Serialize objects with sorted keys, no insignificant whitespace,
JSON escapes for characters outside ASCII, no floats or NaN, and lowercase hyphenated UUIDs.
Use lowercase hex for hashes and UTC timestamps with six fractional digits and trailing `Z`.
These are the exact top-level arrays in order.

```text
["forensix.custody.genesis",1,case_id]
["forensix.custody.entry",1,case_id,sequence,actor_id,system_actor,utc_timestamp,action,evidence_id,details,previous_hash]
["forensix.custody.checkpoint",1,case_id,sequence,head_hash,utc_timestamp,key_id]
```

The genesis hash is SHA-256 of the first array and becomes the first entry's previous hash.
Each entry hash is SHA-256 of the second array. Exactly one of `actor_id` and `system_actor`
is non-null. Ed25519 signs the third array directly. Its key identifier is SHA-256 of the raw
32-byte public key and the signature is stored as 128 lowercase hex characters.

Verification walks entries in sequence and reports the first structural divergence or
checkpoint mismatch. It verifies stored signatures with the configured local key and accepts
a separately saved signed checkpoint for comparison. A structurally valid chain can have an
unanchored suffix. `trusted_through` identifies the highest verified checkpoint. A missing key
or unexpected key ID yields a verification error. A checkpoint's signature alone authenticates
its claimed head. The case chain must also reach that sequence with the same hash.

## Key initialization and trust

Initialize after building the backend, once per deployment. The command creates the raw
private key with mode 0600 and refuses to replace an existing file.

```bash
docker compose run --rm --no-deps backend python -m app.forensic.integrity.checkpoints
```

Compose mounts the key volume only in the API service. For host development, point
`FORENSIX_CUSTODY_KEY` at a file in a private directory outside the repository and run the same
module from `backend` with the project environment. Back up the key securely to preserve
verification and signing continuity. The online API currently uses one local signing key.
Online key rotation and an online multi-key trust store are future capabilities.

Keep checkpoint exports and the trusted public key or fingerprint independently of the host
and database they protect. Anyone who controls the database, host, and all trust anchors may
be able to substitute history. A freshly rewritten chain can pass structural verification
when no older signed head is supplied. Removing all database checkpoints can also remove
local evidence of truncation. Independently saved checkpoints address that gap.

## Portable verification

Obtain the trusted raw public-key hex independently and compare its fingerprint with the values
recorded by the operator. Run this with the pinned Python environment from `backend`.

```bash
python - checkpoint.json "$TRUSTED_PUBLIC_KEY_HEX" <<'PY'
import json
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.forensic.integrity.checkpoints import payload, public_id
from app.schemas.evidence import SignedAnchor

with open(sys.argv[1], encoding="utf-8") as stream:
    export = json.load(stream)
if export.get("algorithm") != "Ed25519":
    raise SystemExit("Unsupported signature algorithm")
key_bytes = bytes.fromhex(sys.argv[2])
key = Ed25519PublicKey.from_public_bytes(key_bytes)
anchor = SignedAnchor.model_validate(export["checkpoint"])
if public_id(key) != anchor.key_id or key_bytes.hex() != export["public_key"]:
    raise SystemExit("Public key trust check failed")
key.verify(bytes.fromhex(anchor.signature), payload(anchor))
print(anchor.case_id, anchor.sequence, anchor.head_hash)
PY
```

On the Chain of Custody page, select the saved JSON and click **Verify saved checkpoint** to
compare it with the current chain. The API validates the supplied signature with its
configured key and ignores the public key bundled in the export. Offline, recompute the case
chain using the entry serialization above and compare the entry at the printed sequence.

## API

Routes under `/api/v1/cases/{case_id}/custody` are case scoped. Assigned Investigators and
Reviewers can list entries, verify the chain, and list, verify, or export signed checkpoints.
Investigators can create checkpoints on visible cases, including closed and archived cases.
Signing appends its own attributed custody event before signing that head.

| Method | Relative path | Purpose |
| --- | --- | --- |
| GET | empty | Ordered entries, optional `evidence_id`, `page`, `page_size` |
| POST | `/verify` | Whole-chain verification, with an optional signed anchor object |
| GET, POST | `/checkpoints` | Paginated history and checkpoint creation |
| POST | `/checkpoints/{id}/verify` | Verify one signature and its position in the chain |
| GET | `/checkpoints/{id}/export` | Portable JSON containing the signature and public key |

State values are `STRUCTURALLY_VALID`, `CHECKPOINT_VERIFIED`, `INVALID`, and
`VERIFICATION_ERROR`. POST requests require the existing signed CSRF header.

Export the deployment's raw public key directly from the trusted API container for
independent retention.

```bash
docker compose exec -T backend python -c 'from pathlib import Path; from app.forensic.integrity.checkpoints import load_key; print(load_key(Path("/custody/signing.key")).public_key().public_bytes_raw().hex())'
```
