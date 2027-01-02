# Experiment 002 — ML-DSA task receipts and ERC-8547 primitive verification

**Status:** independent offline experiment, 2027-01-01. It is not a full
ERC-8547 conformance suite, an optional standardized profile, or an A2A/x402
integration. No live chain, validator, ERC-8373 authority proof, payments,
identity registry or credentials are used.

## Review follow-up (2027-01-02)

See [optional off-chain evidence profile](profile/README.md) for the source-relative
checker, fixed vectors and independent Python/JavaScript implementations responding
to [author feedback](https://github.com/ethereum/ERCs/pull/2319#issuecomment-8292854459).
The original prototype below is retained for primitive regressions; invalid signatures
now return unknown, including forged contradictory receipts.

## Reproduce

Python 3.12 and OpenSSL 3.5+ with ML-DSA-65 and KECCAK-256 in the default provider.
Retrieve the *exact* upstream fixture by immutable Git blob ID rather than
trusting a moving PR ref:

```sh
# From the repository root; public upstream object, no authentication required.
curl -fsSL 'https://api.github.com/repos/ethereum/ERCs/git/blobs/cd6b042815f481293d8351a51866d60eb969fd1e' \
 | python3 -c 'import json,sys,base64; sys.stdout.buffer.write(base64.b64decode(json.load(sys.stdin)["content"]))' > /tmp/erc8547-vectors.json
python3 experiments/002_pq_offchain/check.py --vectors /tmp/erc8547-vectors.json
```

The script verifies the Git blob hash before executing. The fixture is not
vendored. If the public Git object cannot be retrieved, obtain the identical
bytes from the upstream PR archive (the script rejects other revisions).
The public API may be rate-limited.

## Upstream scope

- [ERC-8547 draft PR #2319](https://github.com/ethereum/ERCs/pull/2319)
- Spec blob `0ba104932ac9c0229cd6213dcf87da62730dad20`, path `ERCS/erc-8547.md`
- Test vectors blob `cd6b042815f481293d8351a51866d60eb969fd1e`, path `assets/eip-8547/test-vectors.json`
- [Research issue #1](https://github.com/pablock-chain/agentic-trust-lab/issues/1)

The draft distinguishes integrity from completeness, historical attribution,
and current/action-time/anchor-time authority. A core entry without a final
transaction hash is a signed claim; its own signature does not establish
external execution or absence of on-chain transactions.

## Observed results

Run with OpenSSL 3.5.10: 13/13 test methods passed. In the upstream fixture:
- official ML-DSA-65 signatures for v1, v2 and v3 verified independently, and
  modified signed bytes or signatures were rejected;
- entry Merkle root, empty root, legacy message leaf, signature-binding
  attestation leaf and legacy day-tree inclusion proof matched.
- No claim is made to verify the v2/v3 wallet/resolution sets, the full report
  schemas, the validation registry, the anchor contract or validator quorum.

In the synthetic fixture:
- real locally generated ML-DSA-65 keys sign a provider receipt and a
  core-shaped agent daily log using an uncited entry;
- the receipt binds a task, stable execution ID, issuer/requester, expected
  authorization digest and expected outcome digest;
- authenticated substituted outcome, changed authorization and cross-execution
  replay are contradictions; wrong signer is reported unknown; repeats of the *same* observation stay valid;
- a missing receipt or unknown trusted public key yields unknown;
- agent key rotation preserves raw signature verification with the old public
  key, not with the new key; historical authority remains unknown without
  the normative ERC-8373 binding and ownership evidence.

## What this does not prove

A provider signature authenticates a claim under a supplied public key, not the
truth of claimed execution, the authority of the approval, or completeness.
The trusted provider key is fixture configuration, not externally authenticated
identity. A matching receipt is not a payment, independent proof of service
delivery or exactly-once execution. No external time/ledger source, anchor,
expiry, revocation, actual A2A message schema, x402 authorization, evidence
availability or delegated budget policy is verified. Signature generation is
randomized and ephemeral; the checks are reproducible, not byte-identical.
The core-shaped agent record is illustrative, not a fully validated ERC-8547
attestation. The closed ASCII fixture serialization is not general JCS. The
test of old vs new keys demonstrates crypto verification only, not key recovery
or historical authority. No claim is made about SLH-DSA or hybrid signatures.

The follow-up profile uses synthetic source-relative receipts; actual A2A task
receipts and source integration remain future work.
