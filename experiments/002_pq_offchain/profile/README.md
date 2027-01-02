# Optional off-chain execution evidence — experimental profile v1

Independent proposal for review, not part of ERC-8547 and not an implementation
of A2A or x402. Responds to [the draft author's three review points](https://github.com/ethereum/ERCs/pull/2319#issuecomment-8292854459).
Core draft: [ERC-8547 PR #2319](https://github.com/ethereum/ERCs/pull/2319);
review baseline spec blob `3923af20f520a066c21fe3db124076974387aa73`.

## Reproduce

From this directory, without a network or private keys:

```sh
python3 check.py vectors.json > python.out
node check.mjs vectors.json > js.out
diff -u python.out js.out
```

Python 3.12 + OpenSSL 3.5.10 and Node 24.24.0 tested (requires Node
with ML-DSA-65 and keccak-256 enabled). Separate parsing, binding, Merkle and
evaluation implementations; both rely on OpenSSL cryptographic primitives.
No claim of independent cryptographic library assurance. The same fixed
corpus includes SPKI DER public keys and raw 3309-byte signatures (base64),
exact messages, log entries, synthetic trust inputs and authored expected
results. `generate.py` is optional and creates a **different** corpus with
ephemeral test keys; do not regenerate published vectors to verify them.

## Wire grammar (closed experimental subset)

All fields ASCII, no escaping, no embedded pipes/newlines. Hashes are lowercase
0x + 64 hexadecimal digits; tokens (execution, issuer, key epoch) match
`[a-z0-9-]{1,64}`. Registries are canonical `eip155:<positive decimal>:0x<40 lowercase hex>`;
agent IDs canonical decimal uint256, no leading zero except 0. Timestamps
are UTC RFC3339 at whole seconds; canonical calendar dates. IDs in the vector
container are decimal strings, but in the signed core v1 log message agentId
is an unquoted exact integer (no JS number rounding).

Entry:

```text
timestamp|a2a-execution-v1|executionId|issuerId|authorizationDigest|outcomeDigest|receiptHash|
```

The final field is empty: this is an uncited off-chain entry. An associated
on-chain payment, if applicable, belongs in its own core entry. Digests refer
to bytes defined by the application; this experiment does not standardize the
authorization or outcome payload or imply the authorization is valid.

Receipt message (exact bytes, signed using pure ML-DSA-65, empty context):

```text
agentic-trust-lab/receipt/v1|agentRegistry|agentId|issuerId|keyEpoch|executionId|authorizationDigest|outcomeDigest|timestamp
```

Here timestamp is the claim's stated execution time and must match the entry.
The receipt commitment is experimental and profile-local, not a core leaf:

`receiptHash = keccak256(0x04 || keccak256(ASCII(message)) || keccak256(rawSignature))`

Core-shaped v1 daily log is signed independently using ML-DSA-65. Its entry
root uses ERC-8547 leaf 0x00, node 0x01, odd carry, empty root 0x02; log message
uses the exact v1 key ordering and JSON integer grammar. The checkers rebuild
the message from entries, day and identity and verify with a fixture trust
mapping. They do NOT implement ERC-8547 core reporting, anchoring or ERC-8373
key attribution. Production integration must first rely on independently
validated core integrity and identity attribution.

## Profile result, not a modification to core response

Start from the verified log entry and find an envelope matching its committed
hash. Authenticate the exact receipt bytes under the configured issuer/epoch
key, then check authority and expected issuer, and only then compare fields.

| receiptBinding | receiptStatus | Interpretation |
|---|---|---|
| true | authenticated | Authorized-at-observation expected issuer signed a matching claim |
| false | authenticated | Authorized-at-observation expected issuer signed a contradictory claim |
| unknown | missing / commitment_mismatch | No matching envelope supplied |
| unknown | signature_invalid / malformed_receipt / key_unknown | No authenticated matching evidence |
| unknown | authority_unknown / key_inactive_at_observation | Historical key authority not established under fixture policy |
| unknown | issuer_not_expected / malformed_entry | Wrong counterparty or unsupported entry grammar |

`entries` in the fixture output is an array of [receiptBinding, receiptStatus]
pairs. Invalid log signature/root means no entry assessment. The optional
`duplicateExecutionIds` flags repeated IDs in the same authenticated log; it
does not assert a duplicate action or payment. Repeated observation of the
same envelope is idempotent. Copying a receipt into another agent's signed
log (registry OR agentId differs) or a different execution ID contradicts
its authenticated claim. The scope of an ID is the originating registry+agent;
independent agents using the same execution ID need not be duplicates.
Cross-day reconciliation, conflicting authenticated receipts and persistent
deduplication are not implemented. `uncitedEntries` counts trailing empty
fields in this bounded synthetic subset, including syntactically malformed
profile entries; not a full core calculation.

## Trust assumptions and lifecycle

Issuer namespace and key epoch mapping are configured outside the untrusted
receipt. Key history has inclusive activation and exclusive retirement /
revocation cutoff. A trusted intake checkpoint for the *exact commitment*
can establish key eligibility at observation, not the creation time or time
of execution. An old receipt observed during the old key's active interval
remains verifiable after normal rotation; lacking such a checkpoint or observed
only outside its active interval yields unknown. Signature validity alone is
not temporal authority. Compromise/backdating, retroactive distrust, key
discovery and authenticated registry/checkpoint publication are out of scope.
All keys, epochs and checkpoint times in this corpus are synthetic trust
inputs, not evidence from a real PKI or timestamp authority.

Actual execution, approval authority, completeness and action/anchor-time
authority remain unknown; no signed claim proves delivery, exactly-once
execution, settlement, or historical truth. The checkers explicitly output
actualExecution=unknown and do not produce or overwrite any ERC-8547 core
response fields. No live chain, payment or agent is contacted. These are
closed-corpus research checkers, not hardened parsers for arbitrary hostile
network input.

## Review questions

1. Is a commitment to both receipt message and signature (profile domain 0x04)
   appropriate, or should the profile reference a separately content-addressed envelope?
2. Is an authenticated contradiction from the expected issuer sufficient for
   false, with unmatched or unauthenticated material always unknown?
3. Should lifecycle policy use a trusted intake checkpoint as above, or defer
   all historical receipt authority to a dedicated external proof mechanism?
4. Is execution-ID scope and duplicate handling appropriate for this optional
   profile without defining protocol-level exactly-once semantics?
