# Experiment 003 — Atomic delegated budget, retry and provenance

Independent offline research, 2027-01-01. Related:
[our issue #2](https://github.com/pablock-chain/agentic-trust-lab/issues/2),
[A2A-x402 #60](https://github.com/google-agentic-commerce/a2a-x402/issues/60)
and open [PR #90](https://github.com/google-agentic-commerce/a2a-x402/pull/90).

## Follow-up — original executor control flow (2027-01-02)

See [executor experiment](EXECUTOR.md) for the byte-pinned, unmodified PR #90
executor exercised with synthetic SDK/facilitator boundary doubles. 21/21 scenarios
and 20/20 repeated runs passed. This is not a full SDK integration.

## Upstream observation and scope

PR #90 proposes a pre-settlement `SpendingPolicy` check followed by
`record_settlement`. The reference policy's settled-window counters are
updated on settlement, not when a payment is admitted. PR #90 is **open**
as checked on 2027-01-01. It expressly does not address idempotency or
cross-agent provenance. Its executor calls the policy before an awaited
verification/settlement flow. The controlled method-interleaving test below
imports the original policy, with only the missing SDK type imports stubbed
by simple fixtures. It does not import/run the executor or an SDK.

Pinned upstream source:
- `python/x402_a2a/src/x402_a2a/core/policy.py`, Git blob
  `5f14d6697bdb2a91a878ee8b9e6a61ad3fd962b8`
- `python/x402_a2a/src/x402_a2a/executors/server.py`, Git blob
  `62d938f516b9fe5af25cc2e8d055061973d72096`
- Source retrieved via the public PR head; no upstream code is vendored.

## Reproduce

Python 3.12 standard library only. From the repository root, download the
**exact** upstream policy by public immutable Git blob ID. The script refuses
any other blob. Review the upstream source before executing it.

```sh
curl -fsSL 'https://api.github.com/repos/google-agentic-commerce/a2a-x402/git/blobs/5f14d6697bdb2a91a878ee8b9e6a61ad3fd962b8' \
 | python3 -c 'import json,sys,base64; sys.stdout.buffer.write(base64.b64decode(json.load(sys.stdin)["content"]))' > /tmp/a2a-x402-policy.py
cd experiments/003_delegated_budget
python3 reproduce_upstream.py --policy /tmp/a2a-x402-policy.py
python3 -m unittest -v
```

The public API may be rate-limited. Use an identical verified source
archive if necessary. No network, funds, tokens or identity credentials
are used during the experiments.

## Observed results

| Offline test | Expected / observed |
|---|---|
| Sequential policy control (cap 10; two requests of 6) | First admitted and recorded; second rejected |
| Same original policy, overlapping pre-settlement decisions | Both admitted; two synthetic successful outcomes are recorded as 12 |
| Candidate SQLite reservation, two actual concurrent workers | One reserved; one denied; total held = 6, cap = 10 |

This identifies an in-flight reservation boundary to discuss with PR #90.
It does **not** establish deployed exposure, successful x402 settlement,
an upstream security incident, or a full executor integration race. The
upstream method schedule is deterministic, not a network experiment.

## Candidate model (11 passing test methods)

A trusted root scope owns a cumulative integer budget, a single synthetic
asset, starting caller, maximum delegation depth and cumulative ambiguous
outcome threshold. Reserve the entire amount before any external side
effect. Each logical execution ID is stable across retries; changing bound
terms under that ID conflicts. Child authority is derived from the durable
parent record, and depth/ancestor checks use the stored lineage rather than
trusting a caller-supplied depth. A repeated ancestor is conservatively
denied (some valid recursive workflows may choose a different policy).
All siblings/descendants draw from the same root cap. `BEGIN IMMEDIATE`
serializes SQLite reservation decisions across independent connections,
including real simultaneous test threads. Unresolved payments retain budget
on restart; a terminal failure releases only with evidence supplied by a
trusted fixture; an unknown outcome is not failure.

The scope has a cumulative, **latched** circuit breaker on distinct unknown
outcomes. A late successful reconciliation does not silently reopen it.
There is deliberately no auto-cooldown or reset in this model. Real recovery
requires an explicit, authoritative and tested reset policy.

The hash-linked event log carries decisions, parent references, fingerprints
and bounded synthetic outcome references. Truncation detection requires an
independently trusted head. It is not complete provenance or PQ attestation.

## Limitations and next work

- Synthetic inputs, trusted caller identity, trusted root-scope setup,
  and trusted outcome evidence references. A real A2A transport must bind
  these to authenticated identities/authorizations. No cryptographic
  receipts verified here; SHA-256 hashes are not signatures. No raw payment
  credentials or signatures are written.
- This is not a PR against the upstream executor. `RESERVED` is an
  admission decision, not a payment authorization. `EXISTING_...` never
  grants a new dispatch. The caller must enforce that contract and handle
  the crash between reservation and dispatch; the model holds resources
  until explicit reconciliation, with no automatic release or retries.
- No production money, A2A/x402 SDK, asynchronous executor integration,
  distributed transaction across services, or chain finality tested.
  SQLite coordinates workers on one compatible shared local database,
  not independent hosts. No time-based windows, exchange rates, refunds,
  wallet limits, per-tenant identity, guarantee of exactly-once settlement,
  or arbitrary malicious input defense. The root cap is deliberately
  cumulative and not a per-agent/per-recipient rolling window.
- A root scope's circuit is a conservative per-scope latch, not a
  facilitator-wide health metric. Dispatchers must check scope authority
  separately; in-flight requests cannot be recalled by circuit trip.
- Parent failure cannot undo previously admitted child side effects.
  Settlement, service delivery, execution truth and authority remain
  separate. Independent proof may be unknown.
- The next upstream step is feedback on the reservation lifecycle and an
  actual executor-level interleaving test, including the terminal vs
  ambiguous distinction and cross-agent provenance scope.
