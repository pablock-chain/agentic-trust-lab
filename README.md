# Agentic Trust Lab

Independent, AI-assisted research experiments maintained under Pablo López's personal GitHub profile.

## Experiment 001 — Agentic Transaction Resilience v0.1 (offline model)

**Status:** runnable local model, not an actual A2A or x402 implementation,
not a protocol-conformance test, not a vulnerability claim. No network, funds,
wallets, real cryptographic payment authorizations, or external dependencies.

Run with Python 3.12:
```sh
python3 -m unittest -v
```

## Experiment
Simulate a buyer agent, a seller task, a policy approval, a payment facilitator,
and an evidence observer. Bind a logical purchase to the task, payer, recipient,
asset, network, amount, resource and bounded delegation depth. Use a synthetic
HMAC as the approval fixture (not a payment signature or a PQC signature).
Persist the logical purchase in SQLite before submission. A timeout does not
prove failure. A restart cannot discard the unresolved purchase or release its
reserved budget. A synthetic reconciliation is separate from application
decisions. Use positive and negative controls for changed intent and evidence.
The export is hash-chained; tamper/truncation checks need a trusted external
checkpoint. It does not prove completeness or signer authority.

The facilitator ledger is simulated and maintained in memory independently of
the reopened client DB. There is deliberately no assertion of real-world
atomicity, chain finality, authorization provenance, distributed concurrency,
or liveness. A crash before submission may leave a purchase indefinitely
unknown; a production recovery policy must handle that conservatively. Depth is
a trusted fixture, not a demonstrated distributed loop-detection mechanism.
IDs are assumed to be globally unique and caller inputs trusted except for
explicit mutation vectors; production implementations must authenticate the
caller, validate the schema, impose expiry, and protect the state and secrets.
The test data uses a closed, deterministic JSON schema, not general JCS.
The budget is a cumulative per-payer synthetic cap; no time window or refunds.

## Upstream mapping / proposed next step
- A2A issue #2098: independently test task/intent/approval/outcome binding.
  https://github.com/a2aproject/A2A/issues/2098
- A2A x402 issue #60: exercise spending guardrails and bounded retries.
  https://github.com/google-agentic-commerce/a2a-x402/issues/60
- x402 #3438: use existing payment-identifier and retry/recovery work, not
  invent another base protocol. Run version-pinned SDK tests on Base Sepolia
  only after installing dependencies and gaining approval for testnet setup.
  https://github.com/x402-foundation/x402/issues/3438
- ERC-8547 discussion: extend the off-chain action evidence as a candidate
  input to a PQ signed daily action log; first confirm the current draft and
  format, then implement an independent verifier.
  https://ethereum-magicians.org/t/erc-8547-post-quantum-agent-attestations/30655

## Test cases
1. normal settlement
2. same-purchase retry
3. changed approved amount
4. changed terms with a fresh approval for an existing purchase
5. reply lost after settlement, local restart, reconciliation
6. crash before submission with no evidence of outcome
7. reserve unresolved spending against the budget
8. depth cap
9. receipt with mismatched fingerprint
10. evidence verification plus modification and truncation detection

For a future upstream contribution, record pinned commit IDs, SDK/protocol
versions, testnet configuration, expected/observed outcomes, sanitized traces
and independent evidence. Do not equate settlement with service delivery or
successful execution with authorization. This lab does not yet test delivery,
real agent transport, EIP-3009, ERC-8547, or the real x402 facilitator.

## Upstream collaboration
This is an independent lab, not an official implementation, fork, or endorsement
of any linked project. The upstream references above are research targets.
Open a local issue for each reproducible question; include the upstream thread,
commit or blob version, expected behavior, observed result and limitations.
Provide a small test/fixture upstream only if it adds evidence not already covered.
A cross-reference is not an upstream contribution until a comment, review, or PR
is actually published in that project. No production credentials, real payments
or private traces are used.
