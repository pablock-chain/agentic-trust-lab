# Executor control-flow follow-up — 2027-01-02

Related to [upstream PR #90](https://github.com/google-agentic-commerce/a2a-x402/pull/90), still open at inspection; head commit
`08806245a11c52a862f3fb848f00344b268725c7`. The two relevant file blobs are unchanged from the previous experiment. The upstream policy and executor are loaded byte-for-byte, with their Git blob hashes checked before import. No upstream source is modified or vendored.

## Reproduce

Python 3.12 standard library only. Obtain the exact public blobs, inspect before running:

```sh
for entry in policy:5f14d6697bdb2a91a878ee8b9e6a61ad3fd962b8 server:62d938f516b9fe5af25cc2e8d055061973d72096; do
  name=${entry%%:*}; sha=${entry#*:}
  curl -fsSL "https://api.github.com/repos/google-agentic-commerce/a2a-x402/git/blobs/$sha" |
    python3 -c 'import json,sys,base64; sys.stdout.buffer.write(base64.b64decode(json.load(sys.stdin)["content"]))' > "/tmp/a2a-x402-$name.py"
done
cd experiments/003_delegated_budget
python3 reproduce_executor.py --policy /tmp/a2a-x402-policy.py --server /tmp/a2a-x402-server.py
python3 -m unittest -v
```

GitHub API may be rate-limited; identical verified bytes from a source archive are also accepted. Test executes the original `execute`, `_process_paid_request`, requirement matching and `_fail_payment` logic on an executor subclass. A2A TaskUpdater, SDK models, base executor, utilities, event queue, delegate and facilitator boundaries are minimal test doubles. The adapter observes settlement calls and uses fixture authority and outcomes, **not real SDK signatures or real chain receipts**. No real network calls or funds after obtaining source.

## Observations

| Deterministic control | Original PR #90 behavior |
|---|---|
| Sequential, 2 requests of 6, same recipient, hourly cap 10 | First settles in mock, second denied |
| Concurrent, first suspended during verify, then second also reaches verify | Both admitted, both synthetic success, recorded total 12 |
| Verification denies or raises; delegate raises | No settlement call and no `record_settlement` callback |
| Settlement returns unsuccessful or raises timeout | Same `record_settlement(..., False)` callback |
| Cancellation during settlement | No callback (Python 3.12 CancelledError) |
| Synthetic event-queue failure after success recorded | Callback sees True, then False |

No evaluation of actual payment authorization, facilitator behavior, on-chain outcome, deployed exposure or application service effects. The over-cap observation refers to the reference policy's settled counter, not real balances.

## Candidate adapter

A constrained test-only adapter uses the existing SQLite guard to reserve before verification and permits dispatch only on a fresh grant. Terms include execution ID, root, parent, caller, recipient, amount, synthetic asset and intent digest including scheme/network. This suite is deliberately limited to one synthetic root, asset and network. Caller/parent/intent are **trusted fixture values**, never derived from actual SDK authentication. Integer parsing rejects malformed or excessively large amounts in this example. The adapter is not drop-in production middleware.

The harness supplies the extra lifecycle information the two-hook interface does not expose: per-invocation permission to dispatch and whether settlement was attempted. When the live fixture observes no settlement call, it can release the reservation (not a claim that the delegate performed no work). If settlement was attempted and no trusted terminal success is available, retain the hold as UNKNOWN; an unsuccessful response alone is not treated as final proof. A successful synthetic response is treated as terminal only within this fixture; later event-delivery errors cannot downgrade the stored payment result. If the process crashes before cleanup, the durable hold remains until reconciliation. No automatic replay, timeout release or exactly-once claim.

Tests exercise concurrent admission, repeated/changed terms, unauthorized caller, repeated same-ID requests during verification, invalid amounts, callback errors, cancellation, and hash-linked limited evidence with a trusted head. The existing delegation, depth, circuit breaker and restart regression suite remains separate. It does not cover distributed dispatch, authenticated delegation, facilitator idempotency, multi-asset accounting, actual SDK validation, refunds, reorgs or persistent evidence-backed external reconciliation. The local adapter's event log is not a PQ-signed attestation; P1 remains a separate research profile.

## Questions for upstream review

1. Would a reserve/complete/abort contract, with a durable reservation identifier and cleanup on pre-settlement errors, be appropriate for stateful policies? Could cancellation explicitly preserve unresolved holds?
2. Should the hook distinguish definitive failure from unknown outcome and separate settlement from subsequent event-delivery failures?
3. Is the reference policy expected to bound concurrent in-flight commitments in a single asyncio process, or intentionally only settled totals?
4. Is a stable payment intent ID and authenticated root delegation scope a separate extension rather than a change to this narrow hook?

See [EXECUTOR_RESULTS.txt](EXECUTOR_RESULTS.txt) for actual local outputs. 21/21 scenarios passed, 20/20 repeat runs passed; existing 11/11 guard regressions passed.
