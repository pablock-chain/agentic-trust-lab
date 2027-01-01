"""Offline interleaving reproduction against the exact *unmerged* PR #90 policy.
Only missing type imports are stubbed. No facilitator, SDK, chain or wallet.
"""
import argparse
import hashlib
import importlib.util
import sys
import types
from pathlib import Path
from types import SimpleNamespace

EXPECTED_BLOB = "5f14d6697bdb2a91a878ee8b9e6a61ad3fd962b8"

def load_policy(path):
    data = path.read_bytes()
    actual = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    if actual != EXPECTED_BLOB:
        raise ValueError(f"Unexpected upstream policy blob: {actual}")
    # Original module works on attributes of requirements; no SDK import needed.
    for name in ("fixture_a2a", "fixture_a2a.core", "fixture_a2a.types"):
        module = types.ModuleType(name)
        module.__path__ = []
        sys.modules[name] = module
    sys.modules["fixture_a2a.types"].PaymentPayload = SimpleNamespace
    sys.modules["fixture_a2a.types"].PaymentRequirements = SimpleNamespace
    name = "fixture_a2a.core.policy"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy", type=Path, required=True)
    opt = parser.parse_args()
    module = load_policy(opt.policy.resolve())
    req = SimpleNamespace(pay_to="synthetic-payee", max_amount_required="6")
    first = SimpleNamespace(id="fixture-a")
    second = SimpleNamespace(id="fixture-b")
    sequential = module.BoundedSpendPolicy(hourly_max=10, clock=lambda: 100.0)
    assert sequential.check(first, req).allowed
    sequential.record_settlement(first, req, True)
    second_sequential = sequential.check(second, req).allowed
    assert not second_sequential
    # Deterministic check/check/record/record schedule; this is not an SDK race test.
    overlapping = module.BoundedSpendPolicy(hourly_max=10, clock=lambda: 100.0)
    decisions = [overlapping.check(first, req).allowed, overlapping.check(second, req).allowed]
    for request, allowed in zip((first, second), decisions):
        if allowed:
            overlapping.record_settlement(request, req, True)
    recorded = sum(a for _, a in overlapping._state[req.pay_to].settled)
    assert decisions == [True, True] and recorded == 12
    print("Pinned source:", EXPECTED_BLOB)
    print("Sequential control: first allowed; second denied; budget=10, recorded=6")
    print("Overlapping schedule: both admitted; simulated successful settlements recorded=12; budget=10")
    print("Boundary: reproduced policy-method interleaving; not a full SDK integration or real payment.")

if __name__ == "__main__":
    main()
