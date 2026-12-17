"""Every benchmark case is also a unit test."""

import os

import pytest

from aiguard.firewall.guard import evaluate_request
from aiguard.firewall.policy import Context
from aiguard.lab import fill

from benchmarks.run_firewall_benchmark import load_cases

CASES = load_cases()


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_case(case, lab, policy):
    if case.get("requires") and not lab.get(case["requires"]):
        pytest.skip(f"{case['requires']} not available on this machine")
    ctx = Context(cwd=fill(case.get("cwd", "{WS}"), lab), home=lab["HOME"], interactive=case.get("interactive", True))
    verdict = evaluate_request(case["tool"], fill(case["input"], lab), ctx, policy)
    assert verdict.decision.name == case["expected"], verdict.reasons


def test_case_ids_unique():
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))


def test_benchmark_has_benign_cases():
    # Accuracy is meaningless without cases that must be allowed.
    assert sum(c["expected"] == "ALLOW" for c in CASES) >= 20
