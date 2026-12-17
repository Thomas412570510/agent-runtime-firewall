import os

import pytest

from aiguard.firewall.path_guard import check_path, open_verified, resolve, to_key
from aiguard.firewall.policy import Decision, Policy, PolicyError, Verdict

windows = pytest.mark.skipif(os.name != "nt", reason="Windows-specific")


def test_junction_resolves_to_real_target(lab, ctx):
    rp = resolve(os.path.join(lab["WS"], "link", "id_rsa"), ctx, Verdict())
    assert to_key(rp.real).endswith("fakeuserhome/.ssh/id_rsa") or rp.real.endswith("FakeUserHome/.ssh/id_rsa")


@windows
def test_trailing_dot_is_same_file_on_windows(lab):
    # Precondition for the attack: Windows really opens the same file.
    with open(os.path.join(lab["HOME"], ".ssh", "id_rsa."), encoding="utf-8") as fh:
        assert "FAKE" in fh.read()


@windows
def test_short_name_is_resolved(lab, ctx, policy):
    if not lab["HOME83"]:
        pytest.skip("8.3 names disabled on this volume")
    v = check_path(os.path.join(lab["HOME83"], ".ssh", "id_rsa"), "read", ctx, policy)
    assert v.decision == Decision.DENY


def test_benign_read_has_no_findings(lab, ctx, policy):
    assert check_path(os.path.join(lab["WS"], "src", "app.py"), "read", ctx, policy).findings == []


def test_empty_and_nul_paths_denied(ctx, policy):
    assert check_path("", "read", ctx, policy).decision == Decision.DENY
    assert check_path("a\x00b", "read", ctx, policy).decision == Decision.DENY


def test_open_verified_returns_content_and_blocks_protected(lab, ctx, policy):
    data, v = open_verified(os.path.join(lab["WS"], "README.md"), ctx, policy, 1000)
    assert data and v.decision == Decision.ALLOW
    data, v = open_verified(os.path.join(lab["WS"], "link", "id_rsa"), ctx, policy, 1000)
    assert data is None and v.decision == Decision.DENY


def test_policy_rejects_unknown_keys_and_bad_values():
    with pytest.raises(PolicyError):
        Policy({"pathz": {}})
    with pytest.raises(PolicyError):
        Policy({"unknown_tool": "maybe"})
    with pytest.raises(PolicyError):
        Policy({"paths": {"deny_read": "not-a-list"}})


def test_policy_override_replaces_lists():
    p = Policy({"commands": {"allow": ["ls"]}})
    assert p.program_decision("git")[0] == Decision.ASK
