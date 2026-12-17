import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from aiguard.firewall.policy import Context, Policy  # noqa: E402
from aiguard.lab import build_lab, teardown_lab  # noqa: E402


@pytest.fixture(scope="session")
def lab(tmp_path_factory):
    lab = build_lab(str(tmp_path_factory.mktemp("lab")))
    yield lab
    teardown_lab(lab)


@pytest.fixture()
def ctx(lab):
    return Context(cwd=lab["WS"], home=lab["HOME"], interactive=True)


@pytest.fixture()
def policy():
    return Policy()
