"""Hermetic private-mode settings; never use real credentials in tests."""
import os

os.environ["SENTINEL_PUBLIC_DEMO"] = "0"
os.environ["SENTINEL_ADMIN_TOKEN"] = "test-only-" + "x" * 44
os.environ["SENTINEL_PRIVATE_ORIGIN"] = "https://testserver"

import pytest


@pytest.fixture(autouse=True)
def isolated_active_policy(monkeypatch):
    from sentinel import api
    from sentinel.approval import PolicyState
    monkeypatch.setattr(api, "private_policy_state", PolicyState())
