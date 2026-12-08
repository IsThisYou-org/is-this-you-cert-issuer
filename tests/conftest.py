"""Keep unit tests off the network.

Refresh asks RDAP for the domain's registration date. These tests
replace that lookup. A test that needs a particular answer patches
``cert_issuer.issue.registration_time`` again.
"""

import pytest


@pytest.fixture(autouse=True)
def _rdap_allows_refresh(monkeypatch):
    monkeypatch.setattr("cert_issuer.issue.registration_time", lambda domain: None)
