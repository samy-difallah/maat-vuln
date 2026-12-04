"""Fixtures shared by the VEX format tests."""

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def openvex():
    """An OpenVEX document with every status and product form."""
    return json.loads((FIXTURES / "openvex.json").read_text())
