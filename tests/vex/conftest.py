"""Fixtures shared by the VEX format tests."""

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def csaf():
    """A CSAF VEX with every status and product form."""
    return json.loads((FIXTURES / "csaf.json").read_text())


@pytest.fixture
def cyclonedx():
    """A CycloneDX VEX with every analysis state and ref form."""
    return json.loads((FIXTURES / "cyclonedx.json").read_text())


@pytest.fixture
def openvex():
    """An OpenVEX document with every status and product form."""
    return json.loads((FIXTURES / "openvex.json").read_text())
