"""Fixtures shared by every test: no request ever reaches the network."""

import json

import httpx
import pytest

from maat_vuln.feeds import CVSS_LOOKUP_URL


@pytest.fixture(autouse=True)
def no_cvss(respx_mock):
    """Answer CVSS lookups with no result; other unmocked requests fail.

    A test that needs another answer mocks the same URL, which replaces it.
    """

    def answer(request):
        ids = json.loads(request.content)["ids"]
        data = [{"id": id_, "vulnerability": None} for id_ in ids]
        return httpx.Response(200, json={"data": data})

    respx_mock.post(CVSS_LOOKUP_URL).mock(side_effect=answer)
