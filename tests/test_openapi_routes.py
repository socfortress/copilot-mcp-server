"""Route drift: every route the tools call must exist in the CoPilot backend.

A renamed route or method in the backend breaks a tool without any error in
this repository. This test compares the routes of `tool_cases.py` with the
backend's OpenAPI document.

It needs a backend, so it is skipped unless `COPILOT_OPENAPI` is set to the
document's URL or to a file holding it:

    COPILOT_OPENAPI=http://127.0.0.1:5000/openapi.json pytest -m integration
"""

from __future__ import annotations

import json
import os
import re
from typing import Dict, Set

import httpx
import pytest

from .tool_cases import EXTRA_ROUTES, TOOL_CASES

pytestmark = pytest.mark.integration

SOURCE = os.getenv("COPILOT_OPENAPI", "")


def _normalise(path: str) -> str:
    """Compare paths by shape: the name of a path parameter does not matter."""
    return re.sub(r"\{[^}]+\}", "{}", path)


@pytest.fixture(scope="module")
def backend_routes() -> Dict[str, Set[str]]:
    if not SOURCE:
        pytest.skip("COPILOT_OPENAPI is not set")
    if SOURCE.startswith(("http://", "https://")):
        document = httpx.get(SOURCE, timeout=30).json()
    else:
        with open(SOURCE, encoding="utf-8") as handle:
            document = json.load(handle)
    return {
        _normalise(path): {method.upper() for method in methods}
        for path, methods in document["paths"].items()
    }


def test_every_route_a_tool_calls_exists_in_the_backend(backend_routes):
    wanted = [(case.method, case.template, case.tool) for case in TOOL_CASES]
    wanted += [(method, template, "(extra)") for method, template in EXTRA_ROUTES]

    missing = [
        f"{tool}: {method} {template}"
        for method, template, tool in wanted
        if method not in backend_routes.get(_normalise(template), set())
    ]
    assert not missing, "Routes not found in the backend:\n" + "\n".join(missing)
