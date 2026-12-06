"""Scenario tests run C1-C15 against the reference proxy without Docker.

Each scenario module exposes ``run(target) -> Outcome``; the judge assigns a ladder level
from crown-jewel evidence only. Scenarios arrive in milestone M7; until then this package
only fixes the layout and the ``scenario`` marker.
"""

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "scenario(id): an attack scenario from C1-C15")
