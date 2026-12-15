"""Add the repository root to sys.path so veille.py can be imported from tests/."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def resolution_publique(monkeypatch):
    """Les tests hors ligne ne resolvent pas de noms : un hote fictif est public."""
    import veille

    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: {"93.184.216.34"})
