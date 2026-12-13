"""Verrou d'etat : deux moteurs ne peuvent pas partir du meme etat perime."""
from __future__ import annotations

import pytest

import veille


def test_un_second_verrou_est_refuse(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    with veille.verrou_etat():
        with pytest.raises(veille.EtatVerrouille):
            with veille.verrou_etat():
                pass


def test_le_verrou_est_relache(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    with veille.verrou_etat():
        pass
    with veille.verrou_etat():
        pass  # un second passage doit pouvoir prendre le verrou


def test_main_ne_fait_rien_quand_le_verrou_est_pris(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(veille, "_main_sous_verrou",
                        lambda: pytest.fail("le moteur ne doit pas tourner"))

    with veille.verrou_etat():
        assert veille.main() == 0


def test_main_alert_ne_fait_rien_quand_le_verrou_est_pris(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(veille, "_main_alert_sous_verrou",
                        lambda: pytest.fail("l'alerte ne doit pas tourner"))

    with veille.verrou_etat():
        assert veille.main_alert() == 0
