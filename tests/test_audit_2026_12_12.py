"""Constats de l'audit du 12 décembre 2026 : reproduits avant correction."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

import pytest

import veille


class Reponse:
    def __init__(self, contenu: bytes = b"", code: int = 200):
        self._contenu = contenu
        self.status_code = code
        self.headers: dict = {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise veille.requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size: int = 0):
        yield self._contenu

    def close(self):
        pass


class Session:
    def __init__(self, contenu):
        self.contenu = contenu

    def get(self, url, **options):
        return Reponse(json.dumps(self.contenu).encode())


def test_lire_borne_echoue_sur_un_corps_trop_lent(monkeypatch):
    """S-01 : le delai par lecture ne borne pas la duree totale d'une reponse."""

    class Lente:
        headers: dict = {}

        def iter_content(self, chunk_size: int = 0):
            yield b"x"
            time.sleep(0.2)
            yield b"y"

    monkeypatch.setattr(veille, "DELAI_TOTAL_REPONSE", 0.1)

    with pytest.raises(veille.requests.Timeout):
        veille.lire_borne(Lente())


def test_un_etat_d_alerte_corrompu_n_est_pas_un_premier_lancement(tmp_path, monkeypatch, caplog):
    """S-11 : un fichier present mais illisible ne doit pas amorcer en silence."""
    fichier = tmp_path / "alertes_envoyees.json"
    fichier.write_text("{", encoding="utf-8")
    monkeypatch.setattr(veille, "ALERT_FILE", str(fichier))

    previous, lisible = veille.load_alert_state()

    assert previous == []
    assert lisible is True, "corrompu ne signifie pas « premier run »"
    assert "illisible" in caplog.text


def test_un_etat_d_alerte_absent_est_un_premier_lancement(tmp_path, monkeypatch):
    monkeypatch.setattr(veille, "ALERT_FILE", str(tmp_path / "absent.json"))

    assert veille.load_alert_state() == ([], False)


def test_collect_hibp_supporte_des_dataclasses_non_textuelles(monkeypatch):
    """S-03 : un champ JSON de type inattendu ne doit pas perdre la source."""
    fuite = {"Name": "Exemple", "Domain": "exemple.test", "BreachDate": "2026-12-01",
             "AddedDate": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
             "PwnCount": 120_000, "DataClasses": [1, 2], "IsFabricated": False}
    monkeypatch.setattr(veille, "HOME_COUNTRIES", set())

    articles, erreur = veille.collect_hibp(Session([fuite]), datetime.now(timezone.utc) - timedelta(days=7))

    assert erreur is None
    assert len(articles) == 1


def test_validate_config_sans_smtp_ne_demande_rien(monkeypatch):
    """S-06 : un deploiement webhook seul ne doit pas exiger le mot de passe SMTP."""
    for cle in ("EMAIL_USER", "EMAIL_PASSWORD", "RECIPIENT_EMAIL"):
        monkeypatch.delenv(cle, raising=False)

    assert veille.validate_config(smtp_requis=False) is None


def test_check_country_links_ne_lit_pas_le_corps():
    """S-04 : seul le statut sert ; le corps ne doit pas etre telecharge."""
    appels = []

    class Reponse:
        status_code = 200

        def close(self):
            appels.append("ferme")

    class Session:
        def get(self, url, **options):
            appels.append(options)
            return Reponse()

    assert veille.check_country_links(Session()) == 0

    options = [entree for entree in appels if isinstance(entree, dict)]
    assert options and all(entree.get("stream") is True for entree in options)
    assert appels.count("ferme") == len(options)
