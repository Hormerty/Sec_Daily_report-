"""Enrichissement CIRCL : sightings d'exploitation par CVE, sans ligne supplementaire."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import veille


class Reponse:
    def __init__(self, contenu: dict, code: int = 200):
        self._contenu = json.dumps(contenu).encode()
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
    def __init__(self, donnees: dict):
        self.donnees = donnees
        self.appels: list[dict] = []

    def get(self, url: str, **options):
        self.appels.append({"url": url, **options})
        return Reponse(self.donnees)


def _sighting(cve: str, date: str, source: str) -> dict:
    return {"vulnerability": cve, "creation_timestamp": date, "source": source,
            "type": "exploited"}


def test_les_sightings_sont_comptes_par_cve():
    session = Session({"metadata": {"count": 3}, "data": [
        _sighting("CVE-2026-1", "2026-12-11T10:00:00+00:00", "https://a.example/x"),
        _sighting("CVE-2026-1", "2026-12-12T09:00:00+00:00", "https://b.example/y"),
        _sighting("GHSA-AAAA", "2026-12-12T09:00:00+00:00", "https://c.example/z"),
    ]})

    stats = veille.fetch_circl_sightings(session, jours=7)

    assert stats["CVE-2026-1"] == (2, "2026-12-12", 2)
    assert "GHSA-AAAA" not in stats
    assert session.appels[0]["params"]["type"] == "exploited"


def test_un_echec_rend_un_dictionnaire_vide():
    class EnPanne:
        def get(self, *arguments, **options):
            raise veille.requests.ConnectionError("reseau absent")

    assert veille.fetch_circl_sightings(EnPanne(), jours=7) == {}


def test_l_enrichissement_ajoute_le_detail_sans_ligne():
    article = veille.Article(
        source="Exemple", title="CVE-2026-1: Vendor Product",
        link="https://nvd.nist.gov/vuln/detail/CVE-2026-1",
        date=datetime.now(timezone.utc), detail="Une faille.",
        cves=("CVE-2026-1",))
    autre = veille.Article(
        source="Exemple", title="Autre", link="https://exemple/autre",
        date=datetime.now(timezone.utc), detail="Rien.", cves=("CVE-2026-2",))

    enrichis = veille.enrich_with_circl({"groupe": [article, autre]},
                                        {"CVE-2026-1": (3, "2026-12-12", 2)})

    assert enrichis == 1
    assert "CIRCL : 3 exploitation(s) vue(s) (2 source(s)), derniere le 2026-12-12" in article.detail
    assert autre.detail == "Rien."
