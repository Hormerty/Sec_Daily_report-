"""Enrichissement CIRCL : sources d'exploitation et de PoC public par CVE, sans ligne."""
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
    def __init__(self, par_type: dict[str, list[dict]]):
        self.par_type = par_type
        self.appels: list[dict] = []

    def get(self, url: str, **options):
        self.appels.append({"url": url, **options})
        type_sighting = options.get("params", {}).get("type")
        return Reponse({"metadata": {"count": 1}, "data": self.par_type.get(type_sighting, [])})


def _sighting(cve: str, date: str, source: str) -> dict:
    return {"vulnerability": cve, "creation_timestamp": date, "source": source}


def test_les_hotes_distincts_sont_comptes_par_cve():
    session = Session({
        "exploited": [
            _sighting("CVE-2026-1", "2026-12-11T10:00:00+00:00", "https://a.example/x"),
            _sighting("CVE-2026-1", "2026-12-12T09:00:00+00:00", "https://b.example/y"),
            _sighting("CVE-2026-1", "2026-12-12T10:00:00+00:00", "https://a.example/z"),
            _sighting("CVE-2026-2", "2026-12-12T09:00:00+00:00", "https://c.example/z"),
        ],
        "published-proof-of-concept": [
            _sighting("CVE-2026-1", "2026-12-10T09:00:00+00:00", "https://c.example/w"),
            _sighting("CVE-2026-3", "2026-12-09T09:00:00+00:00", "https://d.example/v"),
        ],
    })

    stats = veille.fetch_circl_sightings(session, jours=7)

    # Deux hotes pour l'exploitation (a,b), un pour le PoC (c) : la ligne ne gonfle pas
    # avec le nombre de signalements du meme hote.
    assert stats["CVE-2026-1"] == (2, 1, "2026-12-12", 3)
    assert stats["CVE-2026-2"] == (1, 0, "2026-12-12", 1)
    assert stats["CVE-2026-3"] == (0, 1, "2026-12-09", 1)


def test_un_echec_rend_un_dictionnaire_vide():
    class EnPanne:
        def get(self, *arguments, **options):
            raise veille.requests.ConnectionError("reseau absent")

    assert veille.fetch_circl_sightings(EnPanne(), jours=7) == {}


def test_l_enrichissement_parle_en_sources_sans_ligne():
    article = veille.Article(
        source="Exemple", title="CVE-2026-1: Vendor Product",
        link="https://nvd.nist.gov/vuln/detail/CVE-2026-1",
        date=datetime.now(timezone.utc), detail="Une faille.",
        cves=("CVE-2026-1",))
    autre = veille.Article(
        source="Exemple", title="Autre", link="https://exemple/autre",
        date=datetime.now(timezone.utc), detail="Rien.", cves=("CVE-2026-2",))

    enrichis = veille.enrich_with_circl({"groupe": [article, autre]},
                                        {"CVE-2026-1": (3, 2, "2026-12-12", 4)})

    assert enrichis == 1
    assert ("CIRCL : 3 source(s) d'exploitation · PoC public : 2 source(s), "
            "derniere le 2026-12-12") in article.detail
    assert autre.detail == "Rien."


def test_un_poc_seul_s_affiche_sans_exploitation():
    article = veille.Article(
        source="Exemple", title="CVE-2026-4", link="https://exemple/4",
        date=datetime.now(timezone.utc), detail="", cves=("CVE-2026-4",))

    veille.enrich_with_circl({"g": [article]}, {"CVE-2026-4": (0, 1, "2026-12-12", 1)})

    assert article.detail.startswith("PoC public : 1 source(s)")
