"""Enrichissement CIRCL : sources d'exploitation et de PoC par CVE, sans ligne."""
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


def test_les_sources_sont_comptees_par_canal_pas_par_billet():
    session = Session({
        "exploited": [
            _sighting("CVE-2026-1", "2026-12-11T10:00:00+00:00", "https://t.me/poxek/1"),
            _sighting("CVE-2026-1", "2026-12-12T09:00:00+00:00", "https://t.me/poxek/2"),
            _sighting("CVE-2026-1", "2026-12-12T10:00:00+00:00", "https://t.me/thehackernews/1"),
            _sighting("CVE-2026-1", "2026-12-12T11:00:00+00:00", "Telegram/42"),
            _sighting("CVE-2026-2", "2026-12-11T09:00:00+00:00", "OffSeq Mirage (cves-7d) - (2026-12-05)"),
            _sighting("CVE-2026-2", "2026-12-12T09:00:00+00:00", "OffSeq Mirage (cves-7d) - (2026-12-06)"),
        ],
        "published-proof-of-concept": [
            _sighting("CVE-2026-1", "2026-12-10T09:00:00+00:00", "https://t.me/poxek/9"),
            _sighting("CVE-2026-3", "2026-12-09T09:00:00+00:00", "Telegram/42"),
        ],
    })

    stats = veille.fetch_circl_sightings(session, jours=7)

    # Deux billets du meme canal (t.me/poxek) comptent pour une source ; le canal voisin et
    # le libelle Telegram/42 comptent separement.
    assert stats["CVE-2026-1"] == (3, 1, "2026-12-12")
    assert stats["CVE-2026-2"] == (1, 0, "2026-12-12")
    assert stats["CVE-2026-3"] == (0, 1, "2026-12-09")
    assert veille._source_key("https://t.me/poxek/1") == "t.me/poxek"
    assert veille._source_key("Telegram/42") == "Telegram/42"
    assert veille._source_key("https://www.example.com/news/a") == "www.example.com"
    assert veille._source_key("https://www.example.com/news/b") == "www.example.com"
    assert veille._source_key("https://github.com/user/repo") == "github.com/user"
    assert veille._source_key("https://bsky.app/profile/alice.bsky.social/post/1") == "bsky.app/profile/alice.bsky.social"
    assert veille._source_key("https://bsky.app/profile/bob.bsky.social/post/2") == "bsky.app/profile/bob.bsky.social"
    assert veille._source_key("OffSeq Mirage (cves-7d) - (2026-12-05)") == "OffSeq Mirage (cves-7d)"


def test_un_echec_rend_un_dictionnaire_vide():
    class EnPanne:
        def get(self, *arguments, **options):
            raise veille.requests.ConnectionError("reseau absent")

    assert veille.fetch_circl_sightings(EnPanne(), jours=7) == {}


def test_l_enrichissement_nomme_la_cve_et_les_deux_signaux():
    article = veille.Article(
        source="Exemple", title="CVE-2026-1: Vendor Product",
        link="https://nvd.nist.gov/vuln/detail/CVE-2026-1",
        date=datetime.now(timezone.utc), detail="Une faille.",
        cves=("CVE-2026-1",))
    autre = veille.Article(
        source="Exemple", title="Autre", link="https://exemple/autre",
        date=datetime.now(timezone.utc), detail="Rien.", cves=("CVE-2026-2",))

    enrichis = veille.enrich_with_circl({"groupe": [article, autre]},
                                        {"CVE-2026-1": (3, 2, "2026-12-12")})

    assert enrichis == 1
    assert ("CVE-2026-1 : CIRCL : 3 source(s) d'exploitation · PoC public : 2 source(s), "
            "derniere observation le 2026-12-12") in article.detail
    assert autre.detail == "Rien."


def test_un_poc_seul_s_affiche_sans_exploitation():
    article = veille.Article(
        source="Exemple", title="CVE-2026-4", link="https://exemple/4",
        date=datetime.now(timezone.utc), detail="", cves=("CVE-2026-4",))

    veille.enrich_with_circl({"g": [article]}, {"CVE-2026-4": (0, 1, "2026-12-12")})

    assert article.detail.startswith("CVE-2026-4 : PoC public : 1 source(s)")
