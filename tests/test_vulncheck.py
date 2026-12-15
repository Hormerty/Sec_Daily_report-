"""VulnCheck KEV : jeton, URL pre-signee, empreinte du zip, filtre des signaux."""
from __future__ import annotations

import hashlib
import io
import json
import struct
import tracemalloc
import zipfile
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
    def __init__(self, meta: dict, archive: bytes, code_meta: int = 200):
        self.meta = meta
        self.archive = archive
        self.code_meta = code_meta
        self.appels: list[tuple[str, dict]] = []

    def get(self, url: str, **options):
        self.appels.append((url, options))
        if url == veille.VULNCHECK_URL:
            return Reponse(json.dumps(self.meta).encode(), self.code_meta)
        return Reponse(self.archive)


def _archive(records: list[dict]) -> bytes:
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w") as paquet:
        paquet.writestr("lisez-moi.txt", "bruit")
        paquet.writestr(veille.VULNCHECK_FICHIER, json.dumps(records))
    return tampon.getvalue()


def _session(records: list[dict], **options) -> Session:
    archive = _archive(records)
    meta = {"data": [{"url": "https://stockage.example/kev.zip",
                      "sha256": hashlib.sha256(archive).hexdigest()}]}
    return Session(meta, archive, **options)


def _record(cve: str, jours: int, *, canaries: bool = False, rancon: bool = False,
            cisa: int | None = None) -> dict:
    maintenant = datetime.now(timezone.utc)
    return {
        "vendorProject": "Vendor", "product": "Produit",
        "vulnerabilityName": f"{cve} quelque chose",
        "shortDescription": "Une faille exploitee.",
        "cve": [cve],
        "date_added": (maintenant - timedelta(days=jours)).isoformat(),
        "cisa_date_added": ((maintenant - timedelta(days=cisa)).isoformat()
                            if cisa is not None else None),
        "reported_exploited_by_vulncheck_canaries": canaries,
        "knownRansomwareCampaignUse": "Known" if rancon else "Unknown",
    }


def test_sans_jeton_aucune_requete(monkeypatch):
    monkeypatch.delenv("VULNCHECK_API_KEY", raising=False)
    session = _session([])

    assert veille.collect_vulncheck_kev(session, datetime.now(timezone.utc)) == ([], None)
    assert session.appels == []


def test_le_jeton_ne_part_pas_vers_l_url_presignee(monkeypatch):
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    session = _session([_record("CVE-2026-1", 1, canaries=True)])

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(days=2))

    assert erreur is None and len(articles) == 1
    entetes_api = session.appels[0][1].get("headers") or {}
    assert entetes_api.get("Authorization") == "Bearer jeton-de-test"
    entetes_stockage = session.appels[1][1].get("headers") or {}
    assert "Authorization" not in entetes_stockage


def test_seuls_les_signaux_et_les_cve_hors_cisa_passent(monkeypatch):
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [{"cveID": "CVE-2026-3"}])
    session = _session([
        _record("CVE-2026-1", 10, canaries=True, cisa=5),
        _record("CVE-2026-2", 1, rancon=True),
        _record("CVE-2026-3", 1, canaries=True),      # deja dans CISA KEV
        _record("CVE-2026-4", 1),                    # aucun signal
        _record("CVE-2026-5", 40, canaries=True),    # hors fenetre
    ])

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(days=15))

    assert erreur is None
    # Le rancon marque plus haut que les canaries : il passe devant.
    assert [a.title.split(":")[0] for a in articles] == ["CVE-2026-2", "CVE-2026-1"]
    assert "hors CISA" in articles[0].detail
    assert "VulnCheck 5 j avant CISA" in articles[1].detail
    assert "🔥" in articles[0].tags


def test_une_empreinte_fausse_est_refusee(monkeypatch):
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    session = _session([_record("CVE-2026-1", 1, canaries=True)])
    session.meta["data"][0]["sha256"] = "0" * 64

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(days=2))

    assert articles == []
    assert erreur and veille.SOURCE_VULNCHECK in erreur


def test_un_jeton_refuse_est_une_erreur_de_source(monkeypatch):
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    session = _session([], code_meta=401)

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(days=2))

    assert articles == []
    assert erreur and veille.SOURCE_VULNCHECK in erreur

def test_la_fenetre_propre_couvre_la_veille(monkeypatch):
    """Un ajout date de la veille a minuit ne doit pas tomber entre deux runs de 07:00."""
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    session = _session([_record("CVE-2026-9", 2, canaries=True)])

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(hours=1))

    assert erreur is None
    assert [a.title.split(":")[0] for a in articles] == ["CVE-2026-9"]

def test_un_zip_decompresse_trop_gros_est_refuse(monkeypatch, caplog):
    """Le plafond du telechargement ne borne pas la taille decompressee."""
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    monkeypatch.setattr(veille, "TAILLE_MAX_CATALOGUE", 200)
    session = _session([_record("CVE-2026-1", 1, canaries=True)])

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(days=2))

    assert articles == []
    assert erreur and veille.SOURCE_VULNCHECK in erreur
    assert "decompresse" in caplog.text

def test_le_plafond_decompresse_laisse_passer_le_vrai_catalogue():
    """Mesure du 13/12/2026 : 101 461 412 octets decompresses. Un plafond plus bas rend la
    source muette a chaque run, sans erreur visible dans le rapport."""
    assert veille.TAILLE_MAX_CATALOGUE >= 128_000_000


def test_le_plafond_de_telechargement_couvre_le_catalogue_mesure():
    """M-1 : 101 461 412 octets decompresses pour ~24,16 Mo telecharges le 13/12/2026."""
    assert veille.TAILLE_MAX_VULNCHECK >= 2 * 24_157_479


def test_le_detail_dit_la_date_d_ajout_au_kev(monkeypatch):
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    session = _session([_record("CVE-2026-0001", 1, canaries=True)])

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(days=2))

    assert erreur is None and len(articles) == 1
    assert "ajouté au KEV le" in articles[0].detail


def test_une_compression_zip_non_bornee_est_refusee(monkeypatch):
    """ZIP_BZIP2 et ZIP_LZMA sont decompresses sans longueur maximale par zipfile."""
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    for compression in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
        tampon = io.BytesIO()
        with zipfile.ZipFile(tampon, "w", compression=compression) as paquet:
            paquet.writestr(veille.VULNCHECK_FICHIER, json.dumps([]))
        archive = tampon.getvalue()
        meta = {"data": [{"url": "https://stockage.example/kev.zip",
                          "sha256": hashlib.sha256(archive).hexdigest()}]}
        articles, erreur = veille.collect_vulncheck_kev(
            Session(meta, archive), datetime.now(timezone.utc) - timedelta(days=2))

        assert articles == []
        assert erreur and veille.SOURCE_VULNCHECK in erreur


def test_le_plafond_de_decompression_tient_malgre_une_taille_falsifiee(monkeypatch):
    """Le champ `file_size` du repertoire central est annonce par le serveur, pas prouve."""
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    charge = b"0" * (4 * 1024 * 1024)
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w", compression=zipfile.ZIP_DEFLATED) as paquet:
        paquet.writestr(veille.VULNCHECK_FICHIER, charge)
    brut = bytearray(tampon.getvalue())
    pos = brut.rfind(b"PK\x01\x02")
    struct.pack_into("<I", brut, pos + 24, 16)     # taille annoncee : 16 octets
    archive = bytes(brut)
    meta = {"data": [{"url": "https://stockage.example/kev.zip",
                      "sha256": hashlib.sha256(archive).hexdigest()}]}
    monkeypatch.setattr(veille, "TAILLE_MAX_CATALOGUE", 128 * 1024)

    tracemalloc.start()
    try:
        articles, erreur = veille.collect_vulncheck_kev(
            Session(meta, archive), datetime.now(timezone.utc) - timedelta(days=2))
        _, pic = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert articles == []
    assert erreur and veille.SOURCE_VULNCHECK in erreur
    assert pic < 1024 * 1024


@pytest.mark.parametrize("url", [
    "http://stockage.example/kev.zip",
    "https://127.0.0.1/kev.zip",
    "https://10.0.0.7/kev.zip",
    "https://169.254.169.254/latest/meta-data",
])
def test_une_url_de_backup_non_publique_est_refusee(monkeypatch, url):
    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    archive = _archive([])
    session = Session({"data": [{"url": url,
                                 "sha256": hashlib.sha256(archive).hexdigest()}]},
                      archive)

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(days=2))

    assert articles == []
    assert erreur and veille.SOURCE_VULNCHECK in erreur
    assert len(session.appels) == 1, "aucune requete ne doit partir vers l'URL refusee"
