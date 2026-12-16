"""Sondes de l'audit externe « passe 3 » du 16 décembre 2026 (moteur).

Chaque test est rouge sur 2b49056 avant son correctif. Le triage complet est dans
SecDailyBrief/docs/AUDIT-2026-12-16-passe3.md.
"""
from __future__ import annotations

import errno
import http.server
import os
import socket
import threading
from datetime import datetime, timezone

import pytest
import requests

import veille


# --- C-1 : IPv6 de transition et rebinding DNS -----------------------------------

def test_c1_url_publique_refuse_les_adresses_ipv6_de_transition():
    for url in (
        "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
        "http://[64:ff9b::7f00:1]:8080/admin",
        "http://[64:ff9b:1::a00:1]/interne",
        "http://[::169.254.169.254]/latest/meta-data/",
        "http://[::127.0.0.1]/secret",
        "http://[::ffff:127.0.0.1]/secret",
    ):
        assert veille._url_publique(url) is False, url


def test_c1_le_dns_est_epingle_pendant_la_requete(monkeypatch):
    touche = {"recu": False}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            touche["recu"] = True
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"METADATA_SECRET")

        def log_message(self, *args):
            pass

    serveur = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = serveur.server_address[1]
    threading.Thread(target=serveur.serve_forever, daemon=True).start()

    vrai_getaddrinfo = socket.getaddrinfo
    appels = {"n": 0}

    def rebinding(host, port_arg, family=0, type=0, proto=0, flags=0):
        if host == "rebind.example":
            appels["n"] += 1
            cible = "93.184.216.34" if appels["n"] == 1 else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
                     (cible, port_arg or 80))]
        return vrai_getaddrinfo(host, port_arg, family, type, proto, flags)

    def resoudre(hote):
        try:
            infos = socket.getaddrinfo(hote, None, proto=socket.IPPROTO_TCP)
        except OSError:
            return set()
        return {str(info[4][0]).split("%", 1)[0] for info in infos}

    monkeypatch.setattr(socket, "getaddrinfo", rebinding)
    monkeypatch.setattr(veille, "_resoudre_adresses", resoudre)
    session = requests.Session()
    session.trust_env = False
    try:
        try:
            reponse = veille._get_publique(
                session, f"http://rebind.example:{port}/secret", timeout=0.5)
        except (veille.AdresseRefusee, requests.RequestException):
            pass
        else:
            reponse.close()
            pytest.fail("la requete a suivi le rebinding vers la boucle locale")
        assert touche["recu"] is False
        assert appels["n"] == 1, "le nom ne doit etre resolu qu'une fois"
    finally:
        serveur.shutdown()
        serveur.server_close()


# --- M-2 : VulnCheck ne retombe pas en HTTP sur une redirection -----------------

def test_m2_collect_vulncheck_refuse_une_redirection_https_vers_http(monkeypatch):
    monkeypatch.setattr(veille, "_secret", lambda nom: (
        "vc_" + "a" * 32 if nom == "VULNCHECK_API_KEY" else ""))

    class Reponse:
        status_code = 302
        headers = {"Location": "http://clair.attacker.example/kev.zip"}

        def close(self):
            pass

    class Session:
        def __init__(self):
            self.urls = []

        def get(self, url, **options):
            self.urls.append(url)
            return Reponse()

    session = Session()
    articles, erreur = veille.collect_vulncheck_kev(session, datetime.now(timezone.utc))

    assert articles == [] and erreur is not None
    assert session.urls == [veille.VULNCHECK_URL]


# --- M-3 : derriere un proxy, un nom non resolvable localement reste joignable ---

def test_m3_proxy_entreprise_sans_dns_externe_local(monkeypatch):
    for cle in ("NO_PROXY", "no_proxy", "HTTP_PROXY", "http_proxy",
                "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(cle, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.interne.local:3128")
    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: set())

    class Reponse:
        status_code = 200
        headers: dict[str, str] = {}

        def close(self):
            pass

    class SessionProxy:
        proxies: dict[str, str] = {}
        trust_env = True

        def __init__(self):
            self.urls = []

        def get(self, url, **kw):
            self.urls.append(url)
            return Reponse()

    session = SessionProxy()
    reponse = veille._get_publique(session, "https://www.cert.ssi.gouv.fr/feed/")
    assert reponse.status_code == 200
    assert len(session.urls) == 1
    with pytest.raises(veille.AdresseRefusee):
        veille._get_publique(session, "http://169.254.169.254/latest/meta-data/")
    with pytest.raises(veille.AdresseRefusee):
        veille._get_publique(session, "https://localhost/admin")


# --- M-4 : le fsync du dossier apres os.replace ne nie pas le succes ------------

def test_m4_fsync_dossier_einval_ne_casse_pas_ecriture_deja_remplacee(tmp_path, monkeypatch):
    cible = tmp_path / "seen.json"
    vrai_open, vrai_fsync, vrai_close = os.open, os.fsync, os.close
    sentinelle = 987654321

    def faux_open(chemin, drapeaux, *args, **kwargs):
        if str(chemin) == str(tmp_path):
            return sentinelle
        return vrai_open(chemin, drapeaux, *args, **kwargs)

    def faux_fsync(fd):
        if fd == sentinelle:
            raise OSError(errno.EINVAL, "fsync de dossier refuse")
        return vrai_fsync(fd)

    def faux_close(fd):
        if fd == sentinelle:
            return None
        return vrai_close(fd)

    class OsPosix:
        name = "posix"
        open = staticmethod(faux_open)
        fsync = staticmethod(faux_fsync)
        close = staticmethod(faux_close)

        def __getattr__(self, nom):
            return getattr(os, nom)

    monkeypatch.setattr(veille, "os", OsPosix())

    assert veille._write_json_atomic(cible, ["https://example.test/1"]) is True
    assert cible.read_text(encoding="utf-8") == '["https://example.test/1"]'


# --- m-2 : le verrou d'etat ne suit pas un lien symbolique ----------------------

@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="O_NOFOLLOW absent")
def test_m2_verrou_etat_ne_suit_pas_un_lien_symbolique(tmp_path):
    cible = tmp_path / "cible_vide.txt"
    cible.write_bytes(b"")
    lien = tmp_path / ".moteur.verrou"
    lien.symlink_to(cible)

    with veille.verrou_etat(str(lien)):
        pass

    assert cible.read_bytes() == b""
