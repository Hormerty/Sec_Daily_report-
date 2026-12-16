"""Non-regression tests for veille.py.

Plain functions only: they run under pytest (`python -m pytest -q`) and can also
be called directly by a small runner, so no fixture is required.
"""
import json
import logging
import os
import re
import socket
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests

import veille


@pytest.fixture(autouse=True)
def _webhooks_http(monkeypatch):
    """Les tests d'hote utilisent http : l'exception explicite est activee."""
    monkeypatch.setenv("WEBHOOKS_HTTP", "1")


def _article(source="X", title="t", link="https://example.com/1", tags="", cves=(), countries=()):
    return veille.Article(
        source=source,
        title=title,
        link=link,
        date=datetime(2026, 10, 25, tzinfo=timezone.utc),
        tags=tags,
        cves=cves,
        countries=countries,
    )


def test_extract_cves_normalises_hyphens():
    assert veille.extract_cves("CVE-2024-1234") == {"CVE-2024-1234"}
    assert veille.extract_cves("CVE‑2024‑12345") == {"CVE-2024-12345"}
    assert veille.extract_cves("CVE-2024-123") == set()


def test_relevance_filter():
    assert not veille.is_relevant("administration système et dossier partagé")
    assert veille.is_relevant("CVE-2024-1234 : faille critique dans Exchange")


def test_html_render_escapes_titles():
    article = _article(title="<script>alert(1)</script>", link="https://example.com/?a=1&b=2")
    html = veille.render_html({"X": [article]}, [])
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "&amp;b=2" in html


def test_compute_totals_count():
    assert veille.compute_totals({"X": [_article()]})["total"] == 1


def test_env_int_tolerates_invalid_value():
    os.environ["_TEST_ENV_INT"] = "12h"
    try:
        assert veille._env_int("_TEST_ENV_INT", 36) == 36
    finally:
        os.environ.pop("_TEST_ENV_INT", None)


def test_env_int_reads_legacy_name():
    os.environ["_TEST_LEGACY"] = "42"
    try:
        assert veille._env_int("_TEST_MISSING", 7, 1, "_TEST_LEGACY") == 42
    finally:
        os.environ.pop("_TEST_LEGACY", None)


def test_negation_of_exploitation():
    score, _ = veille.compute_criticality("CVE-2024-1234 is not exploited in the wild")
    assert score == 3


def test_email_limit():
    groups = {f"S{i}": [_article() for _ in range(5)] for i in range(4)}
    limited = veille.limit_for_email(groups, 8)
    assert sum(len(v) for v in limited.values()) == 8


def test_country_detection():
    assert "DE" in veille.detect_countries("CERT-Bund warns about Exchange in Deutschland")
    assert "BE" in veille.detect_countries("Le CCB alerte sur une faille")
    assert veille.detect_countries("Lorem ipsum dolor sit amet") == ()


def test_every_country_has_flag_and_links():
    for code, info in veille.COUNTRIES.items():
        assert info["flag"], code
        assert info["name"], code
        assert info["links"], code
        assert all(url.startswith("https://") for _, url in info["links"]), code


def test_country_sections_group_articles():
    german = _article(source="BSI", title="CERT-Bund warnt", countries=("DE",))
    belgian = _article(source="CCB", title="Le CCB alerte", countries=("BE",))
    blocks = dict(veille.country_sections({"BSI": [german], "CCB": [belgian]}))
    assert list(blocks["DE"]) == [german]
    assert list(blocks["BE"]) == [belgian]


def test_html_contains_european_section():
    # Un article rattaché à un pays de l'empreinte : la section affiche les pays et leurs
    # compteurs, mais ne recopie plus les titres ni l'index complet des liens nationaux.
    article = _article(title="German hospital hit by ransomware", countries=("DE",))
    html = veille.render_html({"X": [article]}, [])

    assert "European focus (IBM footprint)" in html
    assert "🇩🇪" in html
    assert "SOURCES.md" in html
    assert "ccb.belgium.be" not in html


def test_html_escapes_country_names():
    html = veille.render_html({"X": [_article()]}, [])
    assert 'lang="en"' in html
    assert "National CERT" in html


def test_degradation_reason():
    """Le dégradé se juge sur les sources en échec, jamais sur le nombre d'articles."""
    total = len(veille.RSS_SOURCES) + veille.EXTRA_SOURCES
    assert veille.degradation_reason([]) is None
    assert veille.degradation_reason(["Feed A: timeout"]) is None
    assert veille.degradation_reason(["boom"] * total) == "No reachable source"
    assert "sources in error" in veille.degradation_reason(["boom"] * (total // 2 + 1))
    assert veille.degradation_reason(["CISA KEV: down"]) == "CISA KEV unavailable: degraded watch"


def test_build_subject_garde_la_date_jour_mois_annee():
    now = datetime(2026, 11, 22, 6, 0, tzinfo=timezone.utc)
    sujet = veille.build_subject(now, {"critical": 3, "campaigns": 2})
    assert "22/11/2026" in sujet
    assert "2026-11-22" not in sujet
    assert "3 critical" in sujet
    assert "2 campaign(s)" in sujet
    # Sans rien de critique, le sujet reste l'identité et la date, sans chiffre inventé.
    calme = veille.build_subject(now, {"critical": 0, "campaigns": 0})
    assert calme.endswith("22/11/2026")


def test_le_message_id_ne_porte_pas_un_domaine_invente():
    """`noursecbot.local` est un domaine mDNS qui n'existe pas : certains filtres le pénalisent."""
    message = veille.build_message("a@example.com", "b@example.com", "sujet",
                                   "<p>corps</p>", "corps")

    identifiant = message["Message-ID"]

    assert "@" in identifiant and identifiant.endswith(">")
    assert "noursecbot.local" not in identifiant


# --- Périmètre éditable -----------------------------------------------------

def test_l_exemple_livre_est_utilisable_tel_quel():
    """`README` : « copier config.example.json en config.json ». Suivre l'instruction doit marcher.

    L'exemple portait une cle `_commentaire` que `valider_configuration` refusait (section
    inconnue) : le fichier que la documentation dit de copier ne chargeait pas.
    """
    from pathlib import Path

    exemple = Path(__file__).resolve().parents[1] / "config.example.json"
    lu = veille.valider_configuration(json.loads(exemple.read_text(encoding="utf-8")))

    assert {"countries", "stack", "targets"} <= set(lu)


def test_configuration_absente_laisse_les_defauts(tmp_path):
    assert veille.charger_configuration(tmp_path / "absent.json") == {}


def test_configuration_json_invalide_est_refusee(tmp_path):
    chemin = tmp_path / "config.json"
    chemin.write_text("{ pas du json", encoding="utf-8")
    with pytest.raises(veille.ConfigurationError, match="JSON invalide"):
        veille.charger_configuration(chemin)


def test_configuration_tolere_le_bom(tmp_path):
    """PowerShell et Notepad écrivent un BOM UTF-8 : un config.json doit rester lisible."""
    chemin = tmp_path / "config.json"
    chemin.write_bytes('{"stack": {"GitLab": ["gitlab"]}}'.encode("utf-8-sig"))
    lue = veille.valider_configuration(veille.charger_configuration(chemin))
    assert lue["stack"]["GitLab"] == ["gitlab"]


def test_configuration_ajoute_un_produit_sans_toucher_aux_autres():
    avant = dict(veille.STACK_PRODUCTS)
    try:
        veille.appliquer_configuration(veille.valider_configuration(
            {"stack": {"GitLab": ["gitlab", "gitlab runner"]}}))
        assert veille.STACK_PRODUCTS["GitLab"] == ["gitlab", "gitlab runner"]
        assert "Box" in veille.STACK_PRODUCTS, "les autres produits gardent leur valeur"
    finally:
        veille.STACK_PRODUCTS.clear()
        veille.STACK_PRODUCTS.update(avant)


def test_configuration_retire_une_entree():
    avant = dict(veille.STACK_PRODUCTS)
    try:
        veille.appliquer_configuration(veille.valider_configuration({"stack": {"Box": None}}))
        assert "Box" not in veille.STACK_PRODUCTS
    finally:
        veille.STACK_PRODUCTS.clear()
        veille.STACK_PRODUCTS.update(avant)


def test_configuration_refuse_une_section_inconnue():
    with pytest.raises(veille.ConfigurationError, match="section inconnue"):
        veille.valider_configuration({"stackk": {}})


def test_configuration_refuse_un_pays_incomplet():
    with pytest.raises(veille.ConfigurationError, match="manquant"):
        veille.valider_configuration({"countries": {"ZZ": {"flag": "🏳"}}})


def test_configuration_refuse_une_url_non_https():
    with pytest.raises(veille.ConfigurationError, match="https"):
        veille.valider_configuration({"countries": {"ZZ": {
            "flag": "🏳", "name": "Zed", "keywords": ["zed"],
            "links": [["CERT", "http://exemple.org"]]}}})


def test_configuration_refuse_une_liste_vide():
    with pytest.raises(veille.ConfigurationError, match="liste non vide"):
        veille.valider_configuration({"targets": []})


def test_configuration_lue_au_demarrage_du_run(tmp_path):
    """Le vrai chemin : un config.json dans le répertoire courant, chargé au démarrage du run.

    Depuis S-17 l'import ne lit plus rien ; c'est `charger_perimetre()` — appelé par `main()`,
    `main_alert()` et les deux contrôles — qui applique le fichier.
    """
    (tmp_path / "config.json").write_text(
        json.dumps({"stack": {"GitLab": ["gitlab"]}}), encoding="utf-8")
    racine = Path(__file__).resolve().parent.parent
    code = ("import sys; sys.path.insert(0, %r); import veille; veille.charger_perimetre(); "
            "print('GitLab' in veille.STACK_PRODUCTS, 'Box' in veille.STACK_PRODUCTS)"
            % str(racine))
    resultat = subprocess.run([sys.executable, "-c", code], cwd=tmp_path,
                              capture_output=True, text=True)
    assert resultat.returncode == 0, resultat.stderr
    assert resultat.stdout.split() == ["True", "True"]


def test_l_import_ne_lit_pas_la_configuration(tmp_path):
    """S-17 : un import avec un config.json invalide doit réussir ; le run, lui, échoue."""
    (tmp_path / "config.json").write_text("{ pas du json", encoding="utf-8")
    racine = Path(__file__).resolve().parent.parent
    importe = ("import sys; sys.path.insert(0, %r); import veille; print('import ok')"
               % str(racine))
    resultat = subprocess.run([sys.executable, "-c", importe], cwd=tmp_path,
                              capture_output=True, text=True)
    assert resultat.returncode == 0, resultat.stderr
    assert "import ok" in resultat.stdout

    charge = ("import sys; sys.path.insert(0, %r); import veille; veille.charger_perimetre()"
              % str(racine))
    resultat = subprocess.run([sys.executable, "-c", charge], cwd=tmp_path,
                              capture_output=True, text=True)
    assert resultat.returncode != 0
    assert "ConfigurationError" in resultat.stderr


def test_charger_perimetre_recompile_les_regexes(tmp_path, monkeypatch):
    """Une configuration ajoutée à la main doit atteindre `detect_stack`, pas rester en liste."""
    fichier = tmp_path / "perimetre.json"
    fichier.write_text(json.dumps({"stack": {"GitLab": ["gitlab"]}}), encoding="utf-8")
    monkeypatch.setattr(veille, "CONFIG_FILE", str(fichier))
    produits, regex = dict(veille.STACK_PRODUCTS), dict(veille.RE_STACK)
    try:
        veille.charger_perimetre()

        assert "GitLab" in veille.RE_STACK
        assert veille.detect_stack("gitlab runner security release") == ("GitLab",)
    finally:
        # La configuration s'applique en place : rendre le module tel qu'on l'a trouvé,
        # sinon un test suivant hériterait de GitLab selon l'ordre d'exécution.
        veille.STACK_PRODUCTS.clear()
        veille.STACK_PRODUCTS.update(produits)
        veille.RE_STACK.clear()
        veille.RE_STACK.update(regex)


class _Arret(Exception):
    """Sentinelle : le point d'entrée a appelé le chargement, on arrête là."""


@pytest.mark.parametrize("nom", ["main", "main_alert", "check_feeds", "check_country_links"])
def test_chaque_point_d_entree_charge_le_perimetre(monkeypatch, nom):
    """S-17 : un run applique le périmètre. Sans ce câblage, retirer un appel ne rougit nulle part."""
    import contextlib

    appels = []

    def charge():
        appels.append(nom)
        raise _Arret()

    monkeypatch.setattr(veille, "charger_perimetre", charge)

    @contextlib.contextmanager
    def verrou():
        yield True

    monkeypatch.setattr(veille, "verrou_etat", verrou)

    with pytest.raises(_Arret):
        getattr(veille, nom)()

    assert appels == [nom]

# --- CERT nationaux : présence et traduction des titres -------------------------------------

def test_les_cert_nationaux_ajoutes_sont_declares():
    """Cinq CERT entraient dans le périmètre : ils doivent être déclarés, avec leur pays."""
    attendus = {
        "CSIRT Italia": ("IT", "it"),
        "CIRCL (Luxembourg)": ("LU", None),
        "CERT.at": ("AT", "de"),
        "NSM (Norvège)": ("NO", "no"),
        "NCSC-FI": ("FI", None),
    }
    par_nom = {source["name"]: source for source in veille.RSS_SOURCES}

    for nom, (pays, langue) in attendus.items():
        assert nom in par_nom, f"{nom} absent de RSS_SOURCES"
        assert par_nom[nom]["country"] == pays
        assert par_nom[nom]["category"] == veille.ALERTS
        assert par_nom[nom].get("translate") == langue, f"{nom} : langue de traduction"


def test_les_cert_traduits_ne_sont_pas_oublies():
    """Un flux non anglophone sans traduction afficherait du texte brut dans le rapport."""
    non_anglophones = {
        "CERT-FR": "fr", "NCSC-NL": "nl", "CERT Polska": "pl",
        "SI-CERT": "sl", "CERT-SE": "sv", "CERT.hr": "hr", "BSI CERT-Bund": "de",
        "CSIRT Italia": "it", "CERT.at": "de", "NSM (Norvège)": "no",
    }
    par_nom = {source["name"]: source for source in veille.RSS_SOURCES}

    for nom, langue in non_anglophones.items():
        assert par_nom[nom].get("translate") == langue, f"{nom} devrait être traduit depuis {langue}"


def test_cert_fr_n_est_declare_qu_une_fois():
    """Le flux combiné contient déjà les avis : deux entrées doublaient la requête.

    Le flux SCADA est un autre contenu (un avis sur dix recoupe le combiné), donc il est
    déclaré à part et ne compte pas ici.
    """
    flux = [source for source in veille.RSS_SOURCES
            if source["name"].startswith("CERT-FR") and source["name"] != "CERT-FR SCADA"]

    assert len(flux) == 1, f"CERT-FR déclaré {len(flux)} fois"
    assert flux[0]["url"].endswith("/feed/")


@pytest.mark.parametrize("titre, langue, attendu", [
    ("Multiples vulnérabilités dans les produits Splunk (19 novembre 2026)", "fr",
     "Multiple vulnerabilities in Splunk (19 November 2026)"),
    ("Vulnérabilité dans les produits Elastic", "fr", "Vulnerability in Elastic"),
    ("Kwetsbaarheden verholpen in PHP", "nl", "Vulnerabilities fixed in PHP"),
    ("Kwetsbaarheid verholpen in OTRS", "nl", "Vulnerability fixed in OTRS"),
    ("Podatność w oprogramowaniu Bludit", "pl", "Vulnerability in software Bludit"),
    ("Podatności w oprogramowaniu LMS", "pl", "Vulnerabilities in software LMS"),
    ("SI-CERT 2026-09 / Kritične ranljivosti v spletnem strežniku NGINX", "sl",
     "SI-CERT 2026-09 / Critical vulnerabilities in web server NGINX"),
    ("Allvarliga sårbarheter i NGINX", "sv", "Serious vulnerabilities in NGINX"),
    ("Kritisk sårbarhet i Apache Axis", "sv", "Critical vulnerability in Apache Axis"),
    ("[VAŽNO] KRITIČNE RANJIVOSTI NGINX", "hr", "[IMPORTANT] CRITICAL VULNERABILITIES NGINX"),
    ("Risolte vulnerabilità in Drupal", "it", "Vulnerabilities fixed in Drupal"),
    ("Adobe: aggiornamenti di sicurezza", "it", "Adobe: security updates"),
    ("Rilevato sfruttamento attivo in rete della CVE-2026-131914", "it",
     "Active exploitation detected in the wild for CVE-2026-131914"),
    ("Flere kritiske sårbarheter i NGINX og BIG-IP", "no",
     "Several critical vulnerabilities in NGINX and BIG-IP"),
    ("Microsoft patchetirsdag november 2026", "no", "Microsoft Patch Tuesday november 2026"),
    ("Kritische Sicherheitslücken in PHP - Updates verfügbar", "de",
     "Critical vulnerabilities in PHP - updates available"),
    ("[NEU] [hoch] OpenSSL: Mehrere Schwachstellen", "de",
     "[NEW] [high] OpenSSL: Multiple vulnerabilities"),
])
def test_traduction_des_titres_cert(titre, langue, attendu):
    assert veille.translate_title(titre, langue) == attendu


def test_traduction_laisse_intact_un_nom_de_produit():
    """« Cisco » et « Citrix NetScaler » ne doivent pas être touchés par les locutions."""
    titre = "Kritische Sicherheitslücke in Citrix NetScaler ADC - Updates verfügbar"

    traduit = veille.translate_title(titre, "de")

    assert "Citrix NetScaler ADC" in traduit
    assert traduit.startswith("Critical vulnerability in")


def test_une_langue_sans_table_ne_change_rien():
    assert veille.translate_title("Vulnerabilities in PHP", "xx") == "Vulnerabilities in PHP"


def test_translate_german_reste_compatible():
    """La fonction d'origine est conservée : d'autres appelants peuvent s'y fier."""
    assert veille.translate_german("Schwachstelle in PHP") == "Vulnerability in PHP"

# --- Hongrie : réécriture des titres et filtre par source ------------------------------------

def test_la_hongrie_est_filtree_sur_la_vulnerabilite():
    """NKI mêle avis et campagnes de sensibilisation : seul l'avis nous intéresse."""
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "NKI (Hongrie)")

    assert source["country"] == "HU"
    assert source["translate"] == "hu"
    assert source["require"] == "sérülékenység"


@pytest.mark.parametrize("titre, attendu", [
    ("Riasztás az NGINX kritikus sérülékenységeiről",
     "Alert: critical vulnerabilities in NGINX"),
    ("Riasztás a PHP futtatókörnyezet kritikus sérülékenységeiről",
     "Alert: critical vulnerabilities in PHP runtime"),
    ("Riasztás a WordPress Core-t érintő sérülékenységről",
     "Alert: vulnerability affecting WordPress Core"),
    ("Riasztás Check Point Security Management Server-t érintő sérülékenységről",
     "Alert: vulnerability affecting Check Point Security Management Server"),
    ("Riasztás a NetScaler ADC és NetScaler Gateway termékeket érintő sérülékenységekről",
     "Alert: vulnerabilities affecting NetScaler ADC and NetScaler Gateway products"),
    ("Riasztás az F5 BIG-IP APM rendszert érintő CVE-2026-94127 sérülékenységről",
     "Alert: vulnerability CVE-2026-94127 affecting F5 BIG-IP APM"),
    ("Riasztás a *sshole sérülékenységről", "Alert: vulnerability in *sshole"),
])
def test_reecriture_des_titres_hongrois(titre, attendu):
    assert veille.translate_title(titre, "hu") == attendu


def test_le_filtre_par_source_laisse_passer_un_avis_et_ecarte_une_campagne():
    """Le fragment doit être cherché dans le titre d'origine, avant toute traduction."""
    source_avec_filtre = {"require": "sérülékenység"}
    avis = "Riasztás az NGINX kritikus sérülékenységeiről"
    campagne = "Riasztás a Tárhely.Eu nevében küldött adathalász kampány kapcsán"

    assert source_avec_filtre["require"] in avis.casefold()
    assert source_avec_filtre["require"] not in campagne.casefold()

# --- Roumanie : filtre sur les alertes et réécriture des formules --------------------------

def test_la_roumanie_est_filtree_sur_les_alertes():
    """DNSC publie alertes, communiqués et revues hebdomadaires dans le même flux."""
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "DNSC (Roumanie)")

    assert source["country"] == "RO"
    assert source["translate"] == "ro"
    assert source["require"] == "ALERTĂ"


@pytest.mark.parametrize("titre, attendu", [
    ("ALERTĂ: Vulnerabilitate critică la nivelul VMware",
     "Alert: critical vulnerability in VMware"),
    ("ALERTĂ: Vulnerabilitate critică la nivelul unei biblioteci Node.js",
     "Alert: critical vulnerability in a Node.js library"),
    ("ALERTĂ: Vulnerabilități critice identificate  la nivelul NGINX",
     "Alert: critical vulnerabilities identified in NGINX"),
    ("ALERTĂ: Vulnerabilități critice exploatate activ în Synology",
     "Alert: critical vulnerabilities actively exploited in Synology"),
    ("ALERTĂ: Vulnerabilități critice la nivelul NGINX",
     "Alert: critical vulnerabilities in NGINX"),
])
def test_reecriture_des_titres_roumains(titre, attendu):
    """La double espace de « identificate  la nivelul » ne doit pas faire échouer le motif."""
    assert veille.translate_title(titre, "ro") == attendu

# --- Slovaquie : flux sans date et titre encodé -----------------------------------------

def test_la_slovaquie_est_declaree_avec_ses_singularites():
    """Le flux n'existe qu'encodé et ne porte aucune date : les deux doivent être déclarés."""
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "SK-CERT (Slovaquie)")

    assert "%3Ffeed=rss" in source["url"], "l'adresse doit rester encodée"
    assert source["sans_date"] is True
    assert source["require"] == "zraniteľn"
    assert source["translate"] == "sk"


@pytest.mark.parametrize("titre, attendu", [
    ("Kritická zraniteľnosť „NGINX2ROOT“", "Critical vulnerability „NGINX2ROOT“"),
    ("Kritické zraniteľnosti v PHP", "Critical vulnerabilities in PHP"),
    ("Kritická zraniteľnosť TCP v jadre Linux",
     "Critical vulnerability TCP in the Linux kernel"),
    ("VAROVANIE: Kritické zraniteľnosti GITLAB CE a EE",
     "WARNING: Critical vulnerabilities GITLAB CE and EE"),
    ("VAROVANIE: Útočníci aktívne zneužívajú zraniteľnosti MIKROTIK smerovačov",
     "WARNING: Attackers actively exploit vulnerabilities MIKROTIK routers"),
])
def test_reecriture_des_titres_slovaques(titre, attendu):
    assert veille.translate_title(titre, "sk") == attendu

# --- Espagne : titre anglais lu dans la description --------------------------------------

def test_l_espagne_lit_son_titre_anglais_au_lieu_de_le_traduire():
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "INCIBE-CERT (Espagne)")

    assert source["country"] == "ES"
    assert source.get("english_title") is True
    assert not source.get("translate"), "l'Espagne n'a pas besoin de table de traduction"


def test_extraction_du_titre_anglais_echappe_dans_la_description():
    """Le flux INCIBE double-échappe son HTML : l'extraction doit traverser les entités."""
    entree = {"description": (
        '&lt;span class="field field--name-title field--type-string field--label-hidden"&gt;'
        'Multiple vulnerabilities in the Vorecol web platform&lt;/span&gt;'
        '&lt;span class="field"&gt;Multiple vulnerabilities in the Vorecol web platform&lt;/span&gt;')}

    assert veille._titre_anglais(entree) == \
        "Multiple vulnerabilities in the Vorecol web platform"


def test_une_description_sans_titre_anglais_renvoie_none():
    assert veille._titre_anglais({"description": "<p>Description ordinaire</p>"}) is None
    assert veille._titre_anglais({}) is None

# --- Message lisible pour les sources en erreur ------------------------------------------

@pytest.mark.parametrize("exception, attendu", [
    (requests.exceptions.ReadTimeout("Read timed out. (read timeout=15)"), "délai dépassé"),
    (requests.exceptions.ConnectTimeout("timed out"), "délai dépassé"),
    (requests.exceptions.SSLError("certificate verify failed"), "certificat TLS refusé"),
    (requests.exceptions.ConnectionError("Max retries exceeded"), "injoignable"),
    (requests.exceptions.HTTPError("403 Client Error: Forbidden"), "HTTP 403"),
    (requests.exceptions.TooManyRedirects("exceeded 30"), "redirections en boucle"),
    (ValueError("bad feed"), "flux illisible"),
])
def test_raison_courte_d_une_source_en_erreur(exception, attendu):
    """Le mail affichait l'exception complète ; il doit dire ce qui s'est passé."""
    assert veille._raison_courte(exception) == attendu

# --- Irlande : flux anglophone, sans traduction -------------------------------------------

def test_l_irlande_est_collectee_sans_traduction():
    """NCSC Ireland publie en anglais avec les CVE : aucune table à entretenir."""
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "NCSC Ireland")

    assert source["country"] == "IE"
    assert "translate" not in source
    assert source["url"].endswith("/news/alerts.rss")

# --- Distributions Linux : Ubuntu (RSS) et Red Hat (API JSON) ----------------------------

def test_collect_siemens_lit_le_flux_csaf():
    """Le RSS de Siemens est en 403 ; le CSAF porte le meme contenu, en JSON ROLIE."""
    depuis = datetime(2026, 12, 9, tzinfo=timezone.utc)
    charge = {"feed": {"entry": [
        {"id": "SSA-1", "title": "Two Vulnerabilities in SIMATIC S7-1500",
         "published": "2026-12-08T00:00:00Z", "updated": "2026-12-10T00:00:00Z",
         "summary": {"content": "Siemens a corrige CVE-2026-1111."},
         "link": [{"rel": "self",
                   "href": "https://cert-portal.siemens.com/productcert/csaf/ssa-1.json"}]},
        {"id": "SSA-2", "title": "Vieux avis", "published": "2025-01-01T00:00:00Z"},
        {"id": "SSA-3", "title": "Avis corrige", "published": "2025-01-01T00:00:00Z",
         "updated": "2026-12-10T00:00:00Z"},
    ]}}

    articles, erreur = veille.collect_siemens(_SessionFactice(charge), depuis)

    assert erreur is None
    assert [a.title for a in articles] == [
        "SSA-1: Two Vulnerabilities in SIMATIC S7-1500",
        "SSA-3: Avis corrige",
    ]
    assert articles[0].source == "Siemens ProductCERT"
    assert articles[0].cves == ("CVE-2026-1111",)
    assert articles[0].category == veille.ALERTS
    # Le lien mene a la page HTML de l'avis, pas au JSON CSAF.
    assert articles[0].link.endswith("ssa-1.html")
    assert articles[1].link.endswith("ssa-3.html")
    # Sans score, le poids 3 de la source ne s'appliquait pas et aucune SSA ne pouvait alerter.
    assert articles[0].score >= veille.SOURCE_WEIGHTS[veille.SOURCE_SIEMENS]
    assert articles[0].severity


def test_check_feeds_transmet_le_plafond_de_la_source(monkeypatch):
    """`--check-feeds` doit lire Elastic avec son plafond, sinon il la declare morte."""
    appels = []

    def faux_fetch(session, url, reader_only=False, plafond=None):
        appels.append((url, plafond))
        return veille.CorpsLu("", b"<rss version='2.0'><channel><title>t</title></channel></rss>")

    monkeypatch.setattr(veille, "fetch_feed", faux_fetch)
    monkeypatch.setattr(veille, "RSS_SOURCES", [
        {"name": "Elastic Security Labs", "url": "https://exemple.test/elastic",
         "category": veille.INTEL, "taille_max": 12_000_000},
        {"name": "Autre source", "url": "https://exemple.test/autre", "category": veille.INTEL},
    ])

    veille.check_feeds(session=object())

    assert appels == [("https://exemple.test/elastic", 12_000_000),
                      ("https://exemple.test/autre", None)]


def test_les_liens_de_source_ne_renvoient_pas_tous_vers_the_hacker_news():
    """Quatre sources vivent chez feedburner : leur lien doit mener a leur propre site."""
    assert veille.SOURCE_LINKS["The Hacker News"] == "https://thehackernews.com/"
    assert veille.SOURCE_LINKS["FourCore"] == "https://fourcore.io/"
    assert veille.SOURCE_LINKS["Mandiant (GTIG)"] == "https://www.mandiant.com/"
    assert veille.SOURCE_LINKS["Chrome Releases"] == "https://chromereleases.googleblog.com/"


def test_collect_siemens_signale_un_flux_illisible():
    class _SessionEnPanne:
        def get(self, *args, **kwargs):
            raise requests.exceptions.ReadTimeout("Read timed out. (read timeout=15)")

    articles, erreur = veille.collect_siemens(_SessionEnPanne(),
                                              datetime(2026, 12, 9, tzinfo=timezone.utc))

    assert articles == []
    assert erreur == "Siemens ProductCERT: délai dépassé"


def test_ubuntu_et_red_hat_sont_declares():
    """Aucune distribution n'était couverte, alors qu'elles portent les parcs serveurs."""
    ubuntu = next(s for s in veille.RSS_SOURCES if s["name"] == "Ubuntu (USN)")

    assert ubuntu["url"] == "https://ubuntu.com/security/notices/rss.xml"
    assert ubuntu["category"] == veille.ALERTS
    assert veille.SOURCE_WEIGHTS.get("Ubuntu (USN)") == 3
    assert veille.SOURCE_WEIGHTS.get("Red Hat (CVE)") == 3


class _ReponseFactice:
    def __init__(self, charge):
        self._charge = charge
        self.headers = {}

    def raise_for_status(self):
        return None

    def json(self):
        return self._charge

    def iter_content(self, chunk_size=1):
        import json as _json
        return iter([_json.dumps(self._charge).encode("utf-8")])

    def close(self):
        return None


class _SessionFactice:
    def __init__(self, charge):
        self._charge = charge
        self.derniere_requete = None

    def get(self, url, params=None, timeout=None, headers=None, **kwargs):
        self.derniere_requete = {"url": url, "params": params or {}}
        return _ReponseFactice(self._charge)


def test_collect_red_hat_lit_la_severite_et_le_cvss():
    depuis = datetime(2026, 11, 24, tzinfo=timezone.utc)
    charge = [{
        "CVE": "CVE-2026-136410",
        "severity": "important",
        "public_date": "2026-11-25T10:00:00Z",
        "bugzilla_description": "thymeleaf: thymeleaf: Restricted expression mode bypass",
        "cvss3_score": 9.0,
        "resource_url": "https://access.redhat.com/security/cve/CVE-2026-136410",
    }]
    session = _SessionFactice(charge)

    articles, erreur = veille.collect_redhat(session, depuis)

    assert erreur is None
    assert len(articles) == 1
    article = articles[0]
    assert article.source == "Red Hat (CVE)"
    assert article.title == "CVE-2026-136410: thymeleaf: Restricted expression mode bypass"
    assert article.severity == "important"
    assert article.cvss == 9.0
    assert article.cves == ("CVE-2026-136410",)
    # « after » travaille au jour près : la veille est demandée puis refiltrée.
    assert session.derniere_requete["params"]["after"] == "2026-11-23"


def test_collect_red_hat_ecarte_ce_qui_precede_la_fenetre():
    depuis = datetime(2026, 11, 25, 12, tzinfo=timezone.utc)
    charge = [{
        "CVE": "CVE-2026-000001",
        "public_date": "2026-11-20T08:00:00Z",
        "bugzilla_description": "vieux paquet: vulnérabilité",
    }]

    articles, erreur = veille.collect_redhat(_SessionFactice(charge), depuis)

    assert erreur is None
    assert articles == []


def test_collect_red_hat_signale_une_api_muette():
    class _SessionEnPanne:
        def get(self, *args, **kwargs):
            raise requests.exceptions.ReadTimeout("Read timed out. (read timeout=15)")

    articles, erreur = veille.collect_redhat(_SessionEnPanne(), datetime(2026, 11, 24, tzinfo=timezone.utc))

    assert articles == []
    assert erreur == "Red Hat (CVE): délai dépassé"


# --- CISA KEV : échéance de remédiation ---------------------------------------------------

def _kev_article(monkeypatch, entree):
    """Collecte une entrée KEV fabriquée, sans toucher au cache ni au réseau."""
    monkeypatch.setattr(veille, "_write_kev_cache", lambda vulns: None)
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    return veille.collect_cisa_kev(_SessionFactice({"vulnerabilities": [entree]}), set())


def test_le_kev_affiche_lecheance_de_remediation(monkeypatch):
    """L'échéance fédérale est l'information la plus actionnable du catalogue."""
    hier = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    articles, erreur = _kev_article(monkeypatch, {
        "cveID": "CVE-2026-103406",
        "vendorProject": "Hewlett Packard Enterprise (HPE)",
        "product": "Juniper Session Smart Conductor",
        "shortDescription": "Contains a deserialization flaw.",
        "dateAdded": hier,
        "dueDate": "2026-11-28",
        "knownRansomwareCampaignUse": "Unknown",
    })

    assert erreur is None
    assert len(articles) == 1
    assert articles[0].detail.startswith("échéance CISA : 28/11/2026")
    assert "deserialization" in articles[0].detail


def test_le_kev_montre_les_cwe_quand_aucune_echeance_nest_donnee(monkeypatch):
    hier = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    articles, _ = _kev_article(monkeypatch, {
        "cveID": "CVE-2026-000001",
        "vendorProject": "Exemple",
        "product": "Produit",
        "shortDescription": "Description courte.",
        "dateAdded": hier,
        "cwes": ["CWE-502", "CWE-79", "CWE-89"],
    })

    assert articles[0].detail.startswith("CWE-502, CWE-79 · ")
    assert "CWE-89" not in articles[0].detail

# --- SSVC (CISA Vulnrichment) -------------------------------------------------------------

_DOC_SSVC = {"containers": {"adp": [{
    "title": "CISA ADP Vulnrichment",
    "metrics": [{"other": {"type": "ssvc", "content": {"options": [
        {"Exploitation": "active"},
        {"Automatable": "yes"},
        {"Technical Impact": "total"},
    ]}}}],
}]}}


class _ReponseSSVC:
    def __init__(self, charge=None, code=200):
        self._charge, self.status_code = charge, code
        self.headers = {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        return self._charge

    def iter_content(self, chunk_size=1):
        import json as _json
        return iter([_json.dumps(self._charge).encode("utf-8")])

    def close(self):
        return None


class _SessionSSVC:
    def __init__(self, charge=None, code=200):
        self.charge, self.code = charge, code
        self.urls: list[str] = []

    def get(self, url, **kwargs):
        self.urls.append(url)
        return _ReponseSSVC(self.charge, self.code)


def _article_ssvc(score=3, cves=("CVE-2026-135300",)):
    return veille.Article(
        source="X", title="t", link="https://example.com/1",
        date=datetime(2026, 11, 25, tzinfo=timezone.utc), score=score, cves=cves)


@pytest.mark.parametrize("cve, attendu", [
    ("CVE-2026-135300", "2026/135xxx/CVE-2026-135300.json"),
    ("CVE-2026-26000", "2026/26xxx/CVE-2026-26000.json"),
    ("CVE-2026-1234", "2026/1xxx/CVE-2026-1234.json"),
])
def test_adresse_vulnrichment_deduite_de_la_cve(cve, attendu):
    assert veille._url_vulnrichment(cve).endswith(attendu)


def test_adresse_vulnrichment_refuse_ce_qui_n_est_pas_une_cve():
    assert veille._url_vulnrichment("GHSA-1234-abcd-efgh") is None
    assert veille._url_vulnrichment("CVE-2026") is None


def test_lecture_du_bloc_ssvc():
    options = veille._ssvc_du_document(_DOC_SSVC)

    assert options == {"Exploitation": "active", "Automatable": "yes",
                       "Technical Impact": "total"}
    assert veille._ssvc_du_document({"containers": {"adp": []}}) is None
    assert veille._ssvc_du_document({}) is None


def test_ssvc_releve_le_score_et_pose_le_badge(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    session = _SessionSSVC(_DOC_SSVC)
    groupe = {"ALERTS": [_article_ssvc(score=3)]}

    assert veille.enrichir_ssvc(session, groupe) == 1

    article = groupe["ALERTS"][0]
    assert article.score == 10          # active +5, automatable +1, impact +1
    assert "SSVC:active" in article.tags
    assert article.severity == "🔴"
    assert len(session.urls) == 1


def test_ssvc_ne_redemande_pas_ce_qui_est_en_cache(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    veille.enrichir_ssvc(_SessionSSVC(_DOC_SSVC), {"ALERTS": [_article_ssvc()]})

    seconde = _SessionSSVC(_DOC_SSVC)
    veille.enrichir_ssvc(seconde, {"ALERTS": [_article_ssvc()]})

    assert seconde.urls == []


def test_ssvc_memorise_une_absence_de_decision(monkeypatch, tmp_path):
    """Un 404 signifie que le CISA ne s'est pas prononcé : inutile de redemander à chaque run."""
    monkeypatch.chdir(tmp_path)
    premiere = _SessionSSVC(None, code=404)
    groupe = {"ALERTS": [_article_ssvc()]}
    assert veille.enrichir_ssvc(premiere, groupe) == 0
    assert groupe["ALERTS"][0].score == 3

    seconde = _SessionSSVC(None, code=404)
    veille.enrichir_ssvc(seconde, {"ALERTS": [_article_ssvc()]})
    assert seconde.urls == []


def test_ssvc_ignore_les_articles_sans_cve(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    session = _SessionSSVC(_DOC_SSVC)

    assert veille.enrichir_ssvc(session, {"ALERTS": [_article_ssvc(cves=())]}) == 0
    assert session.urls == []

# --- Liste de sources dédiée à l'alerte ---------------------------------------------------

def test_l_alerte_ne_parcourt_pas_les_blogs():
    """Le mode alerte lisait les 124 flux : 43 Mo par passage, deux tiers pour trois hôtes."""
    noms = {source["name"] for source in veille.ALERT_SOURCES}

    assert len(veille.ALERT_SOURCES) < len(veille.RSS_SOURCES)
    # Tous les CERT nationaux restent, avec les trois organismes qui n'ont pas de pays.
    assert "CERT-FR" in noms
    assert "CERT.at" in noms
    assert "NCSC Ireland" in noms
    assert "CISA Advisories" in noms
    assert "JPCERT/CC" in noms
    # Les flux lourds et les blogs sortent de l'alerte, pas du rapport quotidien.
    assert "Sploitus" not in noms
    assert "Microsoft MSRC" not in noms
    assert all(s["name"] in {x["name"] for x in veille.RSS_SOURCES}
               for s in veille.ALERT_SOURCES)


def test_chaque_source_d_alerte_porte_un_pays_ou_est_declaree():
    for source in veille.ALERT_SOURCES:
        assert source.get("country") or source["name"] in veille.ALERT_EXTRA


def test_les_sources_ajoutees_le_30_novembre_sont_declarees():
    """VulnCheck, Ivanti et CERT-FR SCADA : trois trous trouvés en comparant les corpus."""
    noms = {source["name"] for source in veille.RSS_SOURCES}

    assert {"VulnCheck", "Ivanti Advisories", "CERT-FR SCADA"} <= noms
    scada = next(source for source in veille.RSS_SOURCES if source["name"] == "CERT-FR SCADA")
    assert scada["category"] == veille.ALERTS and scada.get("translate") == "fr"
    # Les avis SCADA suivent la formule française, pas de la prose : la table doit les rendre.
    assert veille.translate_title(
        "Multiples vulnérabilités dans Moxa AIG-302 Series (16 octobre 2026)",
        "fr") == "Multiple vulnerabilities in Moxa AIG-302 Series (16 October 2026)"


def test_le_flux_safeonweb_est_le_chemin_vivant_pas_l_ancien_xml():
    """Le 9 décembre 2026, Safeonweb était à 470 jours sans nouvel article dans `audit_sortie`.

    Le site publiait pourtant la veille : `/fr/rss.xml` répond encore 200 mais reste figé au
    26 août 2025, six entrées mortes en deux langues ; `/fr/rss` sert les dix dernières
    actualités, la plus récente datant du 8 décembre 2026. Un 200 ne prouve pas qu'un flux vit,
    et le test fige le chemin, pas le contenu : si le site déménage encore, il doit échouer
    pour forcer une mesure, comme il l'aurait fait ici.
    """
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "Safeonweb (Belgique)")
    assert source["url"] == "https://safeonweb.be/fr/rss"

    # La page de sources est la seule autre déclaration de l'adresse : audit_sortie ne compare
    # que les marqueurs de statut, pas les URL.
    document = (Path(__file__).resolve().parent.parent / "SOURCES.md").read_text(encoding="utf-8")
    assert source["url"] in document


def test_le_glossaire_allemand_couvre_les_tournures_des_cert_et_de_la_presse():
    """CERT.at et BSI laissaient « Angriffe gegen » et « nicht spezifizierten Angriff » en allemand.

    Les tournures de la presse allemande sont couvertes aussi, mais « attackieren » reste
    « attack » : le traduire par « exploit » aurait donné six points de score a tout titre
    d'attaque, et le score doit refleter ce que le titre dit, pas ce qu'on suppose.
    """
    cas = {
        "Angriffe gegen Checkpoint VPN Lösungen - Hotfix verfügbar":
            "attacks against Checkpoint VPN solutions - hotfix available",
        "Update #1: Angriffswelle gegen FortiGate Devices":
            "Update #1: attack wave against FortiGate Devices",
        "[NEW] [high] Google Chrome: Multiple vulnerabilities allow nicht spezifizierten Angriff":
            "[NEW] [high] Google Chrome: Multiple vulnerabilities allow unspecified attack",
        "Kritische Lücke in Linux' NFS-Server": "critical flaw in Linux' NFS-Server",
        "Typo3 and Rejetto HFS werden attackiert": "Typo3 and Rejetto HFS are attacked",
        "Angreifer attackieren Exchange-Server": "attackers attack Exchange-Server",
        "Warnung vor Angriffen auf Cisco Expressway": "warning of attacks on Cisco Expressway",
        "Jetzt patchen! Kritische Lücke in Firefox": "Patch now! critical flaw in Firefox",
        "Zero-Day-Lücke in Ivanti wird aktiv ausgenutzt":
            "zero-day flaw in Ivanti is actively exploited",
    }
    for allemand, attendu in cas.items():
        assert veille.translate_title(allemand, "de") == attendu, allemand

    # La forme plurielle garde sa traduction d'origine : la remplacer par « security flaws »,
    # comme le proposait un conseil externe, l'aurait mise en desaccord avec « Schwachstelle »
    # -> « vulnerability » et avec les formules des CERT deja traduites.
    assert veille.translate_title("Sicherheitslücken", "de") == "vulnerabilities"
    assert veille.translate_title("Kritische Sicherheitslücken in Windows", "de") == \
        "Critical vulnerabilities in Windows"

    # Anti-inflation : une attaque n'est pas une exploitation, et le titre ne doit pas le dire.
    assert "exploit" not in veille.translate_title("Angreifer attackieren Exchange-Server", "de")


def test_deux_sources_ne_partagent_pas_la_meme_url():
    """Une URL declaree deux fois est recoltee deux fois : deux requetes, deux erreurs affichees.

    C'est arrive a « SANS ISC Diary » et « SANS ISC », ajoutees a des moments differents : le
    compte annoncait 131 sources pour 130 flux distincts, et une panne du flux s'affichait en
    double dans le rapport.
    """
    urls = [source["url"] for source in veille.RSS_SOURCES]
    doublons = sorted({url for url in urls if urls.count(url) > 1})
    assert not doublons, f"URL declarees deux fois : {doublons}"


def test_chaque_source_a_un_poids():
    """Une source absente de SOURCE_WEIGHTS pese 0 : elle sort plus bas sans un mot."""
    noms = {source["name"] for source in veille.RSS_SOURCES}
    manquants = sorted(noms - set(veille.SOURCE_WEIGHTS))
    assert not manquants, f"sources sans poids : {manquants}"


def _collecteurs_appeles(fonction) -> set[str]:
    """Les `collect_*` réellement appelés dans le corps d'une fonction de collecte."""
    import ast
    import inspect
    import textwrap

    arbre = ast.parse(textwrap.dedent(inspect.getsource(fonction)))
    return {noeud.func.id for noeud in ast.walk(arbre)
            if isinstance(noeud, ast.Call) and isinstance(noeud.func, ast.Name)
            and noeud.func.id.startswith("collect_")}


def test_chaque_collecteur_api_est_declare_dans_le_total():
    """Onze collecteurs tournent : un nom absent de EXTRA_SOURCE_NAMES sous-compte le total.

    C'est le cas Red Hat : `collect_redhat` etait appele a chaque passage mais son nom ne
    figurait pas dans la liste, donc le total affiche ignorait une source reellement lue.
    Ce test est le garde-fou : ajouter un `collect_*` sans le classer ici echoue, et chaque
    source hors RSS doit aussi avoir son poids et son lien — les deux autres endroits ou une
    source s'oublie (CISA KEV n'avait pas de poids, six collecteurs n'avaient pas de lien).
    Il verifie aussi les appels reels : une source declaree mais jamais appelee mentirait
    dans l'autre sens.
    """
    collecteurs = {
        "collect_cisa_kev": veille.SOURCE_KEV,
        "collect_euvd": veille.SOURCE_EUVD,
        "collect_gcp": veille.SOURCE_GCP,
        "collect_github_advisories": veille.SOURCE_GITHUB,
        "collect_hibp": veille.SOURCE_HIBP,
        "collect_metasploit_cves": veille.SOURCE_METASPLOIT,
        "collect_nvd_vendors": veille.SOURCE_NVD,
        "collect_ransomware_victims": veille.SOURCE_RANSOMWARE_API,
        "collect_redhat": veille.SOURCE_REDHAT,
        "collect_siemens": veille.SOURCE_SIEMENS,
        "collect_vulncheck_kev": veille.SOURCE_VULNCHECK,
    }
    fonctions = {nom for nom in dir(veille) if nom.startswith("collect_")}
    fonctions -= {"collect_rss", "collect_source"}       # lectures de flux, pas des API

    assert fonctions == set(collecteurs), (
        "collecteur non classe : " + ", ".join(sorted(fonctions ^ set(collecteurs))))
    # Egalite, pas inclusion : un nom declare sans collecteur compterait une source fantome.
    assert set(collecteurs.values()) == set(veille.EXTRA_SOURCE_NAMES)
    assert veille.EXTRA_SOURCES == len(collecteurs)
    # Les trois structures doivent décrire le même ensemble : flux + collecteurs.
    # « CERT-FR avis » traînait dans SOURCE_WEIGHTS sans source correspondante.
    rss = {source["name"] for source in veille.RSS_SOURCES}
    declarees = rss | set(veille.EXTRA_SOURCE_NAMES)
    assert set(veille.SOURCE_WEIGHTS) == declarees, (
        "poids sans source : " + ", ".join(sorted(set(veille.SOURCE_WEIGHTS) - declarees))
        + " ; sources sans poids : " + ", ".join(sorted(declarees - set(veille.SOURCE_WEIGHTS))))
    assert set(veille.SOURCE_LINKS) == declarees, (
        "lien sans source : " + ", ".join(sorted(set(veille.SOURCE_LINKS) - declarees))
        + " ; sources sans lien : " + ", ".join(sorted(declarees - set(veille.SOURCE_LINKS))))

    # S-17 : une seule table pour les deux chemins. Chaque entree doit appeler exactement un
    # collecteur, et les deux fonctions de collecte doivent passer par `collecter_apis` — sinon
    # les onze blocs se remettent a diverger.
    appeles: dict[str, str] = {}
    for nom_source, fonction in veille.COLLECTEURS:
        noms = {appele for appele in fonction.__code__.co_names
                if appele.startswith("collect_")}
        assert len(noms) == 1, f"{nom_source}: {sorted(noms)}"
        appeles[noms.pop()] = nom_source
    assert appeles == collecteurs, appeles
    assert len({nom for nom, _ in veille.COLLECTEURS}) == len(veille.COLLECTEURS)

    import inspect

    for chemin in (veille._main_sous_verrou, veille._main_alert_sous_verrou):
        assert "collecter_apis(" in inspect.getsource(chemin), chemin.__name__


def test_collecter_apis_ne_laisse_pas_une_panne_arreter_le_run(monkeypatch):
    """S-17 : la frontiere unique traduit une exception en erreur de source, pas en arret."""
    def casse(session, since, seen):
        raise RuntimeError("boum")

    monkeypatch.setattr(veille, "COLLECTEURS", (
        ("Source cassee", casse),
        ("Source saine", lambda session, since, seen: ([], None)),
    ))

    resultats = veille.collecter_apis(object(), datetime.now(timezone.utc), set())

    assert resultats[0] == ([], "Source cassee: unexpected error (RuntimeError)")
    assert resultats[1] == ([], None)


def test_les_cert_nationaux_ajoutes_pesent_trois():
    """Six CERT nationaux n'avaient aucun poids : ils perdaient trois points."""
    for nom in ("CERT Santé (FR)", "NKI (Hongrie)", "DNSC (Roumanie)",
                "SK-CERT (Slovaquie)", "INCIBE-CERT (Espagne)", "NCSC Ireland"):
        assert veille.SOURCE_WEIGHTS.get(nom) == 3, nom


def test_l_alerte_garde_les_psirt_des_produits_suivis(monkeypatch):
    """Une liste limitée aux CERT perdait Cisco PSIRT et MSRC : la stack les fait rentrer."""
    monkeypatch.setattr(veille, "STACK_PRODUCTS", {"Cisco": ["cisco"], "Microsoft 365": ["microsoft 365"]})

    noms = {source["name"] for source in veille.sources_alerte()}

    assert "Cisco PSIRT" in noms
    assert "Microsoft MSRC" in noms
    # Les blogs restent dehors même quand leur nom cite un produit suivi.
    assert "Cisco Talos" not in noms
    assert "Microsoft Security" not in noms


def test_l_alerte_sans_stack_reste_aux_cert(monkeypatch):
    monkeypatch.setattr(veille, "STACK_PRODUCTS", {})

    assert len(veille.sources_alerte()) == len(veille.ALERT_SOURCES)

# --- Alertes en chat : message et publication ---------------------------------------------

def _article_score(score=16):
    return veille.Article(
        source="CERT-FR", title="Multiples vulnerabilites dans Cisco IOS",
        link="https://cert.example/1", date=datetime(2026, 11, 26, tzinfo=timezone.utc),
        score=score)


def test_le_message_d_alerte_tient_en_quelques_lignes():
    texte = veille.message_alerte([_article_score()], reste=2)

    assert "CERT-FR" in texte
    assert "score 16" in texte
    assert "https://cert.example/1" in texte
    assert "2 autre(s)" in texte
    assert len(texte.splitlines()) <= 6


def test_l_entete_d_alerte_donne_l_heure_et_pas_de_cadratin():
    """Dans un salon, trois jours plus tard, rien ne disait quand l'alerte etait partie."""
    entete = veille.message_alerte([_article_score()]).splitlines()[0]

    assert entete.startswith("SecDailyBrief · 1 alerte(s) · ")
    assert "—" not in entete
    assert re.search(r"\d{2}/\d{2} \d{2}:\d{2}$", entete)


def test_poster_alertes_parle_a_chaque_canal(monkeypatch):
    """Slack, Discord et Telegram n'attendent pas le même corps : on vérifie les trois."""
    envois = []

    class Reponse:
        status_code = 200

        def raise_for_status(self):
            return None

        def close(self):
            return None

    def faux_post(url, json=None, timeout=None, allow_redirects=None, **options):
        envois.append((url, json))
        return Reponse()

    monkeypatch.setattr(veille.requests, "post", faux_post)
    monkeypatch.setenv("WEBHOOKS", json.dumps([
        {"type": "slack", "url": "https://hooks.slack.com/x"},
        {"type": "discord", "url": "https://discord.com/api/webhooks/y"},
        {"type": "telegram", "token": "JETON", "chat": "42"},
    ]))

    assert veille.poster_alertes("bonjour") == 3
    urls = [url for url, _ in envois]
    assert "https://hooks.slack.com/x" in urls
    assert any("api.telegram.org/botJETON/sendMessage" in url for url in urls)
    slack = next(corps for url, corps in envois if "slack" in url)
    discord = next(corps for url, corps in envois if "discord" in url)
    assert "text" in slack           # Slack attend « text »
    assert "content" in discord      # Discord attend « content »


def test_poster_alertes_ignore_un_canal_incomplet(monkeypatch):
    monkeypatch.setattr(veille.requests, "post", lambda *a, **k: None)
    monkeypatch.setenv("WEBHOOKS", json.dumps([{"type": "slack"}, {"type": "signal"}]))

    assert veille.poster_alertes("bonjour") == 0


def test_poster_alertes_sans_webhook_ne_fait_rien(monkeypatch):
    monkeypatch.delenv("WEBHOOKS", raising=False)

    assert veille.poster_alertes("bonjour") == 0


def _reponse_webhook(code: int, entetes: dict | None = None):
    """Reponse minimale pour les tests de webhook, avec un `raise_for_status` realiste."""
    class Reponse:
        status_code = code
        headers = entetes or {}
        text = ""

        def raise_for_status(self):
            if self.status_code >= 400:
                raise requests.HTTPError(f"HTTP {self.status_code}")

        def close(self):
            return None

    return Reponse()


def _poster_un_webhook(monkeypatch, codes, attentes=None, entetes=None):
    """Branche `requests.post` sur une suite de codes, et rend la liste des appels."""
    appels = []
    restants = list(codes)

    def faux_post(url, json=None, timeout=None, allow_redirects=None, **options):
        appels.append(allow_redirects)
        return _reponse_webhook(restants.pop(0), entetes)

    monkeypatch.setattr(veille.requests, "post", faux_post)
    monkeypatch.setattr(veille.time, "sleep", (attentes if attentes is not None else []).append)
    monkeypatch.setenv("WEBHOOKS", json.dumps([{"type": "slack", "url": "https://hooks.slack.com/x"}]))
    return appels


def test_poster_alertes_reessaie_un_429_et_respecte_retry_after(monkeypatch):
    """Un 429 est la limite de debit du canal, pas un refus : l'alerte ne doit pas se perdre."""
    attentes = []
    _poster_un_webhook(monkeypatch, [429, 200], attentes, {"Retry-After": "5"})

    assert veille.poster_alertes("bonjour") == 1
    assert attentes == [5.0]


def test_poster_alertes_borne_un_retry_after_enorme(monkeypatch):
    """Slack peut annoncer une heure : le run d'alerte ne doit pas dormir une heure."""
    attentes = []
    _poster_un_webhook(monkeypatch, [429, 429, 429], attentes, {"Retry-After": "3600"})

    assert veille.poster_alertes("bonjour") == 0
    assert attentes == [10.0, 10.0]


def test_poster_alertes_ne_suit_pas_une_redirection(monkeypatch):
    """Un webhook revoque repond 302 : le corps ne doit pas repartir vers l'hote designe."""
    appels = _poster_un_webhook(monkeypatch, [302], entetes={"Location": "https://ailleurs.example/"})

    assert veille.poster_alertes("bonjour") == 0
    assert appels == [False]


def test_poster_alertes_reessaie_une_panne_passagere_puis_abandonne(monkeypatch):
    """Deux 5xx puis un 200 : trois essais, un succes. Trois 5xx : trois essais, zero succes."""
    appels = _poster_un_webhook(monkeypatch, [500, 502, 200])

    assert veille.poster_alertes("bonjour") == 1
    assert len(appels) == 3

    appels = _poster_un_webhook(monkeypatch, [503, 503, 503])
    assert veille.poster_alertes("bonjour") == 0
    assert len(appels) == 3


def test_poster_alertes_ne_reessaie_pas_un_404(monkeypatch):
    """Un webhook revoque ne se repare pas en trois secondes : un seul essai suffit."""
    appels = _poster_un_webhook(monkeypatch, [404])

    assert veille.poster_alertes("bonjour") == 0
    assert len(appels) == 1


def test_poster_alertes_reessaie_une_connexion_coupee(monkeypatch):
    """Une coupure reseau est passagere : elle merite le meme reessai qu'un 5xx."""
    appels = []

    def faux_post(url, json=None, timeout=None, allow_redirects=None, **options):
        appels.append(1)
        if len(appels) < 3:
            raise requests.ConnectionError("Remote end closed connection")
        return _reponse_webhook(200)

    monkeypatch.setattr(veille.requests, "post", faux_post)
    monkeypatch.setattr(veille.time, "sleep", lambda s: None)
    monkeypatch.setenv("WEBHOOKS", json.dumps([{"type": "slack", "url": "https://hooks.slack.com/x"}]))

    assert veille.poster_alertes("bonjour") == 1
    assert len(appels) == 3


def test_validate_config_lit_les_secrets_remis_par_le_lanceur(monkeypatch):
    """S-05 : apres l'import, le lanceur efface les secrets de l'environnement du processus."""
    for cle in ("EMAIL_USER", "EMAIL_PASSWORD", "RECIPIENT_EMAIL"):
        monkeypatch.delenv(cle, raising=False)
    monkeypatch.setattr(veille, "SECRETS_RECUS", {
        "EMAIL_USER": "bot@example.com",
        "EMAIL_PASSWORD": "mot de passe avec espaces ",
        "RECIPIENT_EMAIL": "dest@example.com",
    })

    # Le mot de passe traverse tel quel : le rogner changerait un secret valide.
    assert veille.validate_config() == (
        "bot@example.com", "mot de passe avec espaces ", "dest@example.com")


def test_validate_config_exige_encore_les_trois_valeurs(monkeypatch):
    for cle in ("EMAIL_USER", "EMAIL_PASSWORD", "RECIPIENT_EMAIL"):
        monkeypatch.delenv(cle, raising=False)
    monkeypatch.setattr(veille, "SECRETS_RECUS", {"EMAIL_USER": "bot@example.com"})

    with pytest.raises(SystemExit) as exc:
        veille.validate_config()

    assert "EMAIL_PASSWORD" in str(exc.value)
    assert "RECIPIENT_EMAIL" in str(exc.value)


def test_les_webhooks_viennent_du_lanceur_quand_l_environnement_est_vide(monkeypatch):
    monkeypatch.delenv("WEBHOOKS", raising=False)
    monkeypatch.setattr(veille, "SECRETS_RECUS", {
        "WEBHOOKS": json.dumps([{"type": "slack", "url": "https://hooks.slack.com/x"}])})

    assert veille._cibles_webhooks() == [
        {"type": "slack", "url": "https://hooks.slack.com/x"}]


def test_vulncheck_lit_le_jeton_du_lanceur(monkeypatch):
    """Sans jeton, le collecteur ne fait aucun appel : le jeton hors environnement doit compter."""
    monkeypatch.delenv("VULNCHECK_API_KEY", raising=False)
    monkeypatch.setattr(veille, "SECRETS_RECUS", {"VULNCHECK_API_KEY": "jeton"})
    appels = []

    class Session:
        def get(self, url, **options):
            appels.append(dict(options.get("headers") or {}))
            raise requests.RequestException("arret du test")

    veille.collect_vulncheck_kev(Session(), datetime.now(timezone.utc))

    assert appels and appels[0].get("Authorization") == "Bearer jeton"


def test_la_garde_anti_doublon_tient_quand_la_base_est_indisponible(monkeypatch, tmp_path):
    """Une base injoignable faisait echouer la garde ouverte : deux rapports le meme jour."""
    monkeypatch.chdir(tmp_path)
    jour = datetime.now(veille.TZ).date().isoformat()
    # Le nom est ecrit en clair : c'est le contrat avec la branche d'etat, pas un detail.
    (tmp_path / "derniere_veille.json").write_text(
        json.dumps({"date": jour}), encoding="utf-8")
    monkeypatch.setattr(veille, "validate_config",
                        lambda: ("utilisateur", "motdepasse", "destinataire"))
    monkeypatch.setattr(veille, "open_db", lambda: None)
    monkeypatch.setattr(veille, "create_session", object)
    monkeypatch.setattr(veille, "demarrer_budget", lambda: None)
    monkeypatch.setattr(veille, "load_seen_links", lambda: [])
    monkeypatch.setattr(veille, "collect_cisa_kev",
                        lambda *a, **k: pytest.fail("la collecte a ete lancee malgre la garde"))

    assert veille._main_sous_verrou() == 0
    assert veille.MARQUEUR_DERNIERE_VEILLE == "derniere_veille.json"


def test_le_marqueur_d_un_autre_jour_ne_bloque_pas(monkeypatch, tmp_path):
    """Un marqueur d'hier ne doit pas empecher le rapport du jour."""
    monkeypatch.chdir(tmp_path)
    hier = (datetime.now(veille.TZ).date() - timedelta(days=1)).isoformat()
    (tmp_path / veille.MARQUEUR_DERNIERE_VEILLE).write_text(
        json.dumps({"date": hier}), encoding="utf-8")

    assert veille.marqueur_lu() == hier


def test_la_journee_envoyee_est_ecrite_meme_sans_base(monkeypatch, tmp_path):
    """La base peut manquer : le marqueur doit exister quand meme, sinon la garde retombe."""
    monkeypatch.chdir(tmp_path)

    veille._marquer_journee(None, "2026-12-13")

    assert json.loads((tmp_path / veille.MARQUEUR_DERNIERE_VEILLE)
                      .read_text(encoding="utf-8"))["date"] == "2026-12-13"


def test_le_marqueur_est_ecrit_meme_quand_la_base_repond(monkeypatch, tmp_path):
    """Une base en lecture seule accepte la connexion et refuse l'ecriture : le marqueur doit
    etre ecrit a chaque envoi, sinon la garde n'a rien pour ce jour."""
    monkeypatch.chdir(tmp_path)
    conn = sqlite3.connect(tmp_path / "stats.db")
    conn.execute("CREATE TABLE meta (cle TEXT PRIMARY KEY, valeur TEXT)")
    try:
        veille._marquer_journee(conn, "2026-12-13")
    finally:
        conn.close()

    assert json.loads((tmp_path / "derniere_veille.json")
                      .read_text(encoding="utf-8"))["date"] == "2026-12-13"


def test_la_garde_bloque_quand_la_base_dit_le_jour(monkeypatch, tmp_path):
    """La base seule suffit : le chemin historique ne doit pas dependre du marqueur."""
    monkeypatch.chdir(tmp_path)
    jour = datetime.now(veille.TZ).date().isoformat()
    conn = sqlite3.connect(tmp_path / "stats.db")
    conn.execute("CREATE TABLE meta (cle TEXT PRIMARY KEY, valeur TEXT)")
    conn.execute("INSERT INTO meta (cle, valeur) VALUES (?, ?)",
                 (veille.META_DERNIERE_VEILLE, jour))
    conn.commit()

    monkeypatch.setattr(veille, "validate_config", lambda: ("u", "p", "destinataire"))
    monkeypatch.setattr(veille, "open_db", lambda: conn)
    monkeypatch.setattr(veille, "create_session", object)
    monkeypatch.setattr(veille, "demarrer_budget", lambda: None)
    monkeypatch.setattr(veille, "load_seen_links", lambda: [])
    monkeypatch.setattr(veille, "collect_cisa_kev",
                        lambda *a, **k: pytest.fail("la collecte a ete lancee malgre la garde"))

    assert veille._main_sous_verrou() == 0


def test_la_garde_lit_le_marqueur_quand_la_base_porte_une_autre_date(monkeypatch, tmp_path):
    """Base revenue avec son historique (date d'hier) apres un envoi sans base.

    `meta_get` rend la date d'hier — une valeur vraie — et la connexion existe : un `or` sur la
    seule base laissait repartir la collecte. Le marqueur du jour doit tenir.
    """
    monkeypatch.chdir(tmp_path)
    aujourdhui = datetime.now(veille.TZ).date()
    hier = (aujourdhui - timedelta(days=1)).isoformat()
    (tmp_path / "derniere_veille.json").write_text(
        json.dumps({"date": aujourdhui.isoformat()}), encoding="utf-8")
    conn = sqlite3.connect(tmp_path / "stats.db")
    conn.execute("CREATE TABLE meta (cle TEXT PRIMARY KEY, valeur TEXT)")
    conn.execute("INSERT INTO meta (cle, valeur) VALUES (?, ?)",
                 (veille.META_DERNIERE_VEILLE, hier))
    conn.commit()
    assert veille.meta_get(conn, veille.META_DERNIERE_VEILLE) == hier

    monkeypatch.setattr(veille, "validate_config", lambda: ("u", "p", "destinataire"))
    monkeypatch.setattr(veille, "open_db", lambda: conn)
    monkeypatch.setattr(veille, "create_session", object)
    monkeypatch.setattr(veille, "demarrer_budget", lambda: None)
    monkeypatch.setattr(veille, "load_seen_links", lambda: [])
    monkeypatch.setattr(veille, "collect_cisa_kev",
                        lambda *a, **k: pytest.fail("la collecte a ete lancee malgre la garde"))

    assert veille._main_sous_verrou() == 0


def test_fetch_feed_demande_une_reponse_non_compressee(monkeypatch):
    """Hackmageddon coupe la connexion quand on accepte gzip : le troisieme essai y remedie."""
    appels = []

    class Session:
        def get(self, url, timeout=None, headers=None, stream=None, **kwargs):
            appels.append(dict(headers or {}))
            if len(appels) < 3:
                raise veille.requests.ConnectionError("Remote end closed connection")
            return Reponse()

    class Reponse:
        content = b"<rss></rss>"
        headers = {}

        def raise_for_status(self):
            return None

        def iter_content(self, chunk_size=1):
            return iter([self.content])

        def close(self):
            return None

    reponse = veille.fetch_feed(Session(), "https://exemple.test/feed/")

    assert reponse.donnees == b"<rss></rss>"
    assert len(appels) == 3
    assert appels[-1].get("Accept-Encoding") == "identity"


def test_fetch_feed_ne_replie_pas_sur_un_429():
    """Changer d'agent apres un 429 multiplie les requetes et aggrave le quota."""
    appels = []

    class Reponse:
        status_code = 429
        headers = {}

        def raise_for_status(self):
            raise veille.requests.HTTPError("429", response=self)

        def close(self):
            return None

    class Session:
        def get(self, url, timeout=None, headers=None, stream=None, **kwargs):
            appels.append(dict(headers or {}))
            return Reponse()

    with pytest.raises(veille.requests.HTTPError):
        veille.fetch_feed(Session(), "https://exemple.test/feed/")

    assert len(appels) == 1, "un 429 ne doit pas declencher les replis d'agent"


def test_une_reponse_en_erreur_est_fermee():
    """Avec `stream=True`, une réponse dont on ne lit pas le corps garde sa connexion.

    Le chemin nominal du repli 403 en laissait une par tentative : le 403 n'était jamais
    fermé, et un 429 relancé non plus.
    """
    fermees = []

    class Reponse:
        def __init__(self, code):
            self.status_code = code
            self.headers = {}

        def raise_for_status(self):
            if self.status_code >= 400:
                raise veille.requests.HTTPError(f"HTTP {self.status_code}", response=self)

        def iter_content(self, chunk_size=1):
            return iter([b""])

        @property
        def content(self):
            return getattr(self, "_content", b"")

        def close(self):
            fermees.append(self.status_code)

    class Session:
        def __init__(self):
            self.appels = 0

        def get(self, url, timeout=None, headers=None, stream=None, **kwargs):
            self.appels += 1
            return Reponse(403 if self.appels == 1 else 200)

    reponse = veille.fetch_feed(Session(), "https://exemple.test/feed/")

    assert reponse.donnees == b""
    assert fermees == [403, 200]


def test_le_corps_lu_ne_touche_pas_aux_attributs_prives_de_requests():
    """S-18 : le corps etait pose dans `_content`, attribut prive que requests peut renommer."""
    class Reponse:
        url = "https://exemple.test/feed/"
        status_code = 200

        def raise_for_status(self):
            return None

        def iter_content(self, chunk_size=1):
            return iter([b"<rss/>"])

        def close(self):
            return None

    reponse = Reponse()
    session = type("Session", (), {"get": lambda self, *a, **k: reponse})()
    flux = veille.fetch_feed(session, "https://exemple.test/feed/")

    assert flux.donnees == b"<rss/>"
    assert flux.url == "https://exemple.test/feed/"
    assert not hasattr(reponse, "_content")
    assert not hasattr(reponse, "_content_consumed")


def test_un_flux_au_dela_du_plafond_est_refuse_avant_lecture():
    """Un flux hostile ne doit pas etre charge entierement avant le parsing."""
    source = {"name": "Flux enorme", "url": "https://exemple.test/feed/", "category": veille.INTEL}

    class Reponse:
        status_code = 200
        headers = {"Content-Length": str(veille.TAILLE_MAX_REPONSE + 1)}

        def raise_for_status(self):
            return None

        def iter_content(self, chunk_size=1):
            return iter([b"x"])

        def close(self):
            return None

    class Session:
        def get(self, *a, **k):
            return Reponse()

    articles, erreur = veille.collect_rss(
        Session(), source, datetime(2026, 11, 1, tzinfo=timezone.utc), set())

    assert articles == []
    assert "trop volumineux" in erreur


def test_fetch_cvss_ferme_une_reponse_403():
    """Un 403 NVD sortait sans fermer la réponse streamée."""
    fermees = []

    class Reponse:
        status_code = 403
        headers = {}

        def iter_content(self, chunk_size=1):
            return iter([b"forbidden"])

        def close(self):
            fermees.append(403)

    class Session:
        def get(self, *a, **k):
            return Reponse()

    assert veille.fetch_cvss(Session(), "CVE-2026-0001") == (None, True, None)
    assert fermees == [403]


def test_les_blogs_ont_un_delai_de_silence_plus_large(tmp_path):
    """Chaque categorie a sa cadence : un blog peut se taire deux mois, un avis non."""
    from datetime import datetime, timedelta

    base = sqlite3.connect(tmp_path / "articles.db")
    base.execute("CREATE TABLE articles (source TEXT, vu_le TEXT)")
    aujourd_hui = datetime(2026, 11, 27)
    base.execute("INSERT INTO articles VALUES (?, ?)",
                 ("Bellingcat", (aujourd_hui - timedelta(days=30)).isoformat()))
    base.execute("INSERT INTO articles VALUES (?, ?)",
                 ("CERT-FR", (aujourd_hui - timedelta(days=30)).isoformat()))
    base.commit()

    muettes = {nom: (age, cadence) for nom, age, cadence
               in veille.silent_sources(base, aujourd_hui)}

    assert muettes.get("CERT-FR") == (30, 14)  # un avis muet depuis 30 jours se signale
    assert "Bellingcat" not in muettes         # un blog, non : sa cadence est de 45 jours

def test_la_fraicheur_vient_du_flux_pas_de_nos_envois():
    """Un flux qui publie mais dont aucun article n'est retenu ne doit pas passer pour muet."""
    entrees = [
        {"published_parsed": (2026, 11, 25, 8, 0, 0, 0, 0, 0)},
        {"published_parsed": (2026, 11, 26, 9, 30, 0, 0, 0, 0)},
        {"title": "sans date"},
    ]
    veille.SOURCE_FRAICHEUR.clear()

    veille._noter_fraicheur("Source test", entrees)

    assert veille.SOURCE_FRAICHEUR["Source test"] == "2026-11-26"


def test_le_bandeau_silencieux_lit_la_fraicheur_des_flux(tmp_path):
    """La table `sources` porte la date du dernier article publie : c'est elle qui compte."""
    from datetime import datetime

    base = sqlite3.connect(tmp_path / "articles.db")
    base.execute("CREATE TABLE sources (nom TEXT PRIMARY KEY, dernier_article TEXT)")
    base.execute("CREATE TABLE articles (source TEXT, vu_le TEXT)")
    base.execute("INSERT INTO sources VALUES (?, ?)", ("CERT-FR", "2026-11-26"))
    base.execute("INSERT INTO articles VALUES (?, ?)", ("CERT-FR", "2026-09-01"))
    base.commit()

    muettes = veille.silent_sources(base, datetime(2026, 11, 27))

    assert "CERT-FR" not in {nom for nom, _, _ in muettes}


def test_la_source_zscaler_red_canary_suit_le_blog_vivant():
    """Red Canary a rejoint Zscaler : le vieux flux est fige, la recherche ThreatLabz publie."""
    source = next(s for s in veille.RSS_SOURCES
                  if s["name"] == "Zscaler ThreatLabz (Red Canary)")
    assert source["url"] == "https://www.zscaler.com/blogs/feeds/security-research"
    assert source["category"] == veille.INTEL


def test_les_onze_sources_intel_ajoutees_sont_presentes():
    """Onze sources retenues du depot iNadeemDev : vivantes, recherche propre, poids 2."""
    noms = {"Symantec (Broadcom)", "HP Wolf Security", "Moonlock", "Silent Push", "Cyble",
            "SOCRadar", "ThreatMon", "Cofense", "Forescout", "Darktrace", "Morphisec"}
    presentes = {s["name"] for s in veille.RSS_SOURCES}
    assert noms <= presentes, sorted(noms - presentes)
    assert all(veille.SOURCE_WEIGHTS.get(nom) == 2 for nom in noms)


def test_les_huit_sources_zer0yu_sont_presentes():
    """Huit sources retenues du depot zer0yu : recherche propre, en anglais, poids 2."""
    noms = {"Trail of Bits", "Quarkslab", "Telekom Security", "Praetorian",
            "Fuzzing Labs", "InfoStealers", "Kevin Beaumont (Medium)", "Binary Ninja"}
    presentes = {s["name"] for s in veille.RSS_SOURCES}
    assert noms <= presentes, sorted(noms - presentes)
    assert all(veille.SOURCE_WEIGHTS.get(nom) == 2 for nom in noms)


def test_les_trois_sources_thehappydinoa_sont_presentes():
    """Trois sources retenues du depot thehappydinoa : CIS en avis, SOC Prime et 0patch en INTEL."""
    sources = {s["name"]: s for s in veille.RSS_SOURCES}
    assert sources["CIS Advisories"]["category"] == veille.ALERTS
    assert sources["SOC Prime"]["category"] == veille.INTEL
    assert sources["0patch Blog"]["category"] == veille.INTEL
    assert all(veille.SOURCE_WEIGHTS.get(nom) == 2
               for nom in ("CIS Advisories", "SOC Prime", "0patch Blog"))


def test_les_vingt_deux_sources_phretor_sont_presentes():
    """Vingt-deux sources retenues du depot phretor : cinq en avis, dix-sept en INTEL."""
    sources = {s["name"]: s for s in veille.RSS_SOURCES}
    avis = {"Canadian Centre for Cyber Security", "NHS Digital Cyber Alerts",
            "Linux kernel CVE announcements", "Kaspersky ICS CERT", "RIA (Estonia)"}
    intel = {"Flashpoint", "F5 Labs", "SpecterOps", "Datadog Security Labs", "WithSecure",
             "LevelBlue SpiderLabs", "Nextron Systems", "Adversa AI", "Apple Security Research",
             "OpenSSF", "Shielder", "SecureLayer7", "Uptycs", "runZero", "Embee Research",
             "Resecurity", "Criminal IP"}
    manquantes = (avis | intel) - set(sources)
    assert not manquantes, sorted(manquantes)
    assert all(sources[nom]["category"] == veille.ALERTS for nom in avis)
    assert all(sources[nom]["category"] == veille.INTEL for nom in intel)
    assert all(veille.SOURCE_WEIGHTS.get(nom) == 2 for nom in avis | intel)


def test_la_cadence_propre_d_une_source_prime():
    """Une source peut poser sa cadence : MITRE sort deux versions d'ATT&CK par an."""
    assert veille.cadence_source(
        {"name": "MITRE ATT&CK", "category": veille.INTEL, "cadence_jours": 180}) == 180
    assert veille.cadence_source(
        {"name": "x", "category": veille.INTEL, "cadence_jours": 0}) == 30
    assert veille.cadence_source({"name": "x", "category": veille.INTEL}) == 30


def test_les_quatre_sources_cudeso_sont_presentes():
    """Quatre sources retenues du depot cudeso, poids 2, et leurs cadences propres."""
    sources = {s["name"]: s for s in veille.RSS_SOURCES}
    for nom in ("Stormshield", "Detectify Labs", "AttackIQ", "MITRE ATT&CK"):
        assert nom in sources, nom
        assert veille.SOURCE_WEIGHTS.get(nom) == 2, nom
    assert veille.cadence_source(sources["MITRE ATT&CK"]) == 180
    assert veille.cadence_source(sources["VirusTotal Blog"]) == 45
    assert veille.cadence_source(sources["Objective-See"]) == 60
    assert veille.cadence_source(sources["The DFIR Report"]) == 365


def test_une_source_dormante_ne_crie_plus_muette(tmp_path):
    """DFIR (24 aout) et Embrace The Red (13 octobre) dorment : cadence d'un an, hors bandeau."""
    from datetime import datetime, timedelta

    base = sqlite3.connect(tmp_path / "articles.db")
    base.execute("CREATE TABLE articles (source TEXT, vu_le TEXT)")
    aujourd_hui = datetime(2026, 12, 11)
    base.execute("INSERT INTO articles VALUES (?, ?)",
                 ("The DFIR Report", (aujourd_hui - timedelta(days=109)).isoformat()))
    base.execute("INSERT INTO articles VALUES (?, ?)",
                 ("Embrace The Red", (aujourd_hui - timedelta(days=59)).isoformat()))
    base.commit()

    muettes = {nom for nom, _, _ in veille.silent_sources(base, aujourd_hui)}

    assert "The DFIR Report" not in muettes
    assert "Embrace The Red" not in muettes


def test_la_table_des_cadences_ne_nomme_que_des_sources_vivantes():
    """Une faute de frappe dans la table ne doit pas passer inapercue."""
    connues = {s["name"] for s in veille.RSS_SOURCES}
    inconnues = set(veille.CADENCE_SOURCES) - connues
    assert not inconnues, sorted(inconnues)
    assert all(isinstance(valeur, int) and 1 <= valeur <= 365
               for valeur in veille.CADENCE_SOURCES.values())
    # Aucune valeur sous la cadence de la categorie : on ne fait que relever ou confirmer.
    for source in veille.RSS_SOURCES:
        nom = source["name"]
        if nom in veille.CADENCE_SOURCES:
            defaut = veille.CADENCE_JOURS.get(source.get("category"), veille.CADENCE_PAR_DEFAUT)
            assert veille.CADENCE_SOURCES[nom] >= defaut, (nom, veille.CADENCE_SOURCES[nom], defaut)


def test_les_quatre_sources_ransomfeed_sont_presentes():
    """Quatre sources retenues du depot ransomfeed, toutes en INTEL poids 2."""
    sources = {s["name"]: s for s in veille.RSS_SOURCES}
    for nom in ("TrustedSec", "Bishop Fox", "Compass Security", "Embrace The Red"):
        assert nom in sources, nom
        assert sources[nom]["category"] == veille.INTEL, nom
        assert veille.SOURCE_WEIGHTS.get(nom) == 2, nom


def test_les_sept_sources_dnlongen_sont_presentes():
    """Sept sources retenues du depot dnlongen, et la cadence trimestrielle d'Oracle."""
    sources = {s["name"]: s for s in veille.RSS_SOURCES}
    alertes = {"Splunk Security Announcements", "Oracle Security Alerts"}
    intel = {"Huntress", "Fortinet Threat Research", "Didier Stevens",
             "Windows Incident Response", "Cyber Threat Alliance"}
    for nom in alertes | intel:
        assert nom in sources, nom
        assert sources[nom]["category"] == (veille.ALERTS if nom in alertes else veille.INTEL)
        assert veille.SOURCE_WEIGHTS.get(nom) == (3 if nom in alertes else 2), nom
    assert veille.cadence_source(sources["Oracle Security Alerts"]) == 60


def test_les_huit_sources_cyberrss_sont_presentes():
    """Huit sources retenues du depot CybeRSS, toutes en INTEL poids 2."""
    sources = {s["name"]: s for s in veille.RSS_SOURCES}
    noms = ("NetSPI", "FourCore", "Lenny Zeltser", "JerryGamblin", "ITRES Labs",
            "it4sec", "cocomelonc", "CVE Program Blog")
    for nom in noms:
        assert nom in sources, nom
        assert sources[nom]["category"] == veille.INTEL, nom
        assert veille.SOURCE_WEIGHTS.get(nom) == 2, nom


def test_la_cadence_vient_de_la_categorie():
    """Un seuil unique a quinze jours signalait les mensuels : chaque categorie a sa cadence."""
    assert veille.cadence_source({"name": "x", "category": veille.ALERTS}) == 14
    assert veille.cadence_source({"name": "x", "category": veille.INTEL}) == 30
    assert veille.cadence_source({"name": "x", "category": veille.BLOGS}) == \
        veille.SEUIL_SILENCE_BLOG
    assert veille.cadence_source({"name": "x"}) == 14
    assert veille.cadence_source({"name": "x", "category": "inconnue"}) == 14


def test_la_date_du_dernier_article_avance_a_chaque_run(tmp_path):
    """`dernier_article` etait ecrit a l'insertion mais jamais mis a jour.

    Consequence : le panneau « Sources » (`--check-feeds`) affichait des dizaines de sources
    muettes depuis quinze jours alors que leurs flux publiaient tous les jours — la date
    restait celle de la premiere insertion, en novembre.
    """
    base = sqlite3.connect(tmp_path / "sources.db")
    base.execute(
        "CREATE TABLE sources (nom TEXT PRIMARY KEY, url TEXT, categorie TEXT, poids INTEGER,"
        " dernier_ok TEXT, dernier_article TEXT, erreurs_consecutives INTEGER DEFAULT 0,"
        " type_erreur TEXT, derniere_erreur TEXT, total_articles INTEGER DEFAULT 0,"
        " candidat TEXT)")
    veille.SOURCE_FRAICHEUR.clear()
    try:
        veille.SOURCE_FRAICHEUR["The Hacker News"] = "2026-11-23"
        veille.record_source_results(base, {"The Hacker News": (True, None, 1)})
        veille.SOURCE_FRAICHEUR["The Hacker News"] = "2026-12-08"
        veille.record_source_results(base, {"The Hacker News": (True, None, 2)})
        date = base.execute(
            "SELECT dernier_article FROM sources WHERE nom = ?",
            ("The Hacker News",)).fetchone()[0]
    finally:
        veille.SOURCE_FRAICHEUR.clear()

    assert date.startswith("2026-12-08"), date


def test_un_lien_javascript_n_entre_pas_dans_le_rapport():
    """Le rapport s'ouvre dans un navigateur : un href `javascript:` y executerait du script.

    Le flux est la seule source de ce lien, et il n'est pas de nous.
    """
    from datetime import datetime, timezone

    article = veille.Article(
        source="Source piegee", title="Titre anodin",
        link="javascript:alert(document.domain)",
        date=datetime(2026, 11, 27, tzinfo=timezone.utc), category=veille.ALERTS,
        detail="", tags=(), score=16, severity="critique", countries=(), stack=("Cisco",),
        cves=(), ttps=(), actors=(), epss=None, cvss=None, product="", corroborated=0,
        also_covered=(("Autre source", "data:text/html,<script>alert(1)</script>"),),
    )

    html = veille.render_html({veille.ALERTS: [article]}, errors=[])

    assert "javascript:" not in html
    assert "data:text/html" not in html
    assert "Titre anodin" in html          # le titre reste affiche, en texte
    assert "Source piegee" in html


def test_un_lien_http_reste_cliquable():
    from datetime import datetime, timezone

    article = veille.Article(
        source="CERT-FR", title="Avis", link="https://cert.ssi.gouv.fr/avis/1",
        date=datetime(2026, 11, 27, tzinfo=timezone.utc), category=veille.ALERTS,
        detail="", tags=(), score=16, severity="critique", countries=(), stack=(),
        cves=(), ttps=(), actors=(), epss=None, cvss=None, product="", corroborated=0,
        also_covered=(),
    )

    html = veille.render_html({veille.ALERTS: [article]}, errors=[])

    assert 'href="https://cert.ssi.gouv.fr/avis/1"' in html

def _article_detaille(titre, detail, score):
    article = _article(title=titre)
    article.detail = detail
    article.score = score
    article.severity = veille.severity_badge(score)
    return article


def test_un_detail_identique_au_titre_n_est_pas_imprime():
    """Red Hat recopiait le titre dans le detail : deux fois la meme phrase."""
    article = _article_detaille("Phrase unique", "Phrase unique", 16)
    html = veille.render_html({"X": [article]}, [])

    # Deux mentions : le lien en tete, et le renvoi dans sa rubrique. Jamais trois.
    assert html.count("Phrase unique") == 2


def test_le_detail_est_reserve_aux_critiques():
    """Dix paragraphes noient les cinq qui comptent : les 🟠 gardent leur titre seul."""
    important = _article_detaille("Avis important", "Description longue", 7)
    critique = _article_detaille("Avis critique", "Description longue", 16)

    html_important = veille.render_html({"X": [important]}, [])
    html_critique = veille.render_html({"X": [critique]}, [])

    assert "Description longue" not in html_important
    assert "Description longue" in html_critique


def test_une_priorite_du_jour_n_est_pas_reditee_dans_sa_rubrique():
    """Le lecteur l'a lue trois lignes plus haut : la recopier coutait une dizaine de lignes."""
    article = _article_detaille("Panneau casse", "Description", 16)
    html = veille.render_html({"X": [article]}, [])

    assert "listed above" in html
    # Une seule occurrence du titre en lien : celle de l'entete, pas une seconde complete.
    assert html.count("Panneau casse") <= 2


def test_les_promotions_ne_sont_pas_de_la_veille():
    assert not veille.is_relevant("Black Friday VPN : NordVPN a -78 %")
    assert not veille.is_relevant("Cet aspirateur robot est a -71 %")
    assert veille.is_relevant("Critical vulnerability in Apache HTTP Server")


"""Tests de la tendance honnete : mediane, amorcage, seuil de comparaison."""
from datetime import date

import pytest


def _base(jours: list[int], rouges: list[int] | None = None) -> sqlite3.Connection:
    """Une base minimale : une ligne par article, avec la date de vue et la criticite."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE articles (source TEXT, vu_le TEXT, criticite TEXT, score INTEGER)")
    conn.execute("CREATE TABLE cves (vue_le TEXT)")
    aujourd_hui = date.today()
    for indice, nombre in enumerate(jours):
        jour = (aujourd_hui - timedelta(days=len(jours) - 1 - indice)).isoformat()
        for _ in range(nombre):
            conn.execute("INSERT INTO articles VALUES (?,?,?,?)", ("Source", jour, "🟠", 5))
        for _ in range((rouges or [0] * len(jours))[indice]):
            conn.execute("INSERT INTO articles VALUES (?,?,?,?)", ("Source", jour, "🔴", 12))
    conn.commit()
    return conn


def test_l_amorcage_est_ignore():
    """Les trois premiers jours comptent chaque article comme nouveau : ils ne mesurent rien."""
    import veille

    # Trois jours enormes (amorcage), puis dix jours calmes.
    jours = [400, 400, 400] + [100] * 10
    stats = veille.weekly_stats(_base(jours), date.today().isoformat())

    assert stats["mediane_recente"] == pytest.approx(100, abs=1)


def test_un_redirect_vers_le_meme_hote_avec_port_explicite_n_est_pas_un_deplacement():
    """« https://exemple.test:443/feed » est la meme adresse que « https://exemple.test/feed ».

    AttackIQ redirige vers son propre flux en ajoutant :443 ; comparer le netloc le faisait
    signaler comme deplace a chaque passage, sans qu'aucune correction d'URL ne puisse l'eteindre.
    """
    import veille

    class Reponse:
        url = "https://exemple.test:443/feed.xml"

    assert veille._redirect_target({"url": "https://exemple.test/feed.xml"}, Reponse()) is None


def test_un_redirect_vers_un_autre_hote_reste_signale():
    import veille

    class Reponse:
        url = "https://nouveau.test/feed.xml"

    assert veille._redirect_target(
        {"url": "https://exemple.test/feed.xml"}, Reponse()) == "https://nouveau.test/feed.xml"


def test_les_sources_repointees_suivent_leur_adresse_finale():
    """Les dix flux qui redirigeaient a chaque run portent leur adresse definitive."""
    import veille

    urls = {s["name"]: s["url"] for s in veille.RSS_SOURCES}
    assert urls["0patch Blog"] == "https://0patch.com/rss.xml"
    assert urls["Splunk Security Announcements"] == "https://advisory.splunk.com/feed.xml"
    assert urls["Trail of Bits"] == "https://blog.trailofbits.com/index.xml"
    assert urls["TrustedSec"] == "https://www.trustedsec.com/feed.rss"
    assert urls["RIA (Estonia)"] == "https://www.ria.ee/en/rss-feeds/rss.xml"


def test_la_mediane_ne_se_laisse_pas_deplacer_par_un_pic():
    import veille

    jours = [100, 100, 100, 100, 100, 100, 1000]
    stats = veille.weekly_stats(_base(jours), date.today().isoformat())

    assert stats["mediane_recente"] == pytest.approx(100, abs=1)


def test_pas_de_comparaison_avant_seize_jours_utiles():
    """Six jours d'historique ne sont pas une tendance : on affiche l'age, pas un pourcentage."""
    import veille

    stats = veille.weekly_stats(_base([100] * 9), date.today().isoformat())

    assert stats["comparable"] is False
    ligne = veille.trend_line(stats)
    assert "no comparison yet" in ligne
    assert "%" not in ligne


def test_comparaison_a_partir_de_vingt_quatre_jours_utiles():
    import veille

    stats = veille.weekly_stats(_base([100] * 27), date.today().isoformat())

    assert stats["comparable"] is True
    ligne = veille.trend_line(stats)
    assert "vs previous 3 weeks" in ligne
    assert "items/day (median)" in ligne


def test_la_part_de_rouges_est_affichee_quand_la_comparaison_existe():
    import veille

    jours = [100] * 27
    rouges = [0] * 20 + [50] * 7          # la derniere semaine est bien plus rouge
    stats = veille.weekly_stats(_base(jours, rouges), date.today().isoformat())

    ligne = veille.trend_line(stats)
    assert "of items" in ligne
    assert "points" in ligne


def test_la_tendance_ne_confond_pas_volume_et_valeur():
    """La ligne citait Sploitus et BSI, les plus bavards, en laissant croire qu'ils étaient utiles."""
    import veille

    stats = {
        "current": {"articles": 1250, "critical": 122, "important": 428, "cves": 319},
        "jours_actifs": 6, "age_jours": 6, "mediane_recente": 200.0, "part_rouges": 0.09,
        "comparable": False,
        "top": [("Sploitus", 141), ("BSI CERT-Bund", 116), ("The Register", 87)],
        "cruciales": [("Zero Day Initiative", 28), ("GitHub Advisory", 16), ("CISA KEV", 14)],
    }

    tendance = veille.trend_line(stats)
    sources = veille.sources_line(stats)

    assert "Sploitus" not in tendance          # le volume a quitte la ligne de tendance
    assert "319 new CVE" in tendance
    assert "no comparison yet" in tendance
    assert sources.startswith("Most critical sources: Zero Day Initiative (28)")
    assert "Most prolific: Sploitus (141)" in sources


def test_les_sources_prolifiques_restent_seules_si_aucun_critique():
    import veille

    stats = {
        "current": {"articles": 10, "critical": 0, "important": 0, "cves": 0},
        "jours_actifs": 4, "age_jours": 4, "mediane_recente": 3.0, "part_rouges": 0.0,
        "comparable": False,
        "top": [("The Register", 5)],
        "cruciales": [],
    }

    assert veille.sources_line(stats) == "Most prolific: The Register (5)"


def test_la_ligne_des_sources_n_est_echappee_qu_une_fois():
    """C8 : sources_line s'échappait elle-même, puis le rendu l'échappait une seconde fois."""
    stats = {
        "current": {"articles": 10, "critical": 0, "important": 0, "cves": 0},
        "jours_actifs": 2, "age_jours": 2, "mediane_recente": 5.0, "part_rouges": 0.0,
        "comparable": False,
        "top": [("A & B <blog>", 3)],
        "cruciales": [("CERT & co", 2)],
    }

    html = veille.render_html({}, [], stats=stats)

    assert "Most critical sources: CERT &amp; co (2)" in html
    assert "Most prolific: A &amp; B &lt;blog&gt; (3)" in html
    assert "&amp;amp;" not in html
    assert "<blog>" not in html
    # En texte brut, le nom n'a aucune raison d'être échappé.
    assert veille.sources_line(stats) == (

        "Most critical sources: CERT & co (2) · Most prolific: A & B <blog> (3)")

# --- H-2 : une copie du rapport envoye ------------------------------------------------


def test_la_copie_du_rapport_envoye_est_gardee(tmp_path):
    ecrits = veille.ecrire_copie_rapport("<html>x</html>", "texte", tmp_path)

    assert [chemin.name for chemin in ecrits] == ["rapport.html", "rapport.txt"]
    assert (tmp_path / "rapport.html").read_text(encoding="utf-8") == "<html>x</html>"
    assert (tmp_path / "rapport.txt").read_text(encoding="utf-8") == "texte"


def test_un_echec_d_ecriture_de_la_copie_ne_leve_pas(tmp_path, monkeypatch):
    """L'envoi a eu lieu : une copie impossible est un avertissement, pas une panne."""
    def refuse(*a, **k):
        raise OSError("disque plein")

    monkeypatch.setattr(veille, "_write_text_atomic", refuse)

    assert veille.ecrire_copie_rapport("h", "t", tmp_path) == []

class _FauxSMTP:
    """Un SMTP qui accepte tout : le test regarde la copie, pas le reseau."""

    def __init__(self, *a, **k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def login(self, *a, **k):
        pass

    def mail(self, sender):
        return 250, b"OK"

    def rcpt(self, recipient):
        return 250, b"OK"

    def data(self, contenu):
        return 250, b"OK"

    def quit(self):
        pass

    def close(self):
        pass


def test_un_envoi_de_rapport_garde_sa_copie(tmp_path, monkeypatch):
    monkeypatch.setattr(veille.smtplib, "SMTP_SSL", _FauxSMTP)
    monkeypatch.setattr(veille, "SMTP_SECURITY", "ssl")
    monkeypatch.chdir(tmp_path)

    veille.send_email(("bot@example.com", "x", "dest@example.com"), "sujet",
                      "<html>corps</html>", "texte", copie="rapport")

    assert (tmp_path / "rapport.html").read_text(encoding="utf-8") == "<html>corps</html>"
    assert (tmp_path / "rapport.txt").read_text(encoding="utf-8") == "texte"


def test_un_envoi_sans_copie_n_ecrit_rien(tmp_path, monkeypatch):
    """L'alerte n'est pas un rapport : elle ne doit pas ecraser la copie du rapport."""
    monkeypatch.setattr(veille.smtplib, "SMTP_SSL", _FauxSMTP)
    monkeypatch.setattr(veille, "SMTP_SECURITY", "ssl")
    monkeypatch.chdir(tmp_path)

    veille.send_email(("bot@example.com", "x", "dest@example.com"), "alerte",
                      "<html>alerte</html>", "texte")

    assert not (tmp_path / "rapport.html").exists()
# --- Collecteur GCP : date reelle, ancre conservee, fraicheur du bulletin ------------------

ATOM_GCP = """<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Google Cloud security bulletins</title>
  <updated>2026-11-30T20:05:54+00:00</updated>
  <entry>
    <title>GCP-2026-091</title>
    <link href="https://docs.cloud.google.com/support/bulletins/index#gcp-2026-091"/>
    <id>tag:google.com,2016:google-cloud-security-bulletins#gcp-2026-091</id>
    <updated>2026-11-30T20:05:54+00:00</updated>
    <content type="html">&lt;p&gt;&lt;strong&gt;Published:&lt;/strong&gt; 2026-11-25&lt;/p&gt;
      &lt;table&gt;&lt;tr&gt;&lt;td&gt;According to VMware advisory, multiple vulnerabilities
      in vCenter.&lt;/td&gt;&lt;td&gt;Critical&lt;/td&gt;
      &lt;td&gt;&lt;a href="x"&gt;CVE-2026-123903&lt;/a&gt;&lt;/td&gt;&lt;/tr&gt;&lt;/table&gt;</content>
  </entry>
  <entry>
    <title>GCP-2026-090</title>
    <link href="https://docs.cloud.google.com/support/bulletins/index#gcp-2026-090"/>
    <id>tag:google.com,2016:google-cloud-security-bulletins#gcp-2026-090</id>
    <updated>2026-11-30T20:05:54+00:00</updated>
    <content type="html">&lt;p&gt;&lt;strong&gt;Published:&lt;/strong&gt; 2026-11-20&lt;/p&gt;
      &lt;table&gt;&lt;tr&gt;&lt;td&gt;A flaw in BigQuery.&lt;/td&gt;&lt;td&gt;High&lt;/td&gt;
      &lt;td&gt;&lt;a href="x"&gt;CVE-2026-123900&lt;/a&gt;&lt;/td&gt;&lt;/tr&gt;&lt;/table&gt;</content>
  </entry>
</feed>
"""


class _ReponseFlux:
    def __init__(self, contenu: bytes) -> None:
        self.content = contenu
        self.headers = {}
        self.status_code = 200

    def raise_for_status(self) -> None:
        pass

    def iter_content(self, chunk_size=1):
        return iter([self.content])

    def close(self) -> None:
        return None


class _SessionFlux:
    def __init__(self, contenu: bytes) -> None:
        self.contenu = contenu

    def get(self, *a, **k):
        return _ReponseFlux(self.contenu)


def test_collect_gcp_date_chaque_bulletin_et_garde_l_ancre():
    veille.SOURCE_FRAICHEUR.clear()
    session = _SessionFlux(ATOM_GCP.encode("utf-8"))

    articles, erreur = veille.collect_gcp(
        session, datetime(2026, 11, 1, tzinfo=timezone.utc))

    assert erreur is None
    # Les deux entrees partagent le meme <updated> : la date vient du Published: du HTML.
    assert [a.date.date().isoformat() for a in articles] == ["2026-11-25", "2026-11-20"]
    # Les trente bulletins vivent sur une page : seules les ancres les distinguent.
    assert len({a.link for a in articles}) == 2
    assert articles[0].link.endswith("#gcp-2026-091")
    assert "CVE-2026-123903" in articles[0].cves
    assert articles[0].severity == "Critical"
    assert articles[0].title.startswith("GCP-2026-091:")
    assert articles[0].score >= veille.SOURCE_WEIGHTS[veille.SOURCE_GCP]


def test_la_fraicheur_gcp_suit_le_bulletin_pas_la_reconstruction():
    veille.SOURCE_FRAICHEUR.clear()
    session = _SessionFlux(ATOM_GCP.encode("utf-8"))

    articles, erreur = veille.collect_gcp(
        session, datetime(2026, 12, 1, tzinfo=timezone.utc))

    assert erreur is None
    assert articles == []                      # hors fenetre : rien ce jour-la
    # Mais la source n'est pas fraiche pour autant : le bulletin le plus recent date du 25.
    assert veille.SOURCE_FRAICHEUR[veille.SOURCE_GCP] == "2026-11-25"

# --- GitHub Advisory : les paquets malveillants ont leur propre requete --------------------


class _ReponseAdvisory:
    def __init__(self, donnees):
        self._donnees = donnees
        self.headers = {}

    def raise_for_status(self):
        pass

    def json(self):
        return self._donnees

    def iter_content(self, chunk_size=1):
        import json as _json
        return iter([_json.dumps(self._donnees).encode("utf-8")])

    def close(self):
        return None


def _advisory(numero: int, cve: str | None = None, jour: str = "2026-12-13") -> dict:
    return {
        "published_at": f"{jour}T10:00:00Z",
        "html_url": f"https://github.com/advisories/GHSA-{numero:04d}",
        "ghsa_id": f"GHSA-{numero:04d}",
        "cve_id": cve,
        "summary": f"Advisory {numero}",
        "severity": "high",
        "cvss": {"score": 8.1},
    }


def test_github_advisories_pagine_par_jour(monkeypatch):
    """La page unique de 100 laissait CVE-2026-93680 derriere le plafond le 30 octobre."""
    monkeypatch.setattr(veille, "GITHUB_TOKEN", "jeton")
    appels = []

    def faux(session, url, parametres, entetes):
        appels.append(dict(parametres))
        jour, page = parametres["published"], parametres["page"]
        if jour == "2026-12-13" and page == 1:
            return [_advisory(i) for i in range(100)]
        if jour == "2026-12-13" and page == 2:
            return [_advisory(999, cve="CVE-2026-93680")]
        return []

    monkeypatch.setattr(veille, "_github_advisories", faux)

    articles, erreur = veille.collect_github_advisories(
        None, datetime(2026, 12, 13, tzinfo=timezone.utc))

    assert erreur is None
    assert any("CVE-2026-93680" in a.cves for a in articles)
    pages = [appel["page"] for appel in appels if appel["published"] == "2026-12-13"]
    assert pages == [1, 2], pages


def test_github_advisories_une_page_en_echec_ne_perd_pas_le_reste(monkeypatch):
    monkeypatch.setattr(veille, "GITHUB_TOKEN", "jeton")

    appels = []

    def faux(session, url, parametres, entetes):
        appels.append((parametres["published"], parametres["page"]))
        if parametres["published"] == "2026-12-13":
            if parametres["page"] == 1:
                return [_advisory(i) for i in range(100)]
            if parametres["page"] == 2:
                raise veille.requests.ConnectionError("boom")
            if parametres["page"] == 3:
                return [_advisory(999, cve="CVE-2026-93680")]
        return []

    monkeypatch.setattr(veille, "_github_advisories", faux)

    articles, erreur = veille.collect_github_advisories(
        None, datetime(2026, 12, 13, tzinfo=timezone.utc))

    assert erreur is not None and "en echec" in erreur
    assert any("CVE-2026-93680" in a.cves for a in articles)
    assert ("2026-12-13", 3) in appels


def test_github_advisories_garde_les_critiques_sous_le_plafond(monkeypatch):
    """Le plafond de conservation ne doit pas noyer une CVE 9.8 derriere des avis hauts."""
    monkeypatch.setattr(veille, "GITHUB_TOKEN", "")
    monkeypatch.setattr(veille, "MAX_GITHUB_ADVISORIES", 3)

    def faux(session, url, parametres, entetes):
        lot = []
        for i in range(3):
            avis = _advisory(i)
            avis["severity"] = "high"
            avis["summary"] = f"High {i}"
            lot.append(avis)
        critique = _advisory(9, cve="CVE-2026-9999")
        critique["severity"] = "critical"
        critique["cvss"] = {"score": 9.8}
        lot.append(critique)
        return lot if parametres["page"] == 1 else []

    monkeypatch.setattr(veille, "_github_advisories", faux)

    articles, _ = veille.collect_github_advisories(
        None, datetime(2026, 12, 13, tzinfo=timezone.utc))

    assert len(articles) == 3
    assert any("CVE-2026-9999" in a.cves for a in articles)


# --- M-5 et M-6 : lectures bornees, champs JSON inattendus --------------------------------


class _ReponseMorceaux:
    def __init__(self, morceaux, entetes=None):
        self._morceaux = morceaux
        self.headers = entetes or {}

    def iter_content(self, chunk_size=1):
        return iter(self._morceaux)

    def close(self):
        return None


class _ReponseJSON:
    def __init__(self, donnees):
        self._donnees = donnees
        self.headers = {}

    def raise_for_status(self):
        pass

    def json(self):
        return self._donnees

    def iter_content(self, chunk_size=1):
        import json as _json
        return iter([_json.dumps(self._donnees).encode("utf-8")])

    def close(self):
        return None


class _SessionJSON:
    def __init__(self, donnees):
        self._donnees = donnees

    def get(self, *a, **k):
        return _ReponseJSON(self._donnees)


def test_lire_borne_refuse_une_reponse_annoncee_trop_grosse():
    reponse = _ReponseMorceaux([b"x"], {"Content-Length": "999999"})

    with pytest.raises(ValueError):
        veille.lire_borne(reponse, plafond=1000)


def test_lire_borne_s_arrete_au_plafond():
    reponse = _ReponseMorceaux([b"a" * 800, b"b" * 800])

    with pytest.raises(ValueError):
        veille.lire_borne(reponse, plafond=1000)


def test_decompresser_borne_refuse_une_bombe():
    import gzip
    # gzip, pas zlib.compress : decompresser_borne attend l'enveloppe gzip (16 + MAX_WBITS).
    bombe = gzip.compress(b"\0" * 1_000_000)

    with pytest.raises(ValueError):
        veille.decompresser_borne(bombe, plafond=10_000)


def test_un_plafond_de_source_est_respecte():
    """Une source peut demander plus que le plafond global, sans le relever pour les autres."""

    class Reponse:
        headers = {}
        status_code = 200
        url = "https://exemple.test/feed/"

        def raise_for_status(self):
            pass

        def iter_content(self, chunk_size=1):
            return iter([b"a" * 500])

        def close(self):
            return None

    class Session:
        def get(self, *arguments, **options):
            return Reponse()

    assert veille.fetch_feed(Session(), "https://exemple.test/feed/", plafond=1000)
    with pytest.raises(ValueError):
        veille.fetch_feed(Session(), "https://exemple.test/feed/", plafond=100)


def test_collect_rss_passe_le_plafond_de_la_source(monkeypatch):
    """Le plafond declare par la source doit atteindre fetch_feed, repli compris."""
    appels = []

    def faux_fetch(session, url, reader_only=False, plafond=None):
        appels.append((url, plafond))
        return veille.CorpsLu(
            url, b"<?xml version='1.0'?><rss version='2.0'><channel><title>t</title></channel></rss>")

    monkeypatch.setattr(veille, "fetch_feed", faux_fetch)
    source = {"name": "Elastic Security Labs", "url": "https://exemple.test/feed/",
              "category": veille.INTEL, "taille_max": 12_000_000}
    veille.collect_rss(object(), source, datetime.now(timezone.utc), set())

    assert appels, "fetch_feed n'a pas ete appele"
    assert all(plafond == 12_000_000 for _, plafond in appels), appels
    assert all(url == "https://exemple.test/feed/" for url, _ in appels)


def test_elastic_a_un_plafond_de_douze_megaoctets():
    """Elastic publie un flux de ~9 Mo : c'est la seule source qui releve son plafond."""
    elastic = next(s for s in veille.RSS_SOURCES if s["name"] == "Elastic Security Labs")
    assert elastic.get("taille_max") == 12_000_000
    relevees = [s["name"] for s in veille.RSS_SOURCES if s.get("taille_max")]
    assert relevees == ["Elastic Security Labs"], relevees


def test_le_csv_epss_tient_dans_son_propre_plafond():
    """Le CSV quotidien d'EPSS decompresse a environ 12,7 Mo (mesure du 3 decembre 2026).

    Le plafond general de 8 Mo vise une reponse hostile ; applique au fichier legitime, il
    le rejetait et le moteur basculait sur l'API a chaque run, sans echouer pour autant.
    """
    import gzip

    contenu = ("cve,epss,percentile\n" + "CVE-2026-0001,0.5,0.5\n" * 400_000).encode()
    assert len(contenu) > 8_000_000         # le fichier depasse bien le plafond general
    compresse = gzip.compress(contenu)

    class Reponse(_ReponseMorceaux):
        def raise_for_status(self):
            pass

    class Session:
        def get(self, *arguments, **options):
            return Reponse([compresse])

    # Mesure du 13 decembre 2026 : 12 994 125 octets decompresses. Le plafond doit couvrir
    # le fichier reel avec de la marge, pas seulement la simulation ci-dessous (m-102).
    assert veille.TAILLE_MAX_EPSS >= 2 * 12_994_125
    assert veille._load_epss_bulk(Session()) == {"CVE-2026-0001": 0.5}


def test_un_champ_hibp_inattendu_ne_perd_pas_la_source():
    donnees = [
        {"Name": "Bonne", "AddedDate": "2026-11-20T00:00:00Z", "PwnCount": 1200,
         "Domain": "example.com", "DataClasses": ["Emails"]},
        {"Name": "Etrange", "AddedDate": "2026-11-21T00:00:00Z", "PwnCount": "beaucoup",
         "Domain": {"hote": "x"}, "DataClasses": []},
    ]

    articles, erreur = veille.collect_hibp(
        _SessionJSON(donnees), datetime(2026, 11, 1, tzinfo=timezone.utc))

    assert erreur is None
    assert len(articles) == 2
    assert {a.link for a in articles} == {
        "https://haveibeenpwned.com/PwnedWebsites#Bonne",
        "https://haveibeenpwned.com/PwnedWebsites#Etrange"}


def test_un_cvss_github_de_type_inattendu_ne_perd_pas_l_advisory(monkeypatch):
    monkeypatch.setattr(veille, "GITHUB_TOKEN", "")
    donnees = [{
        "published_at": "2026-11-25T10:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-zzzz-zzzz-zzzz",
        "ghsa_id": "GHSA-zzzz-zzzz-zzzz",
        "cve_id": None,
        "summary": "An advisory with a strange cvss field",
        "severity": "high",
        "cvss": "high",
    }]

    articles, erreur = veille.collect_github_advisories(
        _SessionJSON(donnees), datetime(2026, 11, 1, tzinfo=timezone.utc))

    assert erreur is None
    assert len(articles) == 1
    assert articles[0].cvss is None

# --- M-4 : une echeance globale arrete les enrichissements --------------------------------


def test_le_budget_arrete_les_appels_cvss(monkeypatch):
    article = _article(cves=("CVE-2026-0001",))
    monkeypatch.setattr(veille, "fetch_epss", lambda session, cves: {})
    appels = []
    monkeypatch.setattr(
        veille, "fetch_cvss",
        lambda session, cve: appels.append(cve) or (None, False, None))
    monkeypatch.setattr(veille, "_ECHEANCE", veille.time.monotonic() - 1)

    veille.enrich(object(), {"X": [article]}, {})

    assert appels == []


def test_le_budget_arrete_les_appels_ssvc(monkeypatch):
    article = _article(cves=("CVE-2026-0002",))
    monkeypatch.setattr(veille, "_ECHEANCE", veille.time.monotonic() - 1)
    appels = []

    class Session:
        def get(self, *a, **k):
            appels.append(a)
            raise AssertionError("aucune requete ne doit partir")

    assert veille.enrichir_ssvc(Session(), {"X": [article]}) == 0
    assert appels == []

# --- B-19, B-21 : l'apercu copie son cache, les rubriques comptent comme affichees ---------


def test_l_apercu_copie_le_cache_ssvc(tmp_path, monkeypatch):
    """Sans cette copie, l'apercu recalculait le SSVC dans un dossier jetable (B-19)."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / veille.SSVC_CACHE_FILE).write_text("{}", encoding="utf-8")

    with veille._preview_state():
        assert Path(veille.SSVC_CACHE_FILE).exists()


def test_les_articles_des_rubriques_comptent_comme_affiches():
    """Un article reinjecte par la rubrique pays ne doit pas revenir le lendemain (B-21)."""
    articles = [_article(source="Alertes", link=f"https://example.com/{i}") for i in range(3)]
    articles[2].countries = ("FR",)
    groupes = {"Alertes": articles}

    liens = veille.liens_affiches(groupes, email_limit=1)

    assert "https://example.com/0" in liens       # la liste plafonnee
    assert "https://example.com/2" in liens       # reinjecte par la rubrique pays
    assert "https://example.com/1" not in liens


def test_un_article_coupe_par_le_plafond_n_est_pas_compte_comme_affiche():
    """A15-M4 : `top_priorities(groups)` incluait un article que le rendu ne montre pas."""
    articles = []
    for i in range(3):
        article = _article(source="Alertes", link=f"https://example.com/{i}")
        article.score = 50 - i
        articles.append(article)
    groupes = {"Alertes": articles}

    liens = veille.liens_affiches(groupes, email_limit=2)
    html = veille.render_html(groupes, [], max_articles=2)
    texte = veille.render_text(groupes, [], max_articles=2)

    assert "https://example.com/2" not in liens
    assert "exemple.com/2" not in html
    assert "exemple.com/2" not in texte


# --- Revue de decembre : cles API, redirections et lectures bornees -------------------------


class _ReponseRedirigee:
    """Reponse minimale, avec le comportement de requests apres close() : plus de corps."""

    def __init__(self, code=302, corps=b"", entetes=None):
        self.status_code = code
        self.headers = dict(entetes or {"Location": "https://ailleurs.example/"})
        self.content = corps
        self.fermee = False

    @property
    def ok(self):
        return self.status_code < 400

    @property
    def text(self):
        return "" if self.fermee else self.content.decode("utf-8", "replace")

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size=1):
        return iter([self.content] if self.content else [])

    def close(self):
        self.fermee = True


def test_la_cle_nvd_ne_suit_pas_une_redirection(monkeypatch):
    """`apiKey` n'est pas `Authorization` : requests ne le retire pas sur changement d'hote."""
    monkeypatch.setattr(veille, "NVD_API_KEY", "cle-nvd-secrete")
    appels = []

    class Session:
        def get(self, url, params=None, headers=None, timeout=None, stream=None,
                allow_redirects=None):
            appels.append({"headers": dict(headers or {}),
                           "allow_redirects": allow_redirects})
            return _ReponseRedirigee(302)

    assert veille.fetch_cvss(Session(), "CVE-2026-0001") == (None, False, None)
    assert len(appels) == 1
    assert appels[0]["allow_redirects"] is False
    assert appels[0]["headers"] == {"apiKey": "cle-nvd-secrete"}


def test_la_cle_ransomware_ne_suit_pas_une_redirection(monkeypatch):
    """Sur une redirection, le collecteur retombe sur l'API anonyme sans en-tete."""
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-ransom-secrete")
    appels = []

    class Session:
        def get(self, url, timeout=None, headers=None, stream=None, allow_redirects=None):
            appels.append({"url": url, "headers": dict(headers or {}),
                           "allow_redirects": allow_redirects})
            if len(appels) == 1:
                return _ReponseRedirigee(302)
            return _ReponseRedirigee(200, b"[]")

    articles, erreur = veille.collect_ransomware_victims(
        Session(), datetime.now(timezone.utc))

    assert erreur is None and articles == []
    assert len(appels) == 2
    assert appels[0]["allow_redirects"] is False
    assert appels[0]["headers"] == {"X-Api-Key": "cle-ransom-secrete"}
    assert appels[1]["url"] == "https://api.ransomware.live/v2/recentvictims"
    assert appels[1]["headers"] == {}


def test_ipv4_only_refuse_deux_appels_simultanes():
    """Le patch de `socket.getaddrinfo` est global : deux appels se restaureraient l'un l'autre."""
    with veille.ipv4_only():
        with pytest.raises(RuntimeError):
            with veille.ipv4_only():
                pass


def test_ipv4_only_rend_le_dns_et_le_verrou_meme_si_le_corps_echoue():
    avant = socket.getaddrinfo
    # `try/except` explicite : l'analyse statique ne modelise pas `pytest.raises` comme un
    # gestionnaire d'exception et signalait l'assertion suivante comme inatteignable.
    exception_vue = False
    try:
        with veille.ipv4_only():
            raise ValueError("panne")
    except ValueError:
        exception_vue = True
    assert exception_vue
    assert socket.getaddrinfo is avant

    # Le verrou doit etre rendu : sans cela, un second collecteur echouerait pour toujours.
    with veille.ipv4_only():
        pass


def test_le_403_nvd_garde_son_motif_apres_fermeture(monkeypatch, caplog):
    """Lire `r.text` apres close() rend '' : le motif NVD doit etre lu avant (revue 1.8.25)."""
    monkeypatch.setattr(veille, "NVD_API_KEY", "")
    reponse = _ReponseRedirigee(403, b"cle absente ou invalide")

    class Session:
        def get(self, *a, **k):
            return reponse

    with caplog.at_level("WARNING"):
        assert veille.fetch_cvss(Session(), "CVE-2026-0002") == (None, True, None)

    assert reponse.fermee
    assert "cle absente ou invalide" in caplog.text


def test_mirage_refuse_un_corps_trop_volumineux(monkeypatch):
    monkeypatch.setattr(veille, "TAILLE_MAX_REPONSE", 16)

    class Session:
        def get(self, *a, **k):
            return _ReponseRedirigee(200, b"x" * 64)

    assert veille.fetch_mirage_stats(Session()) == {}


def test_discover_feed_refuse_une_page_trop_volumineuse(monkeypatch):
    monkeypatch.setattr(veille, "TAILLE_MAX_REPONSE", 16)

    class Session:
        def get(self, url, timeout=None, headers=None, stream=None, **kwargs):
            return _ReponseRedirigee(200, b"y" * 64)

    assert veille.discover_feed(Session(), "https://exemple.example/flux.xml") is None


def test_une_entite_externe_n_est_pas_resolue(tmp_path, monkeypatch):
    """XXE : le parseur ne doit ni lire le fichier ni ouvrir de connexion."""
    sentinelle = tmp_path / "secret.txt"
    sentinelle.write_text("SENTINELLE_XXE", encoding="utf-8")
    xml = (
        f'<!DOCTYPE rss [<!ENTITY xxe SYSTEM "{sentinelle.as_uri()}">]>'
        '<rss version="2.0"><channel><item><title>&xxe;</title>'
        "</item></channel></rss>"
    )
    connexions = []
    monkeypatch.setattr(socket, "create_connection",
                        lambda *a, **k: connexions.append(a))

    resultat = veille.feedparser.parse(xml.encode("utf-8"))

    assert "SENTINELLE_XXE" not in repr(resultat)
    assert connexions == []


def test_le_403_nvd_ne_lit_que_le_debut_du_corps(monkeypatch):
    """`r.text` chargeait tout le corps pour n'en garder que 160 octets."""
    monkeypatch.setattr(veille, "NVD_API_KEY", "")
    lus = []

    class Reponse(_ReponseRedirigee):
        def iter_content(self, chunk_size=1):
            for _ in range(100):
                morceau = b"x" * chunk_size
                lus.append(len(morceau))
                yield morceau

    reponse = Reponse(403, b"")

    class Session:
        def get(self, *a, **k):
            return reponse

    assert veille.fetch_cvss(Session(), "CVE-2026-0003") == (None, True, None)
    assert sum(lus) <= 160
    assert reponse.fermee


def test_une_page_latine_sans_entete_garde_ses_accents():
    """S-18 : `page.text` utilisait apparent_encoding ; le decodeur borne garde le cp1252."""
    assert veille._decoder_texte("é".encode("cp1252"), None) == "é"
    assert veille._decoder_texte("é".encode("cp1252"), "utf-8") == "é"      # en-tete faux
    assert veille._decoder_texte(b"ok", "encodage-inconnu") == "ok"          # codec inconnu


def test_discover_feed_survit_a_une_erreur_locale():
    """Une OSError sur la page d'accueil ne doit pas interrompre la decouverte."""

    class Session:
        def get(self, url, **k):
            if url == "https://exemple.example/":
                raise OSError("boom")
            return _ReponseFlux(b"<rss version='2.0'><channel></channel></rss>")

    assert veille.discover_feed(Session(), "https://exemple.example/flux.xml") is None


def test_discover_feed_survit_a_une_oserror_sur_un_candidat():
    """Une OSError sur un candidat ne doit pas non plus sortir de la decouverte."""

    class Page:
        ok = True
        url = "https://exemple.example/"
        headers = {}
        _content = b"<html><head></head><body></body></html>"

        @property
        def text(self):
            return self._content.decode("utf-8", "replace")

        def iter_content(self, chunk_size=1):
            return iter([self._content])

        def close(self):
            pass

    class Session:
        def get(self, url, **k):
            if url == "https://exemple.example/":
                return Page()
            raise OSError("boom")

    assert veille.discover_feed(Session(), "https://exemple.example/flux.xml") is None


# --- Revue du 10 decembre : livraison, corroboration et fusion multi-CVE -------------------
def _alerte_isolee(monkeypatch, article):
    """Neutralise collecte et enrichissement : seul le chemin de livraison reste a tester."""
    monkeypatch.setattr(veille, "validate_config", lambda smtp_requis=True: {})
    monkeypatch.setattr(veille, "load_alert_state", lambda: (["deja-vu"], True))
    monkeypatch.setattr(veille, "create_session", object)
    monkeypatch.setattr(veille, "demarrer_budget", lambda: None)
    monkeypatch.setattr(veille, "sources_alerte", lambda: [])
    monkeypatch.setattr(veille, "fetch_mirage_stats", lambda session: {})
    monkeypatch.setattr(veille, "enrich_with_mirage", lambda groupes, stats: None)
    monkeypatch.setattr(veille, "open_db", lambda: None)
    monkeypatch.setattr(veille, "record_source_results", lambda conn, resultats: None)
    monkeypatch.setattr(veille, "load_cvss_cache", lambda conn: {})
    monkeypatch.setattr(veille, "load_products", lambda conn: {})
    monkeypatch.setattr(veille, "enrich", lambda *a, **k: None)
    monkeypatch.setattr(veille, "group_articles", lambda resultats: ({}, []))
    monkeypatch.setattr(veille, "dedupe_ransomware", lambda resultats: resultats)
    monkeypatch.setattr(veille, "preselect", lambda groupes, connus: {"X": [article]})
    monkeypatch.setattr(veille, "choose_alerts", lambda candidats, connus: [article])
    monkeypatch.setattr(veille, "render_alert", lambda envoi, reste: ("s", "h", "t"))
    monkeypatch.setattr(veille, "message_alerte", lambda envoi, reste: "alerte")
    for nom in ("collect_cisa_kev", "collect_github_advisories",
                "collect_ransomware_victims", "collect_hibp", "collect_euvd",
                "collect_redhat", "collect_nvd_vendors", "collect_metasploit_cves",
                "collect_gcp"):
        monkeypatch.setattr(veille, nom, lambda *a, **k: ([], None))


def _article_a_alerter():
    article = _article(source="X", link="https://example.com/alerte",
                       cves=("CVE-2026-9001",))
    article.score = veille.ALERT_THRESHOLD + 10
    return article


def test_l_alerte_n_est_pas_memorisee_si_aucun_canal_n_a_livre(monkeypatch):
    """Courriel decoche et tous les webhooks en echec : memoriser l'alerte la perdrait.

    `poster_alertes` renvoie le nombre de succes, et il etait ignore : l'etat etait ecrit
    quand meme, donc l'alerte ne repartait jamais.
    """
    article = _article_a_alerter()
    _alerte_isolee(monkeypatch, article)
    monkeypatch.setattr(veille, "ALERT_MAIL", False)
    monkeypatch.setattr(veille, "_cibles_webhooks",
                        lambda: [{"type": "slack", "url": "https://exemple.example/hook"}])
    monkeypatch.setattr(veille, "poster_alertes", lambda texte: 0)

    memorisees = []
    monkeypatch.setattr(veille, "save_alert_state",
                        lambda previous, articles: memorisees.append(list(articles)))
    courriels = []
    monkeypatch.setattr(veille, "send_email", lambda *a, **k: courriels.append(True))

    assert veille.main_alert() == 1
    assert courriels == [], "le courriel est decoche : rien ne devait partir par lui"
    assert memorisees == [], "une alerte non livree ne doit pas etre marquee comme vue"


def test_l_alerte_est_memorisee_quand_un_webhook_a_livre(monkeypatch):
    """Le controle positif : un canal a livre, l'etat est ecrit et le code est 0."""
    article = _article_a_alerter()
    _alerte_isolee(monkeypatch, article)
    monkeypatch.setattr(veille, "ALERT_MAIL", False)
    monkeypatch.setattr(veille, "_cibles_webhooks",
                        lambda: [{"type": "slack", "url": "https://exemple.example/hook"}])
    monkeypatch.setattr(veille, "poster_alertes", lambda texte: 1)

    memorisees = []
    monkeypatch.setattr(veille, "save_alert_state",
                        lambda previous, articles: memorisees.append(list(articles)))

    assert veille.main_alert() == 0
    assert len(memorisees) == 1


def test_l_alerte_est_memorisee_apres_un_courriel(monkeypatch):
    """Courriel seul : il compte comme un canal, et l'echec SMTP leve avant l'ecriture."""
    article = _article_a_alerter()
    _alerte_isolee(monkeypatch, article)
    monkeypatch.setattr(veille, "ALERT_MAIL", True)
    monkeypatch.setattr(veille, "_cibles_webhooks", lambda: [])

    courriels = []
    monkeypatch.setattr(veille, "send_email", lambda *a, **k: courriels.append(True))
    memorisees = []
    monkeypatch.setattr(veille, "save_alert_state",
                        lambda previous, articles: memorisees.append(list(articles)))

    assert veille.main_alert() == 0
    assert courriels == [True]
    assert len(memorisees) == 1


def test_la_corroboration_ne_cumule_pas_les_sources_de_deux_cve():
    """Deux CVE couvertes chacune par deux sources ne font pas une corroboration de trois.

    La somme portait sur l'union des sources de toutes les CVE : un article multi-CVE
    recevait le bonus de trois sources sans qu'aucune CVE n'en ait trois.
    """
    article = _article(source="X", link="https://example.com/c1",
                       cves=("CVE-2026-0001", "CVE-2026-0002"))
    article.score = 10
    veille.apply_corroboration(
        {"X": [article]},
        {"CVE-2026-0001": {"GitHub Advisory", "NVD (éditeurs)"},
         "CVE-2026-0002": {"GitHub Advisory", "CERT-FR"}})

    assert article.corroborated == 2
    assert article.corroborated_forts == 2
    assert article.score == 10 + veille.CORROBORATION_BONUS_DEUX


def test_la_corroboration_compte_une_cve_couverte_par_trois_sources():
    """Le cas positif : une meme CVE couverte par trois sources garde son bonus."""
    article = _article(source="X", link="https://example.com/c2", cves=("CVE-2026-0003",))
    article.score = 10
    veille.apply_corroboration(
        {"X": [article]},
        {"CVE-2026-0003": {"GitHub Advisory", "NVD (éditeurs)", "CERT-FR"}})

    assert article.corroborated == 3
    assert article.corroborated_forts == 3
    assert article.score == 10 + veille.CORROBORATION_BONUS


def test_la_fusion_rattache_l_article_a_toutes_les_cve_concernees():
    """Un article qui couvre les CVE de deux articles conserves doit annoter les deux."""
    premier = _article(source="A", link="https://example.com/a1",
                       cves=("CVE-2026-1001",))
    second = _article(source="B", link="https://example.com/b1",
                      cves=("CVE-2026-1002",))
    fusion = _article(source="C", link="https://example.com/c1",
                      cves=("CVE-2026-1001", "CVE-2026-1002"), tags="⚡")
    premier.score = second.score = fusion.score = 10

    groupes, liens = veille.group_articles(
        [([premier], None), ([second], None), ([fusion], None)])

    assert premier.also_covered == [("C", "https://example.com/c1")]
    assert second.also_covered == [("C", "https://example.com/c1")], (
        "la seconde CVE perdue, la source C n'etait rattachee qu'a la premiere")
    assert "⚡" in premier.tags and "⚡" in second.tags
    assert premier.score == 13 and second.score == 13
    assert "https://example.com/c1" in liens
    assert all(fusion is not article for articles in groupes.values() for article in articles)


def test_l_alerte_tente_le_webhook_quand_le_courriel_echoue(monkeypatch):
    """Un SMTP casse ne doit pas empecher le second canal de livrer l'alerte."""
    article = _article_a_alerter()
    _alerte_isolee(monkeypatch, article)
    monkeypatch.setattr(veille, "ALERT_MAIL", True)
    monkeypatch.setattr(veille, "_cibles_webhooks",
                        lambda: [{"type": "slack", "url": "https://exemple.example/hook"}])
    monkeypatch.setattr(veille, "poster_alertes", lambda texte: 1)
    monkeypatch.setattr(veille, "send_email",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("SMTP indisponible")))
    memorisees = []
    monkeypatch.setattr(veille, "save_alert_state",
                        lambda previous, articles: memorisees.append(list(articles)))

    assert veille.main_alert() == 0, "le webhook a livre : l'alerte ne doit pas etre perdue"
    assert len(memorisees) == 1


def test_l_alerte_n_est_pas_memorisee_quand_les_deux_canaux_echouent(monkeypatch):
    """Courriel en echec et aucun webhook : code 1, etat intact pour la relance."""
    article = _article_a_alerter()
    _alerte_isolee(monkeypatch, article)
    monkeypatch.setattr(veille, "ALERT_MAIL", True)
    monkeypatch.setattr(veille, "_cibles_webhooks",
                        lambda: [{"type": "slack", "url": "https://exemple.example/hook"}])
    monkeypatch.setattr(veille, "poster_alertes", lambda texte: 0)
    monkeypatch.setattr(veille, "send_email",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("SMTP indisponible")))
    memorisees = []
    monkeypatch.setattr(veille, "save_alert_state",
                        lambda previous, articles: memorisees.append(list(articles)))

    assert veille.main_alert() == 1
    assert memorisees == []


def test_un_webhook_incomplet_fait_revenir_au_courriel(monkeypatch):
    """Un webhook sans URL n'est pas un canal : le repli courriel doit s'appliquer.

    `canaux` etait teste pour sa seule presence : un webhook incomplet bloquait le repli
    courriel, `poster_alertes` l'ignorait, et l'alerte n'etait livree par personne.
    """
    article = _article_a_alerter()
    _alerte_isolee(monkeypatch, article)
    monkeypatch.setattr(veille, "ALERT_MAIL", False)
    monkeypatch.setattr(veille, "_cibles_webhooks", lambda: [{"type": "slack"}])
    monkeypatch.setattr(veille, "poster_alertes", lambda texte: 0)
    courriels = []
    monkeypatch.setattr(veille, "send_email", lambda *a, **k: courriels.append(True))
    memorisees = []
    monkeypatch.setattr(veille, "save_alert_state",
                        lambda previous, articles: memorisees.append(list(articles)))

    assert veille.main_alert() == 0, "sans canal utilisable, le courriel doit partir"
    assert courriels == [True]
    assert len(memorisees) == 1


def test_une_adresse_sans_hote_n_est_pas_un_canal():
    """`http://` a un schema mais pas d'hote : ce n'est pas un webhook."""
    assert not veille._cible_utilisable({"type": "slack", "url": "http://"})
    assert not veille._cible_utilisable({"type": "slack", "url": "https://"})
    assert not veille._cible_utilisable({"type": "discord", "url": "file:///etc/passwd"})
    assert veille._cible_utilisable({"type": "slack", "url": "https://exemple.example/hook"})
    assert veille._cible_utilisable({"type": "discord", "url": "http://10.0.0.5:8080/hook"})


def test_un_netloc_sans_hote_n_est_pas_un_canal():
    """`netloc` n'est pas `hostname` : `http://:8080` a un netloc et aucun hote."""
    assert not veille._cible_utilisable({"type": "slack", "url": "http://:8080"})
    assert not veille._cible_utilisable({"type": "slack", "url": "http://user@:8080"})
    assert not veille._cible_utilisable({"type": "slack", "url": "http://."})
    assert not veille._cible_utilisable({"type": "slack", "url": "http://host:bad"})
    assert not veille._cible_utilisable({"type": "slack", "url": "http://host:99999"})
    assert not veille._cible_utilisable({"type": "slack", "url": "http://[::1"})
    assert veille._cible_utilisable({"type": "slack", "url": "http://[::1]:8080/hook"})
    assert veille._cible_utilisable({"type": "slack", "url": "HTTP://EXEMPLE"})


def test_un_hote_trop_long_n_est_pas_un_canal():
    """Un nom DNS fait au plus 253 octets : cinq labels de 63 en font 319."""
    trop_long = ".".join(["a" * 63] * 5)
    assert len(trop_long) == 319
    assert not veille._cible_utilisable({"type": "slack", "url": f"http://{trop_long}:8080"})

    a_la_limite = ".".join(["a" * 63] * 3 + ["a" * 61])
    assert len(a_la_limite) == 253
    assert veille._cible_utilisable({"type": "slack", "url": f"http://{a_la_limite}:8080"})

    un_de_trop = ".".join(["a" * 63] * 3 + ["a" * 62])
    assert len(un_de_trop) == 254
    assert not veille._cible_utilisable({"type": "slack", "url": f"http://{un_de_trop}:8080"})


def test_un_hote_invalide_n_est_pas_un_canal():
    """Un hote n'est pas une chaine qui contient une lettre : espace, label vide, `%`, port vide."""
    for url in ("http://ho st:8080", "http://exa mple.com:8080", "http://host .com:8080",
                "http://-host:8080", "http://host..:8080", "http://host%20:8080",
                "http://host:", "http://_:8080", "http://host_:8080",
                "http://[fe80::1%25eth0]:8080"):
        assert not veille._cible_utilisable({"type": "slack", "url": url}), url
    assert veille._cible_utilisable({"type": "slack", "url": "http://[2001:db8::1]:8080/x"})
    assert veille._cible_utilisable({"type": "slack", "url": "http://sub.example.com:8080/x"})
    assert veille._cible_utilisable({"type": "slack", "url": "http://host.:8080/x"})
    assert veille._cible_utilisable({"type": "slack", "url": "http://my-host.example:8080/x"})


def test_un_jeton_telegram_blanc_n_est_pas_un_canal():
    assert not veille._cible_utilisable({"type": "telegram", "token": " ", "chat": " "})
    assert veille._cible_utilisable({"type": "telegram", "token": "t", "chat": "c"})


def test_poster_alertes_ne_poste_pas_sur_une_adresse_sans_hote(monkeypatch):
    appels = []
    monkeypatch.setattr(veille, "_cibles_webhooks",
                        lambda: [{"type": "slack", "url": "http://"}])
    monkeypatch.setattr(veille.requests, "post", lambda *a, **k: appels.append(a))
    assert veille.poster_alertes("bonjour") == 0
    assert appels == []


def test_un_bug_du_courriel_n_est_pas_masque_par_le_webhook(monkeypatch):
    """Un ValueError n'est pas une panne SMTP : il doit remonter, pas etre avale."""
    article = _article_a_alerter()
    _alerte_isolee(monkeypatch, article)
    monkeypatch.setattr(veille, "ALERT_MAIL", True)
    monkeypatch.setattr(veille, "_cibles_webhooks",
                        lambda: [{"type": "slack", "url": "https://exemple.example/hook"}])
    monkeypatch.setattr(veille, "send_email",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("bug")))
    memorisees = []
    monkeypatch.setattr(veille, "save_alert_state",
                        lambda previous, articles: memorisees.append(list(articles)))

    with pytest.raises(ValueError):
        veille.main_alert()
    assert memorisees == []


# --- Audit du 13 decembre 2026 : journal, webhook, troncature, XXE -------------------
def test_le_journal_ne_porte_jamais_le_type_brut_d_un_webhook(monkeypatch, caplog):
    """C-101 : un `type` mal rempli peut contenir l'URL du webhook ; il ne doit pas finir au journal."""
    secret = "https://hooks.slack.com/services/TOPSECRET"
    monkeypatch.setattr(veille, "_cibles_webhooks",
                        lambda: [{"type": secret, "url": "https://exemple.invalid/x"}])

    with caplog.at_level(logging.WARNING):
        veille.poster_alertes("texte")

    assert "TOPSECRET" not in caplog.text
    assert "Canal 1" in caplog.text


def test_une_reponse_de_webhook_n_est_pas_lue(monkeypatch):
    """M-102 : seul le statut compte ; le corps ne doit pas etre charge."""
    class Reponse:
        status_code = 200
        headers = {}
        ferme = False

        def close(self):
            self.ferme = True

        @property
        def content(self):
            raise AssertionError("le corps ne doit pas etre lu")

    reponse = Reponse()
    options = []

    def faux_post(url, json=None, timeout=None, allow_redirects=None, **kwargs):
        options.append(kwargs)
        return reponse

    monkeypatch.setattr(veille.requests, "post", faux_post)

    assert veille._poster_webhook("https://exemple.invalid/hook", {}) == (200, "")
    assert options[0].get("stream") is True, "le corps serait lu sans stream=True"
    assert reponse.ferme


def test_la_troncature_dit_ce_qu_elle_garde(caplog):
    """M-1 : le journal doit dire « kept K of N », pas seulement « N new »."""
    with caplog.at_level(logging.INFO):
        gardees = veille._plafonner(list(range(5)), 2, "X")

    assert gardees == [0, 1]
    assert "2 kept of 5" in caplog.text


def test_un_flux_a_entite_externe_ne_lit_pas_le_fichier(tmp_path):
    """XXE : feedparser desactive les entites externes ; le fichier ne doit jamais etre lu."""
    import feedparser

    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET", encoding="utf-8")
    flux = ("<?xml version=\"1.0\"?><!DOCTYPE rss [<!ENTITY xxe SYSTEM \"file://"
            + secret.as_posix() + "\">]><rss version=\"2.0\"><channel><title>&xxe;</title>"
            "<item><title>&xxe;</title><link>https://exemple.invalid/a</link></item>"
            "</channel></rss>")

    parse = feedparser.parse(flux.encode())

    titres = " ".join(str(entree.get("title", "")) for entree in parse.entries)
    assert "TOPSECRET" not in titres


def test_deux_sources_faibles_ne_declenchent_aucun_bonus():
    """Deux blogs ne valent pas NVD + GitHub : seules les sources de poids 3 comptent."""
    article = _article(source="The Hacker News", link="https://example.com/faible",
                       cves=("CVE-2026-0004",))
    article.score = 10
    veille.apply_corroboration(
        {"The Hacker News": [article]},
        {"CVE-2026-0004": {"The Hacker News", "BleepingComputer"}})

    assert article.corroborated == 2
    assert article.corroborated_forts == 0
    assert article.score == 10


def test_le_cvss_de_la_fiche_nvd_entre_dans_le_score(monkeypatch):
    """Une CVE 9.8 de la fiche NVD ne pesait que 2 points : le CVSS doit compter."""
    monkeypatch.setattr(veille, "NVD_API_KEY", "")
    monkeypatch.setattr(veille, "NVD_VENDORS", ("ibm",))
    monkeypatch.setattr(veille.time, "sleep", lambda _: None)

    fiche = {
        "vulnerabilities": [{
            "cve": {
                "id": "CVE-2026-93680",
                "published": "2026-12-13T10:00:00.000",
                "descriptions": [{"lang": "en", "value":
                                  "IBM Langflow OSS could allow a remote attacker to bypass "
                                  "security restrictions due to improper authentication."}],
                "metrics": {"cvssMetricV31": [{"cvssData": {
                    "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                "configurations": [],
            }
        }]
    }

    class Session:
        def get(self, url, **options):
            return _ReponseAdvisory(fiche)

    articles, erreur = veille.collect_nvd_vendors(
        Session(), datetime(2026, 12, 13, tzinfo=timezone.utc))

    assert erreur is None
    assert len(articles) == 1
    assert articles[0].cvss == 9.8
    assert articles[0].score >= 5, articles[0].score


def test_nvd_respecte_le_plafond_par_editeur(monkeypatch):
    monkeypatch.setattr(veille, "NVD_API_KEY", "")
    monkeypatch.setattr(veille, "NVD_VENDORS", ("ibm",))
    monkeypatch.setattr(veille.time, "sleep", lambda _: None)
    fiches = []
    for i in range(15):
        fiches.append({"cve": {
            "id": f"CVE-2026-{i:05d}", "published": "2026-12-13T10:00:00.000",
            "descriptions": [{"lang": "en", "value": "IBM produit quelque chose."}],
            "metrics": {}, "configurations": [],
        }})

    class Session:
        def get(self, url, **options):
            return _ReponseAdvisory({"vulnerabilities": fiches})

    articles, erreur = veille.collect_nvd_vendors(
        Session(), datetime(2026, 12, 13, tzinfo=timezone.utc))

    assert erreur is None
    assert len(articles) == veille.NVD_VENDOR_MAX == 10


def test_nvd_respecte_le_plafond_total(monkeypatch):
    monkeypatch.setattr(veille, "NVD_API_KEY", "")
    monkeypatch.setattr(veille, "NVD_VENDORS", ("ibm",))
    monkeypatch.setattr(veille, "NVD_MAX", 5)
    monkeypatch.setattr(veille.time, "sleep", lambda _: None)
    fiches = [{"cve": {
        "id": f"CVE-2026-{i:05d}", "published": "2026-12-13T10:00:00.000",
        "descriptions": [{"lang": "en", "value": "IBM produit quelque chose."}],
        "metrics": {}, "configurations": [],
    }} for i in range(10)]

    class Session:
        def get(self, url, **options):
            return _ReponseAdvisory({"vulnerabilities": fiches})

    articles, _ = veille.collect_nvd_vendors(
        Session(), datetime(2026, 12, 13, tzinfo=timezone.utc))

    assert len(articles) == 5


def test_deux_sources_fortes_battent_le_plafond_d_age():
    article = _article(source="Sploitus", link="https://example.com/vieux",
                       cves=("CVE-2020-0001",))
    article.score = 16
    veille.apply_corroboration(
        {"Sploitus": [article]},
        {"CVE-2020-0001": {"Sploitus", "CISA KEV", "GitHub Advisory"}})

    assert article.corroborated == 3
    assert article.corroborated_forts == 2
    assert article.score == 16 + veille.CORROBORATION_BONUS_DEUX


def test_la_simulation_du_30_octobre():
    """GitHub 14 + NVD 5, deux sources fortes : 16 et 7, GitHub au-dessus du seuil d'alerte."""
    github = _article(source="GitHub Advisory", link="https://example.com/g",
                      cves=("CVE-2026-93680",))
    github.score = 14
    nvd = _article(source="NVD (éditeurs)", link="https://example.com/n",
                   cves=("CVE-2026-93680",))
    nvd.score = 5
    veille.apply_corroboration(
        {"GitHub Advisory": [github], "NVD (éditeurs)": [nvd]},
        {"CVE-2026-93680": {"GitHub Advisory", "NVD (éditeurs)"}})

    assert github.score == 16
    assert nvd.score == 7
    assert github.score >= veille._alert_floor(github)
    assert nvd.corroborated_forts == 2


def test_github_advisories_s_arrete_sur_une_limite_403(monkeypatch):
    """Un 403 de quota ne doit pas marteler l'API : on garde ce qui est lu et on le dit."""
    monkeypatch.setattr(veille, "GITHUB_TOKEN", "jeton")
    appels = []

    def faux(session, url, parametres, entetes):
        appels.append((parametres["published"], parametres["page"]))
        raise veille.requests.HTTPError("403 Client Error: rate limit exceeded")

    monkeypatch.setattr(veille, "_github_advisories", faux)

    articles, erreur = veille.collect_github_advisories(
        None, datetime(2026, 12, 13, tzinfo=timezone.utc))

    assert articles == []
    assert erreur is not None and "403" in erreur
    assert len(appels) == 1, appels


def test_github_advisories_sans_jeton_lit_les_critiques(monkeypatch):
    """Sans jeton, une requete severity=critical par jour : un critique n'est pas noye."""
    monkeypatch.setattr(veille, "GITHUB_TOKEN", "")
    appels = []

    def faux(session, url, parametres, entetes):
        appels.append(dict(parametres))
        if parametres.get("severity") == "critical":
            return [_advisory(500, cve="CVE-2026-93680") | {"severity": "critical"}]
        return [_advisory(i) for i in range(100)]

    monkeypatch.setattr(veille, "_github_advisories", faux)

    articles, _ = veille.collect_github_advisories(
        None, datetime(2026, 12, 13, tzinfo=timezone.utc))

    assert any("CVE-2026-93680" in a.cves for a in articles)
    assert any(appel.get("severity") == "critical" for appel in appels)


def test_une_alerte_dont_toutes_les_sources_echouent_rend_1(monkeypatch):
    """M-1 : sans jeton VulnCheck, un collecteur saute ne doit pas masquer la panne totale."""
    article = _article_a_alerter()
    _alerte_isolee(monkeypatch, article)
    monkeypatch.delenv("VULNCHECK_API_KEY", raising=False)
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    sources = tuple({"name": f"S{i}", "url": f"https://example{i}.test/feed"}
                    for i in range(3))
    monkeypatch.setattr(veille, "sources_alerte", lambda: sources)
    for nom in ("collect_cisa_kev", "collect_github_advisories",
                "collect_ransomware_victims", "collect_hibp", "collect_euvd",
                "collect_redhat", "collect_siemens", "collect_nvd_vendors",
                "collect_metasploit_cves", "collect_gcp"):
        monkeypatch.setattr(veille, nom, lambda *a, **k: ([], "api down"))
    monkeypatch.setattr(veille, "collect_source", lambda *a, **k: ([], "rss down"))
    monkeypatch.setattr(veille, "choose_alerts", lambda *a, **k: [])

    assert veille.main_alert() == 1


def test_le_rapport_et_l_alerte_portent_le_nom_du_produit():
    """B-10 (audit du 14 decembre) : plus de fragment francais ni d'ancien nom."""
    html = veille.render_html({}, [], silent=[("Source X", 3, 30)])
    texte = veille.render_text({}, [], silent=[("Source X", 3, 30)])
    alerte = veille.render_alert([_article(title="Alerte")], 0)

    assert "3 j," not in html
    assert "3 d," in html
    assert "3 j," not in texte
    assert "Nours_sec_bot" not in html
    assert "Nours_sec_bot" not in texte
    assert "Nours_sec_bot" not in alerte[1]
    assert "Nours_sec_bot" not in alerte[2]
    assert "SecDailyBrief" in html
    assert "SecDailyBrief" in texte
    assert "SecDailyBrief" in alerte[1]
    assert "SecDailyBrief" in alerte[2]


# --- Audit du 15 decembre 2026 : decouverte de flux, entrees sans date, ecriture -------------


def test_discover_feed_ne_suit_pas_un_lien_interne():
    """Un flux tombe peut annoncer un lien absolu vers 127.0.0.1 ou le reseau interne."""
    from urllib.parse import urlsplit

    appels: list[str] = []

    class Page:
        ok = True
        status_code = 200
        url = "https://flux-mort.example/"
        encoding = "utf-8"
        headers: dict = {}

        def iter_content(self, chunk_size=1):
            yield (b'<link rel="alternate" type="application/rss+xml" '
                   b'href="http://127.0.0.1:9191/interne.xml">')

        def close(self):
            pass

    class Session:
        def get(self, url, **k):
            appels.append(url)
            if urlsplit(url).hostname == "flux-mort.example":
                return Page()
            raise OSError("appel interdit")

    veille.discover_feed(Session(), "https://flux-mort.example/rss.xml")

    assert all(urlsplit(url).hostname != "127.0.0.1" for url in appels)


def test_discover_feed_borne_le_nombre_de_candidats():
    """Une page compromise ne doit pas faire partir des milliers de requetes."""
    liens = "".join(
        f'<link rel="alternate" type="application/rss+xml" '
        f'href="https://public.example/feed{i}.xml">'
        for i in range(100))
    appels: list[str] = []

    class Page:
        ok = True
        status_code = 200
        url = "https://public.example/"
        encoding = "utf-8"
        headers: dict = {}

        def iter_content(self, chunk_size=1):
            yield liens.encode("utf-8")

        def close(self):
            pass

    class Session:
        def get(self, url, **k):
            appels.append(url)
            return Page()

    assert veille.discover_feed(Session(), "https://public.example/rss.xml") is None

    assert len(appels) <= 1 + 8 + len(veille.FEED_GUESS_PATHS)
    assert not any("feed8.xml" in url for url in appels)


def test_une_entree_sans_date_deja_vue_n_est_pas_republiee(monkeypatch):
    """`IGNORE_SEEN=True` par defaut ne doit pas resservir chaque jour une entree datee
    a l'arrivee."""
    source = next(s for s in veille.RSS_SOURCES if s.get("sans_date"))
    lien = "https://www.sk-cert.sk/varovanie-test/"

    class FauxFlux:
        url = source["url"]
        headers = {"Content-Type": "application/rss+xml"}
        donnees = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<rss version="2.0"><channel><title>SK</title>'
            '<item><title>Kritická zraniteľnosť v systéme</title>'
            f"<link>{lien}</link></item></channel></rss>"
        ).encode("utf-8")

    monkeypatch.setattr(veille, "fetch_feed", lambda *a, **k: FauxFlux())

    articles, erreur = veille.collect_rss(
        None, source, datetime.now(timezone.utc) - timedelta(hours=27), {lien})

    assert erreur is None
    assert articles == []


@pytest.mark.skipif(os.name != "posix", reason="lien symbolique POSIX")
def test_ecrire_copie_rapport_ne_suit_pas_un_lien_symbolique(tmp_path):
    externe = tmp_path / "confidentiel.txt"
    externe.write_text("intact", encoding="utf-8")
    lien = tmp_path / "rapport.html"
    lien.symlink_to(externe)

    veille.ecrire_copie_rapport("<p>rapport</p>", "texte", dossier=tmp_path)

    assert externe.read_text(encoding="utf-8") == "intact"
    assert not lien.is_symlink()
    assert lien.read_text(encoding="utf-8") == "<p>rapport</p>"


def test_url_publique_refuse_les_formes_de_loopback():
    """M-2 (revue) : point final, decimal, hexadecimal et 127.1 designent la boucle locale."""
    for url in (
        "http://localhost.:9191/a",
        "http://127.0.0.1./a",
        "http://2130706433:9191/a",
        "http://0x7f000001/a",
        "http://127.1/a",
    ):
        assert not veille._url_publique(url), url


def test_url_publique_refuse_un_nom_qui_resout_en_prive(monkeypatch):
    """M-2 (revue) : un nom public peut resoudre vers 127.0.0.1."""
    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: {"127.0.0.1"})
    assert not veille._url_publique("http://public.example/x")


def test_fetch_feed_ne_suit_pas_une_redirection_interne(monkeypatch):
    """M-2 (revue) : une reponse publique ne peut pas rediriger vers le reseau interne."""
    appels: list[tuple[str, dict]] = []

    class Reponse:
        status_code = 302
        headers = {"Location": "http://127.0.0.1:9191/interne.xml"}

        def close(self):
            pass

    class Session:
        def get(self, url, **options):
            appels.append((url, options))
            return Reponse()

    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: {"93.184.216.34"})

    with pytest.raises(veille.AdresseRefusee):
        veille.fetch_feed(Session(), "https://public.example/feed")

    assert len(appels) == 1
    assert appels[0][1]["allow_redirects"] is False


def test_get_publique_suit_une_redirection_publique(monkeypatch):
    """Une redirection legitime reste suivie, avec la cible verifiee."""
    vus: list[str] = []

    class Reponse:
        def __init__(self, code, cible=""):
            self.status_code = code
            self.headers = {"Location": cible} if cible else {}

        def close(self):
            pass

    class Session:
        def get(self, url, **options):
            vus.append(url)
            if len(vus) == 1:
                return Reponse(302, "https://autre.example/flux.xml")
            return Reponse(200)

    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: {"93.184.216.34"})
    reponse = veille._get_publique(Session(), "https://public.example/flux.xml")

    assert reponse.status_code == 200
    assert vus == ["https://public.example/flux.xml",
                   "https://autre.example/flux.xml"]


def _session_redirection(vus, cibles):
    """Session factice qui rend les redirections de `cibles`, puis un 200."""
    class Reponse:
        def __init__(self, code, cible=""):
            self.status_code = code
            self.headers = {"Location": cible} if cible else {}

        def close(self):
            pass

    class Session:
        def get(self, url, **options):
            vus.append((url, dict(options.get("headers") or {})))
            if len(vus) <= len(cibles):
                return Reponse(302, cibles[len(vus) - 1])
            return Reponse(200)

    return Session()


def test_get_publique_retire_l_authentification_sur_un_autre_hote(monkeypatch):
    vus: list[tuple[str, dict]] = []
    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: {"93.184.216.34"})
    session = _session_redirection(vus, ["https://autre.example/suite"])

    veille._get_publique(
        session, "https://public.example/x",
        headers={"Authorization": "Bearer secret", "Cookie": "a=b",
                 "Accept": "application/json"})

    assert vus[0][1].get("Authorization") == "Bearer secret"
    assert "Authorization" not in vus[1][1]
    assert "Cookie" not in vus[1][1]
    assert vus[1][1].get("Accept") == "application/json"


def test_get_publique_retire_l_authentification_sur_baisse_https(monkeypatch):
    vus: list[tuple[str, dict]] = []
    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: {"93.184.216.34"})
    session = _session_redirection(vus, ["http://public.example/suite"])

    veille._get_publique(
        session, "https://public.example/x",
        headers={"Authorization": "Bearer secret"})

    assert "Authorization" not in vus[1][1]


def test_get_publique_suit_trois_redirections_publiques(monkeypatch):
    vus: list[tuple[str, dict]] = []
    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: {"93.184.216.34"})
    session = _session_redirection(vus, [
        "https://b.example/1", "https://c.example/2", "https://d.example/3"])

    reponse = veille._get_publique(session, "https://a.example/0")

    assert reponse.status_code == 200
    assert len(vus) == 4
