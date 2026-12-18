#!/usr/bin/env python3
"""NourSECBot: daily cyber-security & OSINT watch delivered by e-mail.

Corrected version: per-source isolation, tolerant environment variables,
atomic state writes, KEV cache, EPSS from CSV and a hard e-mail size cap.
"""
from __future__ import annotations

import contextlib
import csv
import hashlib
import html
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import smtplib
import socket
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
import zipfile
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.charset import Charset
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email import policy as email_policy
from email.utils import formatdate, make_msgid
from pathlib import Path
from urllib.parse import quote, quote_plus, urljoin, urlsplit
from zoneinfo import ZoneInfo

import feedparser
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger("noursecbot")


def _env_int(name: str, default: int, minimum: int = 1, *legacy: str) -> int:
    """Read an integer from the environment without ever failing the run."""
    for key in (name, *legacy):
        raw = os.environ.get(key, "").strip()
        if not raw:
            continue
        try:
            value = int(raw)
        except ValueError:
            log.warning("%s=%r is not an integer; default: %d", key, raw, default)
            return default
        if value < minimum:
            log.warning("%s=%d < minimum %d; default: %d", key, value, minimum, default)
            return default
        return value
    return default


def _env_bool(name: str, default: bool, *legacy: str) -> bool:
    """Read a loose boolean ("1", "yes", "oui", "on"...) from the environment."""
    for key in (name, *legacy):
        raw = os.environ.get(key, "").strip().lower()
        if raw:
            return raw in {"1", "true", "yes", "oui", "on"}
    return default


def _env_str(name: str, default: str, *legacy: str) -> str:
    """Read a string from the environment, keeping the previous names working."""
    for key in (name, *legacy):
        raw = os.environ.get(key, "").strip()
        if raw:
            return raw
    return default


#: Secrets remis par le lanceur apres le chargement du module, et effaces de l'environnement.
#: Le tube les pose dans `os.environ` pour que les constantes lues a l'import les voient ; le
#: lanceur les recopie ici puis les retire, afin qu'un vidage de `/proc/<pid>/environ` pendant
#: les minutes du run ne montre plus le mot de passe SMTP ni l'URL d'un webhook (S-05).
SECRETS_RECUS: dict[str, str] = {}


def _secret(cle: str) -> str:
    """Valeur secrete : ce que le lanceur a remis, sinon l'environnement (execution en CI).

    Sans `strip` : un mot de passe est rendu tel quel, espaces compris.
    """
    return SECRETS_RECUS.get(cle) or os.environ.get(cle) or ""


# --- Configuration -----------------------------------------------------------
SEEN_FILE = "seen.json"          # liens déjà envoyés (commité dans le dépôt par le workflow)
SEEN_MAX = 3000
DB_FILE = "stats.db"             # statistiques historiques SQLite (commité aussi)
DB_RETENTION_DAYS = 400
KEV_CACHE_FILE = "kev_cache.json"  # dernier catalogue KEV réussi (secours hors ligne)
SSVC_CACHE_FILE = "ssvc_cache.json"  # décisions SSVC du CISA déjà lues (une par CVE)
SSVC_MAX_CVE = 40                    # bornée : ~5 Ko par CVE, soit 0,2 Mo par run
# Liste cumulative des CVE dotées d'un module Metasploit : seule la différence importe.
METASPLOIT_URL = "https://feeds.ecrimelabs.net/data/metasploit-cve"
METASPLOIT_CACHE_FILE = "metasploit_cache.json"
METASPLOIT_MAX = _env_int("METASPLOIT_MAX", 10, 1)
# Télémétrie des pots de miel OffSeq : nombre de tentatives observées par CVE sur sept jours.
MIRAGE_URL = "https://feeds.offseq.com/mirage-feed/latest/cves-7d.csv"
#: Sightings d'exploitation de Vulnerability-Lookup (CIRCL), lecture publique.
CIRCL_URL = "https://vulnerability.circl.lu/api/sighting/"

MAX_EMAIL_ARTICLES = _env_int("MAX_EMAIL_ARTICLES", 1000, 20, "MAX_ARTICLES_EMAIL")
# Plafond par défaut du rapport rendu (HTML + texte, avant encodage). Le plus gros rapport mesuré
# le 17 décembre 2026 faisait 468 700 octets bruts (641 986 octets une fois encodé en courriel) :
# 8 Mo laissent plus de dix-sept fois la marge observée. 0 désactive explicitement le plafond.
MAX_EMAIL_BYTES = _env_int("MAX_EMAIL_BYTES", 8_000_000, 0)
# base64 = universel (tout serveur SMTP) ; 8bit = ~26 % plus léger mais suppose 8BITMIME (Gmail OK).
EMAIL_ENCODING = _env_str("EMAIL_ENCODING", "base64").lower()

WINDOW_HOURS = _env_int("WINDOW_HOURS", 27, 1, "FENETRE_HEURES")  # 27 h : un jour plus la marge de dérive des créneaux
KEV_DAYS = _env_int("KEV_DAYS", 2, 1, "CISA_JOURS")  # 2 : KEV ajoutées sur les 2 derniers jours
MAX_PER_SOURCE = 30

# GitHub abandonne parfois des déclenchements planifiés (documenté « best-effort ») : le workflow
# quotidien est donc planifié plusieurs fois dans la matinée, et cette clé retient la date du
# dernier rapport réellement envoyé, pour ne jamais envoyer deux fois le même jour.
META_DERNIERE_VEILLE = "derniere_veille"
#: Marqueur de secours de la meme information, ecrit a cote de la base : une base verrouillee,
#: pleine ou corrompue faisait echouer la garde anti-doublon *ouverte*, et deux creneaux le
#: meme jour envoyaient deux fois le rapport.
MARQUEUR_DERNIERE_VEILLE = "derniere_veille.json"
FORCE_VEILLE = _env_bool("FORCE_VEILLE", False)
MAX_KEV = 25
#: GitHub : lecture paginee par jour, plafond de collecte puis de conservation.
MAX_GITHUB_COLLECT = _env_int("MAX_GITHUB_COLLECT", 1000, 100)
GITHUB_PAGES_PER_DAY = _env_int("GITHUB_PAGES_PER_DAY", 10, 1)
MAX_GITHUB_ADVISORIES = _env_int("MAX_GITHUB_ADVISORIES", 200, 25)
TIMEOUT = 15
#: Duree totale d'une reponse, en secondes : `TIMEOUT` ne borne que chaque lecture de socket,
#: donc un serveur qui distille son corps un octet a la fois ne le depasse jamais. Sans cette
#: echeance, un flux lent immobilise un fil du pool et le run ne se termine pas.
DELAI_TOTAL_REPONSE = _env_int("DELAI_TOTAL_REPONSE", 90, 5)
#: Plafond d'une réponse HTTP : un flux hostile, ou un export qui grossit, ne doit pas faire
#: monter le processus à plusieurs Go sans que la source fautive soit nommée.
TAILLE_MAX_REPONSE = _env_int("TAILLE_MAX_REPONSE", 8_000_000, 100_000)
#: Plafond de décompression du CSV quotidien d'EPSS. Il décompresse à environ 12,7 Mo (mesure
#: du 3 décembre 2026 : 2,9 Mo compressés, 12 696 351 octets), donc le plafond général de
#: 8 Mo rejetait le fichier légitime et renvoyait chaque run sur l'API. Le plafond reste
#: borné : c'est une limite de sécurité, pas une absence de limite.
TAILLE_MAX_EPSS = _env_int("TAILLE_MAX_EPSS", 32_000_000, 1_000_000)
#: Budget des enrichissements, en secondes à partir du début du run. Les boucles d'enrichissement
#: (CVSS, SSVC) s'arrêtent proprement au-delà, au lieu de laisser le planificateur tuer le
#: processus au milieu d'un envoi (M-4 : 40 CVE x 15 s valaient 600 s à elles seules).
BUDGET_ENRICHISSEMENT = _env_int("BUDGET_ENRICHISSEMENT", 600, 30)
_ECHEANCE: float | None = None


def demarrer_budget(secondes: int | None = None) -> None:
    """Fixe l'échéance des enrichissements pour ce run (None : le budget par défaut)."""
    global _ECHEANCE
    _ECHEANCE = time.monotonic() + (BUDGET_ENRICHISSEMENT if secondes is None else secondes)


def _budget_epuise() -> bool:
    """Vrai quand l'échéance du run est passée ; les boucles d'enrichissement s'arrêtent."""
    return _ECHEANCE is not None and time.monotonic() >= _ECHEANCE

TIMEZONE_NAME = _env_str("TZ", "Europe/Brussels")
try:
    TZ = ZoneInfo(TIMEZONE_NAME)
except Exception:  # noqa: BLE001 - tzdata absent sur certaines installations Windows
    log.warning("Time zone %r unavailable: falling back to UTC", TIMEZONE_NAME)
    TZ = timezone.utc

# Priorités du jour
TOP_N = 5
TOP_MAX_KEV = 3                  # au plus 3 places sur 5 pour les entrées CISA KEV
KEV_ALWAYS_CRITICAL = _env_bool("KEV_ALWAYS_CRITICAL", False, "KEV_TOUJOURS_CRITIQUE")

# Rapport glissant : par défaut, on ne filtre plus les liens déjà envoyés.
# Chaque exécution couvre les WINDOW_HOURS dernières heures, même si les
# articles étaient déjà dans le mail de la veille.
IGNORE_SEEN = _env_bool("IGNORE_SEEN", True, "IGNORER_DEJA_VUS")

# Section « Toujours d'actualité » et classement des fournisseurs
REMINDERS_N = 5
REMINDERS_DAYS = 14              # CVE vues pour la 1re fois il y a 3 à 14 jours...
REMINDERS_MIN_DAYS = 3           # ... pas moins : « vue il y a 2 jours » n'est pas un rappel
REMINDERS_EPSS_MIN = 0.5         # ... avec EPSS >= 50 %, ou utilisées par des ransomwares
VENDORS_N = _env_int("VENDORS_N", 5, 0)   # 0 = masquer complètement le classement des fournisseurs
VENDORS_DAYS = 30

# Rubriques par pays : nombre d'articles listés par pays, et plafond global.
MAX_ARTICLES_PER_COUNTRY = 6
MAX_COUNTRY_ARTICLES = 45
MAX_COUNTRY_FLAGS = 4            # au-delà, les drapeaux saturent la ligne de titre
MAX_STACK_PER_PRODUCT = 6        # rubrique « ta stack » : articles listés par produit
MAX_STACK_ARTICLES = 24          # ... et au total
SHOW_COUNTRY_LINKS = _env_bool("SHOW_COUNTRY_LINKS", True, "AFFICHER_LIENS_PAYS")

# Aperçu : la même collecte et la même mise en page, mais rien n'est envoyé ni mémorisé.
# Le chemin est résolu ici car l'aperçu s'exécute dans un dossier temporaire (voir
# _preview_state), où les chemins relatifs d'état pointent vers une copie jetable.
PREVIEW = "--preview" in sys.argv[1:] or _env_bool("PREVIEW", False)
PREVIEW_OUT = os.path.abspath(_env_str("PREVIEW_OUT", "preview"))
# Un rapport dégradé n'est pas un rapport : par défaut il ne part pas, et la journée reste
# ouverte pour le passage suivant. SEND_IF_DEGRADED=1 rétablit l'ancien comportement.
SEND_IF_DEGRADED = _env_bool("SEND_IF_DEGRADED", False)

# Rempli par collect_cisa_kev : le catalogue KEV complet sert au classement des fournisseurs
# et à la synchronisation de la base.
KEV_VULNS: list[dict] = []

# Résultat de chaque source au run courant : (succès, erreur, nombre d'articles). Rempli par
# collect_source() dans les fils, puis écrit en base une fois la collecte terminée.
SOURCE_RESULTS: dict[str, tuple[bool, str | None, int]] = {}

#: Date du plus recent article *publie* par chaque flux, meme quand ses articles ne sont pas
#: retenus. C'est ce que mesure le bandeau des sources silencieuses : la sante du flux, pas
#: notre propre filtrage.
SOURCE_FRAICHEUR: dict[str, str] = {}

#: Titres écartés faute d'écriture lisible, par source. Comptés, jamais tus.
LANGUES_ECARTEES: dict[str, int] = {}


def _noter_fraicheur(nom: str, entrees) -> None:
    """Retient la date du plus recent article du flux, sans le moindre filtrage."""
    recentes = []
    for entree in entrees:
        for cle in ("published_parsed", "updated_parsed"):
            valeur = entree.get(cle)
            if valeur:
                try:
                    recentes.append(datetime(*valeur[:6], tzinfo=timezone.utc))
                except (TypeError, ValueError):
                    pass  # entree de flux illisible : on ignore, le reste du flux reste valide
                break
    if recentes:
        SOURCE_FRAICHEUR[nom] = max(recentes).date().isoformat()
# Sources qui répondent depuis une autre adresse que celle configurée : nom -> URL finale.
SOURCE_MOVED: dict[str, str] = {}

# Enrichissement (tout est optionnel : sans clé ou en cas d'erreur, le rapport part quand même)
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# La liste des sources, tenue à jour dans le dépôt : le rapport y renvoie au lieu de la recopier.
SOURCES_URL = "https://github.com/Hormerty/Sec_Daily_report-/blob/main/SOURCES.md"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()
MAX_CVSS = _env_int("MAX_CVSS", 30 if NVD_API_KEY else 10, 1)  # NVD : 5 req/30 s sans clé

# SMTP : Gmail par défaut, mais configurable pour un autre fournisseur.
SMTP_HOST = _env_str("SMTP_HOST", "smtp.gmail.com") or "smtp.gmail.com"
SMTP_SECURITY = _env_str("SMTP_SECURITY", "ssl", "SMTP_SECURITE").lower()
SMTP_PORT = _env_int("SMTP_PORT", 587 if SMTP_SECURITY == "starttls" else 465, 1)

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
)

# Types annoncés lors de la lecture d'un flux. Un lecteur RSS les envoie toujours ; certains
# pare-feux refusent un client qui ne déclare rien. Volontairement limité aux appels de flux
# pour ne pas influencer les réponses JSON (NVD, KEV, GitHub).
_FEED_ACCEPT = ("application/rss+xml, application/atom+xml, application/xml;q=0.9, "
                "text/xml;q=0.8, */*;q=0.7")

# Agent de repli, honnête sur l'identité du client. Plusieurs sites refusent un client qui se
# déclare navigateur sans en être un (Schneier, NVISO, Hackmageddon répondent 403 ou coupent la
# connexion) alors qu'ils acceptent un agent de lecteur de flux.
FEED_READER_UA = "SecDailyBrief/1.0 (+https://github.com/Hormerty/Sec_Daily_report-)"

#: Un 429 ou une panne serveur ne se corrige pas en changeant d'agent : réessayer sous un autre
#: nom multiplie les requêtes et aggrave le dépassement de quota. Ces codes remontent tels quels.
_PAS_DE_REPLI = frozenset({429, 500, 502, 503, 504})

# Empreinte IBM en Europe : chaque pays où IBM possède une entité ou un bureau.
# Chaque entrée porte les mots-clés qui marquent un article, les liens de l'autorité
# nationale (le CCB pour la Belgique) et un site de sécurité local fiable.
COUNTRIES: dict[str, dict] = {
    "EU": {
        "name": "European Union",
        "flag": "🇪🇺",
        "keywords": [
            "european union", "union européenne", "european commission",
            "commission européenne", "european parliament", "parlement européen",
            "cert-eu", "enisa", "europol", "eurojust", "nato", "eu agency",
            "nis2", "gdpr", "rgpd", "dora", "cyber resilience act", "european",
        ],
        "links": [
            ("CERT-EU", "https://cert.europa.eu/"),
            ("ENISA", "https://www.enisa.europa.eu/"),
            ("NIS2", "https://digital-strategy.ec.europa.eu/en/policies/nis2-directive"),
        ],
    },
    "AT": {
        "name": "Austria",
        "flag": "🇦🇹",
        "keywords": [
            "austria", "autriche", "österreich", "osterreich", "austrian",
            "autrichien", "vienna", "wien",
        ],
        "links": [
            ("CERT.at", "https://www.cert.at/"),
            ("Onlinesicherheit", "https://www.onlinesicherheit.gv.at/"),
        ],
    },
    "BE": {
        "name": "Belgium",
        "flag": "🇧🇪",
        "keywords": [
            "belgium", "belgique", "belgië", "belgie", "belgian", "belge",
            "belges", "brussels", "bruxelles", "brussel", "ccb", "safeonweb",
        ],
        "links": [
            ("CCB", "https://ccb.belgium.be/"),
            ("Safeonweb", "https://safeonweb.be/"),
        ],
    },
    "BG": {
        "name": "Bulgaria",
        "flag": "🇧🇬",
        "keywords": ["bulgaria", "bulgarie", "bulgarian", "bulgare", "sofia"],
        "links": [
            ("GovCERT Bulgaria", "https://www.govcert.bg/"),
        ],
    },
    "HR": {
        "name": "Croatia",
        "flag": "🇭🇷",
        "keywords": ["croatia", "croatie", "croatian", "croate", "zagreb"],
        "links": [
            ("CERT.hr", "https://www.cert.hr/"),
            ("ZSIS", "https://www.zsis.hr/"),
        ],
    },
    "CZ": {
        "name": "Czechia",
        "flag": "🇨🇿",
        "keywords": [
            "czechia", "czech republic", "tchéquie", "république tchèque",
            "czech", "tchèque", "prague", "praha", "brno",
        ],
        "links": [
            ("GovCERT.CZ", "https://www.govcert.cz/"),
            ("NÚKIB", "https://www.nukib.cz/"),
        ],
    },
    "DK": {
        "name": "Denmark",
        "flag": "🇩🇰",
        "keywords": [
            "denmark", "danemark", "danish", "danois", "copenhagen", "københavn",
        ],
        "links": [
            ("CFCS", "https://www.cfcs.dk/"),
            ("Sikkerdigital", "https://www.sikkerdigital.dk/"),
        ],
    },
    "EE": {
        "name": "Estonia",
        "flag": "🇪🇪",
        "keywords": ["estonia", "estonie", "estonian", "estonien", "tallinn"],
        "links": [
            ("CERT-EE", "https://www.cert.ee/"),
            ("RIA", "https://www.ria.ee/"),
        ],
    },
    "FI": {
        "name": "Finland",
        "flag": "🇫🇮",
        "keywords": [
            "finland", "finlande", "finnish", "finlandais", "helsinki",
        ],
        "links": [
            ("NCSC-FI", "https://www.kyberturvallisuuskeskus.fi/en"),
            ("Traficom", "https://www.traficom.fi/en"),
        ],
    },
    "FR": {
        "name": "France",
        "flag": "🇫🇷",
        "keywords": [
            "france", "french", "français", "francais", "paris",
        ],
        "links": [
            ("CERT-FR", "https://www.cert.ssi.gouv.fr/"),
            ("ANSSI", "https://cyber.gouv.fr/"),
        ],
    },
    "DE": {
        "name": "Germany",
        "flag": "🇩🇪",
        "keywords": [
            "germany", "allemagne", "deutschland", "german", "allemand",
            "berlin", "munich", "münchen",
        ],
        "links": [
            ("BSI", "https://www.bsi.bund.de/"),
            ("CERT-Bund", "https://wid.cert-bund.de/"),
            ("Heise Security", "https://www.heise.de/security/"),
        ],
    },
    "GR": {
        "name": "Greece",
        "flag": "🇬🇷",
        "keywords": ["greece", "grèce", "grece", "greek", "grec", "athens", "athènes"],
        "links": [
            ("GR-CERT (NIS)", "https://www.nis.gr/el/national-cert/"),
        ],
    },
    "HU": {
        "name": "Hungary",
        "flag": "🇭🇺",
        "keywords": ["hungary", "hongrie", "hungarian", "hongrois", "budapest"],
        "links": [
            ("NKI / SZTFH", "https://sztfh.hu/"),
        ],
    },
    "IE": {
        "name": "Ireland",
        "flag": "🇮🇪",
        "keywords": ["ireland", "irlande", "irish", "irlandais", "dublin"],
        "links": [
            ("NCSC Ireland", "https://www.ncsc.gov.ie/"),
        ],
    },
    "IT": {
        "name": "Italy",
        "flag": "🇮🇹",
        "keywords": [
            "italy", "italie", "italian", "italien", "rome", "milan", "milano",
        ],
        "links": [
            ("CSIRT Italia", "https://www.csirt.gov.it/"),
            ("Cybersecurity360", "https://www.cybersecurity360.it/"),
        ],
    },
    "LV": {
        "name": "Latvia",
        "flag": "🇱🇻",
        "keywords": ["latvia", "lettonie", "latvian", "letton", "riga"],
        "links": [
            ("CERT.LV", "https://cert.lv/"),
        ],
    },
    "LT": {
        "name": "Lithuania",
        "flag": "🇱🇹",
        "keywords": ["lithuania", "lituanie", "lithuanian", "lituanien", "vilnius"],
        "links": [
            ("NKSC", "https://www.nksc.lt/"),
        ],
    },
    "LU": {
        "name": "Luxembourg",
        "flag": "🇱🇺",
        "keywords": ["luxembourg", "luxemburg", "luxembourgish", "luxembourgeois"],
        "links": [
            ("CIRCL", "https://www.circl.lu/"),
            ("NC3", "https://www.nc3.lu/"),
        ],
    },
    "NL": {
        "name": "Netherlands",
        "flag": "🇳🇱",
        "keywords": [
            "netherlands", "nederland", "pays-bas", "holland", "dutch",
            "néerlandais", "amsterdam", "hague", "den haag",
        ],
        "links": [
            ("NCSC-NL", "https://www.ncsc.nl/"),
            ("Security.nl", "https://www.security.nl/"),
        ],
    },
    "NO": {
        "name": "Norway",
        "flag": "🇳🇴",
        "keywords": ["norway", "norvège", "norvege", "norwegian", "norvégien", "oslo"],
        "links": [
            ("NSM", "https://nsm.no/"),
        ],
    },
    "PL": {
        "name": "Poland",
        "flag": "🇵🇱",
        "keywords": [
            "poland", "pologne", "polish", "polonais", "warsaw", "warszawa",
            "kraków", "krakow",
        ],
        "links": [
            ("CERT Polska", "https://cert.pl/"),
            ("Niebezpiecznik", "https://niebezpiecznik.pl/"),
        ],
    },
    "PT": {
        "name": "Portugal",
        "flag": "🇵🇹",
        "keywords": ["portugal", "portuguese", "portugais", "lisbon", "lisbonne", "lisboa"],
        "links": [
            ("CNCS", "https://www.cncs.gov.pt/"),
        ],
    },
    "RO": {
        "name": "Romania",
        "flag": "🇷🇴",
        "keywords": ["romania", "roumanie", "romanian", "roumain", "bucharest", "bucuresti"],
        "links": [
            ("DNSC", "https://dnsc.ro/"),
        ],
    },
    "SK": {
        "name": "Slovakia",
        "flag": "🇸🇰",
        "keywords": ["slovakia", "slovaquie", "slovak", "slovaque", "bratislava"],
        "links": [
            ("SK-CERT", "https://www.sk-cert.sk/"),
        ],
    },
    "SI": {
        "name": "Slovenia",
        "flag": "🇸🇮",
        "keywords": ["slovenia", "slovénie", "slovenie", "slovenian", "slovène", "ljubljana"],
        "links": [
            ("SI-CERT", "https://www.cert.si/"),
        ],
    },
    "ES": {
        "name": "Spain",
        "flag": "🇪🇸",
        "keywords": ["spain", "espagne", "spanish", "espagnol", "madrid", "barcelona"],
        "links": [
            ("INCIBE-CERT", "https://www.incibe.es/"),
            ("CCN-CERT", "https://www.ccn-cert.cni.es/"),
        ],
    },
    "SE": {
        "name": "Sweden",
        "flag": "🇸🇪",
        "keywords": ["sweden", "suède", "suede", "swedish", "suédois", "stockholm"],
        "links": [
            ("CERT-SE", "https://www.cert.se/"),
        ],
    },
    "CH": {
        "name": "Switzerland",
        "flag": "🇨🇭",
        "keywords": [
            "switzerland", "suisse", "schweiz", "svizzera", "swiss", "zurich",
            "zürich",
        ],
        "links": [
            ("NCSC Switzerland", "https://www.ncsc.admin.ch/"),
            ("SWITCH", "https://www.switch.ch/"),
        ],
    },
    "GB": {
        "name": "United Kingdom",
        "flag": "🇬🇧",
        "keywords": [
            "united kingdom", "britain", "great britain", "england", "royaume-uni",
            "british", "britannique", "london", "uk",
        ],
        "links": [
            ("NCSC UK", "https://www.ncsc.gov.uk/"),
            ("The Register", "https://www.theregister.com/security/"),
        ],
    },
}

# Ta stack : Box (Cloud + Box Drive), Slack, Microsoft Teams, Outlook.
# « box » et « teams » nus sont trop ambigus en anglais (« black box », « security teams ») :
# ils ne sont retenus que sous forme de locutions, ou encadrés de gardes (voir RE_BOX_BARE).
STACK_PRODUCTS: dict[str, list[str]] = {
    "Box": [
        "box drive", "box.com", "box cloud", "box enterprise", "box shield",
        "box governance", "box platform", "box api", "box ai", "box inc",
    ],
    "Slack": ["slack", "slack connect", "slackbot", "salesforce slack"],
    "Teams": [
        "microsoft teams", "ms teams", "teams app", "teams chat", "teams meeting",
        "teams phone", "teams admin", "teams client",
    ],
    "Outlook": ["outlook", "outlook web app", "outlook.com", "exchange online", "owa"],
    # Parapluie de Outlook et Teams : très bavard, donc filtré par _stack_watch_item().
    "Microsoft 365": ["microsoft 365", "office 365", "m365", "o365"],
    # SIEM IBM : la qradar famille couvre SIEM, SOAR, EDR et Log Manager d'un seul motif.
    "QRadar": [
        "qradar", "qradar siem", "qradar soar", "qradar edr",
        "qradar log manager", "qradar on cloud", "ibm qradar",
    ],
    # Vidéosurveillance et contrôle d'accès sur site : un firmware de caméra est une porte.
    "Avigilon": [
        "avigilon", "avigilon unity", "avigilon video", "avigilon access control",
        "avigilon alta", "motorola avigilon",
    ],
}

# Ta stack + les produits critiques les plus exploités (liste inspirée de
# CVE_POC_monitor/known_object.yaml et des vendor advisories).
KEYWORDS_TARGETS = [
    # Microsoft / collaboration
    "microsoft exchange", "exchange", "office 365", "microsoft 365",
    "sharepoint", "entra id", "azure ad", "okta", "saml", "oauth",
    # Virtualisation / réseau / sécurité
    "vmware", "esxi", "vcenter", "citrix", "citrix adc", "netscaler",
    "fortinet", "fortios", "fortigate", "palo alto", "globalprotect",
    "check point", "checkpoint", "ivanti", "ivanti connect secure",
    "ssl-vpn",
    # Produits critiques
    "weblogic", "ofbiz", "geoserver", "tomcat", "confluence", "jenkins",
    "gitlab", "zabbix", "teamcity", "spring security", "solr",
    "apache http server", "dubbo", "coldfusion", "big-ip", "jira",
    "manageengine", "shiro", "harbor", "kafka ui", "moveit", "goanywhere",
    "cleo", "papercut", "solarwinds", "openclaw", "langflow", "n8n",
    "vllm", "cups",
    # ERP / middleware
    "sap netweaver", "sap commerce", "oracle e-business suite",
    # « aspera » seul : les titres écrivent souvent « Aspera Faspex » sans le préfixe IBM.
    "ibm websphere", "ibm maximo", "aspera", "qradar", "node.js", "nodejs",
    # Renseignement de menace IBM ; « xforce » couvre la graphie sans tiret.
    "x-force", "xforce",
    # Compromission de la chaîne CI : « supply chain » seul ne suffisait pas à faire remonter
    # l'affaire wfx, qui plafonnait à 3 points pour un seuil d'affichage de 5.
    "supply chain", "github actions",
    # Matériel et fournisseurs locaux. Avigilon (Motorola) : vidéosurveillance, zéro CVE au
    # NVD sur trente jours, mais un angle mort tant qu'aucun mot-clé ne le nomme.
    "amag", "symmetry", "securitas", "genetec", "avigilon", "voo", "ores",
    "anker", "solix", "tp-link", "tplink",
    # Acces distant d'entreprise : meme famille que Citrix, Ivanti et les SSL-VPN.
    "teamviewer",
]
# --- Périmètre éditable --------------------------------------------------------
# Ce qui décrit *ton* organisation sort du code : les pays de l'empreinte, les produits de
# ta stack et les fournisseurs que tu surveilles. La logique — scoring, seuils, listes de
# techniques — reste ici, parce qu'elle n'obéit pas au même besoin : on change un périmètre
# tous les mois, on change une formule de score une fois par an, et pas à la légère.
CONFIG_FILE = _env_str("CONFIG_FILE", "config.json")
_SECTIONS = ("countries", "stack", "targets")


class ConfigurationError(ValueError):
    """Configuration invalide : on s'arrête net plutôt qu'une rubrique qui disparaît."""


def charger_configuration(chemin: str | Path) -> dict:
    """Lit le fichier de périmètre, ou renvoie {} s'il n'existe pas."""
    fichier = Path(chemin)
    if not fichier.exists():
        return {}
    try:
        # utf-8-sig : Windows écrit fréquemment un BOM (PowerShell, Notepad « UTF-8 avec
        # BOM »), et json.loads le refuse. On l'accepte plutôt que d'imposer un format
        # d'encodage que personne ne choisit consciemment.
        return json.loads(fichier.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ConfigurationError(
            f"{fichier}: JSON invalide ligne {exc.lineno}, colonne {exc.colno} ({exc.msg})") from exc


def _texte(valeur, ou: str) -> str:
    if not isinstance(valeur, str) or not valeur.strip():
        raise ConfigurationError(f"{ou}: texte non vide attendu")
    return valeur.strip()


def _liste_textes(valeur, ou: str) -> list[str]:
    if not isinstance(valeur, list) or not valeur:
        raise ConfigurationError(f"{ou}: liste non vide attendue")
    return [_texte(element, f"{ou}[{index}]") for index, element in enumerate(valeur)]


def valider_configuration(brut: dict) -> dict:
    """Vérifie la forme avant toute fusion : mieux vaut refuser que dégrader en silence."""
    if not isinstance(brut, dict):
        raise ConfigurationError("la configuration doit être un objet JSON")
    inconnues = set(brut) - set(_SECTIONS)
    if inconnues:
        raise ConfigurationError(
            f"section inconnue : {', '.join(sorted(inconnues))} "
            f"(attendu : {', '.join(_SECTIONS)})")

    validee: dict = {}
    if "countries" in brut:
        pays = brut["countries"]
        if not isinstance(pays, dict):
            raise ConfigurationError("countries: objet attendu (code -> definition)")
        propres: dict = {}
        for code, definition in pays.items():
            if definition is None:      # suppression explicite d'un pays
                propres[code] = None
                continue
            ou = f"countries.{code}"
            if not isinstance(definition, dict):
                raise ConfigurationError(f"{ou}: objet attendu")
            manquants = {"flag", "name", "links", "keywords"} - set(definition)
            if manquants:
                raise ConfigurationError(
                    f"{ou}: champ(s) manquant(s) : {', '.join(sorted(manquants))}")
            liens = definition["links"]
            if not isinstance(liens, list) or not liens:
                raise ConfigurationError(f"{ou}.links: liste de [libelle, url] attendue")
            for index, lien in enumerate(liens):
                valide = (isinstance(lien, list) and len(lien) == 2
                          and all(isinstance(x, str) for x in lien)
                          and lien[1].startswith("https://"))
                if not valide:
                    raise ConfigurationError(
                        f"{ou}.links[{index}]: [libelle, url https] attendu")
            propres[code] = {
                "flag": _texte(definition["flag"], f"{ou}.flag"),
                "name": _texte(definition["name"], f"{ou}.name"),
                "links": [[lien[0], lien[1]] for lien in liens],
                "keywords": _liste_textes(definition["keywords"], f"{ou}.keywords"),
            }
        validee["countries"] = propres

    if "stack" in brut:
        stack = brut["stack"]
        if not isinstance(stack, dict):
            raise ConfigurationError("stack: objet attendu (nom -> liste de mots-clés)")
        validee["stack"] = {
            nom: (None if mots is None else _liste_textes(mots, f"stack.{nom}"))
            for nom, mots in stack.items()
        }

    if "targets" in brut:
        validee["targets"] = _liste_textes(brut["targets"], "targets")

    return validee


def appliquer_configuration(validee: dict) -> None:
    """Fusionne le périmètre validé dans les valeurs par défaut, **en place**.

    La fusion modifie les objets existants (clear/update) et ne les remplace pas : les
    regexes RE_COUNTRIES, RE_STACK et RE_TARGETS sont recompilées depuis ces mêmes objets
    par `_recompiler_perimetre()`, en fin de fonction — un appel à la main qui ajoutait une
    stack laissait sinon les regexes sur l'ancienne liste.
    """
    for code, definition in validee.get("countries", {}).items():
        if definition is None:
            COUNTRIES.pop(code, None)
        else:
            COUNTRIES[code] = definition
    for nom, mots in validee.get("stack", {}).items():
        if mots is None:
            STACK_PRODUCTS.pop(nom, None)
        else:
            STACK_PRODUCTS[nom] = mots
    if "targets" in validee:
        KEYWORDS_TARGETS.clear()
        KEYWORDS_TARGETS.extend(validee["targets"])
    _recompiler_perimetre()


def charger_perimetre() -> None:
    """Applique `CONFIG_FILE` et recompile les regexes du perimetre ; sans fichier, rien.

    Appelee au demarrage d'un run, **pas** a l'import : un `import veille` ne doit ni lire le
    disque ni echouer sur une configuration (S-17). Un fichier invalide echoue donc la ou le
    run peut le rapporter, et les tests peuvent importer le module sans preparer un dossier.
    L'appel est idempotent : la meme configuration reappliquee redonne les memes listes.
    """
    chargee = charger_configuration(CONFIG_FILE)
    if chargee:
        appliquer_configuration(valider_configuration(chargee))

# Signaux d'exploitation : pondérés plus fort que la simple stack.
KEYWORDS_THREATS = [
    "rce", "remote code execution", "arbitrary code execution", "execute arbitrary code",
    "lpe", "privilege escalation", "privesc",
    "auth bypass", "authentication bypass", "deserialization", "path traversal",
    "command injection", "sql injection", "ssrf", "xxe", "supply chain",
    "dependency confusion", "poc", "proof of concept", "n-day",
    "double extortion", "raas", "initial access broker", "infostealer",
    "exfiltration", "bec", "business email compromise", "quishing",
    "aitm", "evilginx", "token theft", "session hijacking", "mfa fatigue",
    "pass-the-cookie", "golden ticket", "kerberoasting",
]
# Groupes APT / cybercriminels : nom canonique -> alias utilisés par les médias.
ACTORS_MAP = {
    "APT41": ["apt41", "double dragon", "winnti", "barium", "bronze atlas"],
    "APT10": ["apt10", "stone panda", "menupass", "cloud hopper"],
    "APT40": ["apt40", "bronze mohawk", "gadolinium", "temp.periscope"],
    "Volt Typhoon": ["volt typhoon", "bronze silhouette", "vanguard panda"],
    "Salt Typhoon": ["salt typhoon", "ghost emperor", "famoussparrow"],
    "APT31": ["apt31", "zirconium", "judgment panda", "hurricane panda"],
    "APT29": ["apt29", "cozy bear", "midnight blizzard", "nobelium", "the dukes"],
    "APT28": ["apt28", "fancy bear", "forest blizzard", "sofacy", "strontium"],
    "Sandworm": ["sandworm", "seashell blizzard", "voodoo bear", "notpetya"],
    "Turla": ["turla", "uroburos", "venomous bear", "waterbug", "snake malware"],
    "Killnet": ["killnet", "kill net"],
    "Lazarus": ["lazarus", "hidden cobra", "apt38", "zinc"],
    "Kimsuky": ["kimsuky", "thallium", "velvet chollima", "black banshee"],
    "ScarCruft": ["scarcruft", "apt37", "reaper", "group123"],
    "APT33": ["apt33", "elfin", "refined kitten", "holmium"],
    "APT34": ["apt34", "oilrig", "helix kitten", "crambus"],
    "Charming Kitten": ["charming kitten", "apt35", "mint sandstorm", "phosphorus"],
    "MuddyWater": ["muddywater", "mango sandstorm", "mercury", "static kitten"],
    "LockBit": ["lockbit", "lockbit 3", "lockbit black"],
    "ALPHV/BlackCat": ["alphv", "blackcat", "noberus"],
    "Cl0p": ["cl0p", "clop", "ta505"],
    "REvil": ["revil", "sodinokibi", "gold southfield"],
    "Scattered Spider": ["scattered spider", "unc3944", "0ktapus", "muddled libra"],
    "FIN7": ["fin7", "carbanak", "navigator group"],
}
KEYWORDS_ACTORS = [alias for aliases in ACTORS_MAP.values() for alias in aliases]

# MITRE ATT&CK : identifiant -> termes de détection. Sert à l'affichage (et non au score,
# pour ne pas doubler avec KEYWORDS_THREATS).
TTP_MAP = {
    "T1566": ["phishing", "spear-phishing", "spearphish", "hameçonnage"],
    "T1190": ["exploit public-facing", "rce", "remote code execution", "sql injection", "sqli"],
    "T1195": ["supply chain", "dependency confusion", "third-party"],
    "T1078": ["credential stuffing", "password spray", "account takeover", "valid accounts"],
    "T1003": ["mimikatz", "lsass", "credential dump", "ntlm hash"],
    "T1055": ["process injection", "dll injection", "hollowing", "reflective"],
    "T1071": ["cobalt strike", "beaconing", "command and control", "c2"],
    "T1486": ["ransomware", "lockbit", "blackcat", "alphv", "clop", "rançongiciel"],
    "T1498": ["ddos", "denial of service", "botnet attack"],
    "T1485": ["wiper", "data destruction", "disk wipe", "destructive"],
}
# Volontairement absents : "windows", "linux", "teams", "azure" (présents dans trop d'articles,
# le marqueur 🎯 perdrait son sens), et "ransomware" (déjà pondéré par RE_RANSOM et signalé par 🔥 :
# sinon chaque entrée Ransomware.live recevrait aussi 🎯 et un double comptage).


def _pattern(words: list[str]) -> re.Pattern:
    return re.compile(r"\b(?:" + "|".join(re.escape(w) for w in words) + r")\b", re.IGNORECASE)


RE_COUNTRIES = {code: _pattern(info["keywords"]) for code, info in COUNTRIES.items()}
RE_TARGETS = _pattern(KEYWORDS_TARGETS)
RE_THREATS = _pattern(KEYWORDS_THREATS)
RE_ACTORS = _pattern(KEYWORDS_ACTORS)
RE_ACTORS_MAP = {name: _pattern(aliases) for name, aliases in ACTORS_MAP.items()}
RE_TTP_MAP = {tid: _pattern(terms) for tid, terms in TTP_MAP.items()}
RE_STACK = {name: _pattern(words) for name, words in STACK_PRODUCTS.items()}
# « box » nu : refusé après « black » et devant « office / model / set / cutter / plot / art ».
RE_BOX_BARE = re.compile(
    r"(?<!black )\bbox\b(?!\s?(?:office|model|set|cutter|plot|art)\b)", re.IGNORECASE)


def _recompiler_perimetre() -> None:
    """Recalcule les regexes qui derivent du perimetre, apres une configuration."""
    global RE_COUNTRIES, RE_TARGETS, RE_STACK
    RE_COUNTRIES = {code: _pattern(info["keywords"]) for code, info in COUNTRIES.items()}
    RE_TARGETS = _pattern(KEYWORDS_TARGETS)
    RE_STACK = {name: _pattern(words) for name, words in STACK_PRODUCTS.items()}


def detect_actors(text: str) -> tuple[str, ...]:
    return tuple(name for name, pattern in RE_ACTORS_MAP.items() if pattern.search(text))


def detect_ttps(text: str) -> tuple[str, ...]:
    return tuple(tid for tid, pattern in RE_TTP_MAP.items() if pattern.search(text))


def detect_countries(text: str) -> tuple[str, ...]:
    """Pays de l'empreinte IBM cités dans le texte, dans l'ordre de COUNTRIES."""
    return tuple(code for code, pattern in RE_COUNTRIES.items() if pattern.search(text))


# Etudes de marche (« Cybersecurity Outlook 2027 », « Threat Outlook ») : « outlook » y designe un
# pronostic, pas le client mail. On neutralise ces tournures avant la detection de stack.
RE_STACK_NOISE = re.compile(
    r"\b(?:cyber\s?security|security|threats?|technology|industry|market|it|ransomware|risk)"
    r"\s+outlook\b"
    r"|\boutlook\s+20\d\d\b",
    re.IGNORECASE,
)


def detect_stack(text: str) -> tuple[str, ...]:
    """Produits de ta stack cités dans le texte (Box, Slack, Teams, Outlook)."""
    text = RE_STACK_NOISE.sub(" ", text)
    found = [name for name, pattern in RE_STACK.items() if pattern.search(text)]
    if "Box" not in found and RE_BOX_BARE.search(text):
        found.insert(0, "Box")
    return tuple(found)

# --- Score de criticité --------------------------------------------------------
CRITICAL_THRESHOLD = 10    # 🔴
IMPORTANT_THRESHOLD = 5    # 🟠 ; en dessous : aucune pastille (une pastille verte laisserait croire "sans danger")

# Couverture croisée : trois sources indépendantes qui reparlent de la même CVE le même jour
# valent mieux qu'un âge. C'est l'indice d'une exploitation en masse, pas d'un vestige.
CORROBORATION_MIN = _env_int("CORROBORATION_MIN", 3, 2)
# Un blog peut se taire deux mois sans etre en panne ; un avis, non.
SEUIL_SILENCE_BLOG = _env_int("SEUIL_SILENCE_BLOG", 45, 7)
CORROBORATION_BONUS = _env_int("CORROBORATION_BONUS", 3, 0)
#: Deux sources *fortes* (NVD + GitHub) suffisent pour un signal ; trois pour le plein.
CORROBORATION_BONUS_DEUX = _env_int("CORROBORATION_BONUS_DEUX", 2, 0)
#: Une source est « forte » a partir de ce poids : NVD, GitHub, KEV, CERT et PSIRT.
POIDS_SOURCE_FORTE = _env_int("POIDS_SOURCE_FORTE", 3, 1)

# Pays de proximite immediate : Benelux et France, la ou se trouve le siege. Une mention de ces
# pays pese plus lourd que le reste de l'empreinte IBM, victimes ransomware comprises.
HOME_COUNTRIES = ("BE", "LU", "NL", "FR")
# Abaisse de 6 a 5 apres mesure sur 1346 articles reels : une CVE sur un produit suivi vaut deja
# 5 (3 + 2), et ces articles ressortaient sans marque. Effet : 143 -> 176 pastilles (11 % -> 13 %).

# Identifiant CVE : au moins 4 chiffres à la fin (format officiel). Les médias écrivent parfois
# le tiret avec un caractère typographique (‐ ‑ ‒ – — −) : on l'accepte et on le normalise.
_HYPHEN = r"[-\u2010-\u2015\u2212]"
RE_CVE = re.compile(rf"CVE{_HYPHEN}\d{{4}}{_HYPHEN}\d{{4,}}", re.IGNORECASE)
RE_TYPO_HYPHENS = re.compile(r"[\u2010-\u2015\u2212]")
RE_ZERO_DAY = re.compile(r"\b(?:zero[- ]?days?|0[- ]?days?)\b|jour[- ]z[ée]ro", re.IGNORECASE)
RE_RANSOM = re.compile(r"ransomware|ran[cç]ongiciel", re.IGNORECASE)
# « in the wild » nu était trop large : « not exploited in the wild » prenait +5.
# Les \b évitent aussi « inexploitée » et « inactive exploitation ».
RE_EXPLOITED = re.compile(
    r"\bactively exploited|\bactive(?:ly)? exploit|\bexploited in (?:the wild|attacks)|"
    r"\bexploitation (?:active|dans la nature)|\bactivement exploit|"
    r"\bexploit[ée]e?s? (?:activement|dans la nature)",
    re.IGNORECASE,
)
# Campagne active (⚡) : volontairement sans "campaign" ni "widespread" seuls ("phishing campaign"
# apparaît tous les jours). On garde des expressions qui impliquent une exploitation en cours.
RE_CAMPAIGN = re.compile(
    r"mass[- ]exploitation|exploitation (?:massive|de masse)|attack wave|vague d.attaques|"
    r"botnet|mirai|(?:scan|scanning) activity|widespread (?:exploitation|attacks?)|"
    r"(?:ongoing|active|large[- ]scale|massive) (?:attack )?campaign|"
    r"campagne (?:active|en cours|massive)",
    re.IGNORECASE,
)

# Négation immédiate : « not exploited », « aucune exploitation », « pas de ransomware »...
RE_NEGATION = re.compile(
    r"\b(?:not(?!\s+(?:only|just))|no|never|aucun(?:e)?|"
    r"pas(?!\s+(?:seulement|uniquement))|sans|non(?!\s+seulement))"
    r"\s+(?:\w+\s+){0,4}$",
    re.IGNORECASE,
)


def _positive(pattern: re.Pattern, text: str) -> bool:
    """Vrai si au moins une occurrence du motif n'est pas immédiatement niée."""
    for m in pattern.finditer(text):
        before = text[max(0, m.start() - 60):m.start()]
        if not RE_NEGATION.search(before):
            return True
    return False


def severity_badge(score: int) -> str:
    if score >= CRITICAL_THRESHOLD:
        return "🔴"
    if score >= IMPORTANT_THRESHOLD:
        return "🟠"
    return ""


# Fuites de donnees : categorie a part entiere, distincte des vulnerabilites. Sans ces motifs, un
# vol de plusieurs millions de comptes ne declenchait rien du tout (score 0 sur des titres reels).
RE_BREACH = re.compile(
    r"\b(?:"
    r"data\s+breach"
    r"|(?:data|records|customers?|accounts?|patients?|credentials?)\s+(?:breached|leaked|exposed|stolen)"
    r"|breach(?:ed)?\s+(?:data|records|accounts|customers)"
    r"|leak(?:ed|s)?\s+(?:data|database|credentials|records|source\s+code)"
    r"|(?:data|database)\s+leak"
    r"|records\s+exposed"
    r"|(?:key|keys|token|tokens|password|passwords|secret|secrets)\s+(?:leaked|exposed|stolen)"
    r"|millions?\s+of\s+(?:records|accounts|customers|users)"
    r"|fuite\s+de\s+donn\w*"
    r")\b",
    re.IGNORECASE,
)

# L'echelle est ce qui separe une fuite ordinaire d'un incident majeur.
RE_BREACH_SCALE = re.compile(
    r"\b(?:"
    r"\d[\d.,\s]*\s*(?:million|milliard|thousand)\b"
    r"|millions?|milliards?|billions?"
    r"|(?:records|patients|accounts|customers|comptes|utilisateurs)\b"
    r")",
    re.IGNORECASE,
)


# Identifiants debloques : au moins aussi grave qu'une fuite massive de donnees personnelles.
RE_CRED_LEAK = re.compile(
    r"\b(?:master\s+key|api\s+key|private\s+key|credentials?|tokens?|passwords?)"
    r"\s+(?:leaked|exposed|stolen)",
    re.IGNORECASE,
)


def _breach_bonus(text: str) -> int:
    """+5 pour une fuite, +3 de plus si des personnes sont touchees ou des identifiants debloques.
    Plafond volontaire a 8 : une fuite ne doit jamais suffire a declencher l'alerte immediate,
    qui reste reservee aux exploitations."""
    if not RE_BREACH.search(text):
        return 0
    if RE_BREACH_SCALE.search(text) or RE_CRED_LEAK.search(text):
        return 8
    return 5


# Impact de masse : un titre sans CVE qui annonce des millions de machines touchees n'est pas un
# article anodin. Volontairement modeste (+3) pour ne pas confondre avec du marketing.
RE_MASS_IMPACT = re.compile(
    r"\b(?:millions?|thousands?|centaines de milliers)\s+"
    r"(?:of\s+)?(?:sites?|servers?|devices?|users?|machines?|routers?|organi[sz]ations?|sites web)\b",
    re.IGNORECASE,
)


def compute_criticality(text: str) -> tuple[int, str]:
    score = 0
    if RE_CVE.search(text):
        score += 3
    if _positive(RE_ZERO_DAY, text):
        score += 4
    if _positive(RE_RANSOM, text):
        score += 3
    if _positive(RE_EXPLOITED, text):
        # 6 et non 5 : « exploite activement » suffit a meriter une pastille a lui seul. A 5, ces
        # titres tombaient un point sous le seuil et ressortaient sans marque (constate sur 7
        # articles reels : PHP2Shell, Drupal, ASA/FTD, VeloCloud).
        score += 6
    score += _breach_bonus(text)
    if RE_MASS_IMPACT.search(text):
        score += 3
    if _positive(RE_CAMPAIGN, text):
        score += 3
    if _positive(RE_THREATS, text):
        score += 3
    if RE_ACTORS.search(text):
        score += 2
    countries = detect_countries(text)
    if countries:
        # Benelux et France pesent plus lourd qu'une simple mention d'un autre pays de l'empreinte,
        # et l'UE est traitee comme le siege : elle reste au niveau haut.
        if any(c in HOME_COUNTRIES for c in countries) or "EU" in countries:
            score += 3
        else:
            score += 1
    if detect_stack(text):
        score += 2   # un article qui concerne directement ta stack pèse plus lourd
    if RE_TARGETS.search(text):
        score += 2
    return score, severity_badge(score)


def enrichment_bonus(epss: float | None, cvss: float | None) -> int:
    """Points ajoutés une fois EPSS (probabilité d'exploitation) et CVSS (gravité) connus."""
    bonus = 0
    if epss is not None:
        if epss >= 0.5:
            bonus += 4
        elif epss >= 0.1:
            bonus += 2
    if cvss is not None:
        if cvss >= 9.0:
            bonus += 2
        elif cvss >= 7.0:
            bonus += 1
    return bonus


def extract_cves(text: str) -> set[str]:
    """CVE distinctes, normalisées (tiret ASCII, majuscules)."""
    return {RE_TYPO_HYPHENS.sub("-", m).upper() for m in RE_CVE.findall(text)}


# --- Filtre de pertinence ------------------------------------------------------
# Appliqué uniquement aux sources généralistes marquées "filter": True dans RSS_SOURCES.
# Volontairement LARGE (on préfère un article en trop qu'une faille ou une attaque manquée).
# Un article est gardé si son titre, son résumé ou ses catégories contiennent l'un de ces termes.
RE_FILTER_ROOTS = re.compile(
    r"vuln|faille|flaw|exploit(?!ation)|zero[- ]?day|0[- ]?day|cyber|hack|pirat|malware|malveill|"
    r"ransom|ran[cç]on|phishing|hame[cç]on|spyware|trojan|cheval de troie|botnet|backdoor|"
    r"porte d[ée]rob|rootkit|ver informatique|virus|stealer|keylogger|ddos|d[ée]ni de service|"
    r"breach|leak|fuite|violation de donn|vol de donn|attack|attaqu|intrusion|compromis|"
    r"compromised|s[ée]cur|correctif|espionn|spying|usurpation|arnaque|scam|fraud|spoof|"
    r"credential|identifiant|mot de passe|password|authenti|chiffrement|encrypt|firewall|"
    r"pare-feu|dark ?web|darknet|sabotage|deepfake|rgpd|gdpr|pentest|bug bounty|"
    r"prompt injection|jailbreak|model extraction|guardrail",
    re.IGNORECASE,
)
# Termes courts : correspondance sur mots entiers pour éviter les faux positifs
# (ex. "nist" dans "administration", "dos" dans "dossier").
RE_FILTER_WORDS = _pattern([
    "apt", "rce", "xss", "sqli", "csrf", "ssrf", "mfa", "2fa", "ioc", "edr", "vpn",
    "cve", "cert", "cisa", "anssi", "nist", "patch", "patches", "worm", "wiper", "dos", "c2",
])


def _entry_text(entry) -> str:
    """Titre + résumé (sans HTML) + contenu + catégories de l'article."""
    parts = [entry.get("title") or "", entry.get("summary") or ""]
    for block in entry.get("content") or []:
        if isinstance(block, dict):
            parts.append(block.get("value") or "")
    parts += [t.get("term", "") for t in (entry.get("tags") or []) if hasattr(t, "get")]
    raw = " ".join(p for p in parts if p)
    return html.unescape(re.sub(r"<[^>]+>", " ", raw))[:20_000]


def _short_text(entry) -> str:
    """Titre + résumé + catégories (sans le corps complet) : base du scoring et des CVE.

    Un article long qui cite 15 vieilles CVE ou mentionne « ransomware » en passant
    ne doit pas passer 🔴 ; le filtre de pertinence, lui, garde le texte complet.
    """
    parts = [entry.get("title") or "", entry.get("summary") or ""]
    parts += [t.get("term", "") for t in (entry.get("tags") or []) if hasattr(t, "get")]
    raw = " ".join(p for p in parts if p)
    return html.unescape(re.sub(r"<[^>]+>", " ", raw))[:3_000]


RE_COMMERCIAL = re.compile(
    r"\b(?:black\s?friday|cyber\s?monday|prime\s?day|promo(?:tion)?\s?code|coupon|"
    r"best\s+deal|deal\s+of\s+the\s+day|\d{1,2}\s?%\s?(?:off|de\s+réduction)|"
    r"price\s+drop|buy\s+now|free\s+shipping|robot\s+vacuum|aspirateur|"
    r"vente\s+flash|soldes)\b",
    re.IGNORECASE)


_ECRITURES = (
    ("el", re.compile(r"[\u0370-\u03ff\u1f00-\u1fff]")),
    ("ja", re.compile(r"[\u3040-\u30ff]")),
    ("zh", re.compile(r"[\u4e00-\u9fff]")),
    ("ko", re.compile(r"[\uac00-\ud7af]")),
    ("ru", re.compile(r"[\u0400-\u04ff]")),
    ("ar", re.compile(r"[\u0600-\u06ff]")),
    ("he", re.compile(r"[\u0590-\u05ff]")),
)

_DIACRITIQUES = (
    ("pt", re.compile(r"[ãõ]")),
    ("es", re.compile(r"[ñ¿¡]")),
    ("de", re.compile(r"[ßäöü]")),
    ("fr", re.compile(r"[èêàçœ]")),
    ("it", re.compile(r"[ìòù]")),
)

#: Mots-outils discriminants. Volontairement peu nombreux et sans terme ambigu avec l'anglais.
_LANGUE_MOTS = {
    "fr": frozenset({"les", "des", "une", "aux", "avec", "pour", "dans", "sur", "est",
                       "le", "la", "et", "du", "victime", "attaque"}),
    "es": frozenset({"los", "las", "una", "del", "para", "por", "que", "con"}),
    "pt": frozenset({"uma", "não", "com", "para", "dos", "das", "pelo", "sofre",
                       "ataque", "cibernético"}),
    "it": frozenset({"gli", "una", "della", "con", "per", "che", "dei"}),
    "de": frozenset({"der", "die", "das", "und", "mit", "für", "eine", "nicht"}),
    "nl": frozenset({"het", "een", "van", "met", "voor", "niet", "dat"}),
    "sl": frozenset({"tudi", "ter", "pri", "zaradi", "lahko", "na", "za", "je", "napad"}),
}


def detecter_langue(titre: str) -> str | None:
    """Langue probable d'un titre, ou None s'il est anglais ou indécidable.

    Deux signaux, dans cet ordre : l'écriture (grec, japonais, chinois, coréen, cyrillique,
    arabe, hébreu) qui ne laisse aucun doute, puis les mots-outils et les diacritiques pour les
    langues latines. Aucun dictionnaire complet : il s'agit de dire au lecteur qu'un titre est
    étranger, pas de le traduire.
    """
    for code, motif in _ECRITURES:
        if motif.search(titre):
            return code
    minuscule = titre.lower()
    for code, motif in _DIACRITIQUES:
        if motif.search(minuscule):
            return code
    mots = re.findall(r"[a-zà-ÿ]+", minuscule)
    if len(mots) < 3:
        return None
    scores = {code: sum(1 for mot in mots if mot in locutions)
              for code, locutions in _LANGUE_MOTS.items()}
    meilleur = max(scores, key=lambda code: scores[code])
    return meilleur if scores[meilleur] >= 2 else None


def is_relevant(text: str) -> bool:
    if RE_COMMERCIAL.search(text):
        return False   # une promotion n'est pas une information de veille
    return bool(RE_FILTER_ROOTS.search(text) or RE_FILTER_WORDS.search(text))


# Traduction locale des titres d'avis. Chaque CERT national suit une formule fixe (« Kwetsbaarheid
# verholpen in X », « Podatność w oprogramowaniu X », « Risolte vulnerabilità in X »), donc un
# simple remplacement de locutions suffit. Aucune API, aucun quota, aucune dépendance — et le nom
# du produit reste intact. Les locutions longues passent en premier pour ne pas être tronquées par
# une plus courte.
_TRADUCTIONS: dict[str, dict[str, str]] = {
    "de": {
        "[NEU]": "[NEW]", "[UPDATE]": "[UPDATED]", "[UNGEPATCHT]": "[UNPATCHED]",
        "[kritisch]": "[critical]", "[hoch]": "[high]",
        "[mittel]": "[medium]", "[niedrig]": "[low]",
        "Kritische Sicherheitslücken": "Critical vulnerabilities",
        "Kritische Sicherheitslücke": "Critical vulnerability",
        "Weitere kritische Sicherheitslücke": "Another critical vulnerability",
        "Aktive Ausnutzung": "Active exploitation",
        "aktiv ausgenutzt": "actively exploited",
        "Updates verfügbar": "updates available",
        "Mehrere Schwachstellen ermöglichen": "Multiple vulnerabilities allow",
        "Mehrere Schwachstellen": "Multiple vulnerabilities",
        "Schwachstelle ermöglicht": "Vulnerability allows",
        "Schwachstelle in": "Vulnerability in",
        "Sicherheitslücken": "vulnerabilities",
        "Sicherheitslücke": "vulnerability",
        "Offenlegung von Informationen": "disclosure of information",
        "Preisgabe von Informationen": "exposure of information",
        "Umgehen von Sicherheitsvorkehrungen": "bypass of security controls",
        "Ausführen von beliebigem Code": "arbitrary code execution",
        "beliebigen Code ausführen": "execute arbitrary code",
        "Codeausführung": "code execution",
        "Privilegieneskalation": "privilege escalation",
        "Sicherheitsvorkehrungen": "security controls",
        "Cross-Site-Scripting": "cross-site scripting",
        "Schwachstellen": "vulnerabilities",
        "Schwachstelle": "vulnerability",
        "Denial of Service": "denial of service",
        "Manipulation von Dateien": "file manipulation",
        "Angreifer": "attackers",
        "ermöglicht": "allows",
        "Umgehen": "bypass",
        # Tournures des CERT autrichien et allemand, et de la presse allemande. Rien ici ne
        # transforme une attaque en exploitation : « attackieren » veut dire « attaquer », et
        # le traduire par « exploit » aurait donné six points de score a tout titre d'attaque.
        "Angriffswarnung": "attack warning",
        "Warnung vor Angriffen auf": "warning of attacks on",
        "Angriffswelle gegen": "attack wave against",
        "Angriffe gegen": "attacks against",
        "Angriffe auf": "attacks on",
        "Attacken auf": "attacks on",
        "nicht spezifizierten Angriff": "unspecified attack",
        "verwundbare Anwendungen": "vulnerable applications",
        "Hotfix verfügbar": "hotfix available",
        "wird attackiert": "is attacked",
        "werden attackiert": "are attacked",
        "wird aktiv ausgenutzt": "is actively exploited",
        "werden aktiv ausgenutzt": "are actively exploited",
        "Zero-Day-Lücke": "zero-day flaw",
        "Kritische Lücke": "critical flaw",
        "Lücken in": "flaws in",
        "Lücke in": "flaw in",
        "Lücke": "flaw",
        "Sicherheitsprobleme": "security issues",
        "Jetzt patchen!": "Patch now!",
        "Installationen": "installations",
        "weiterer Frameworks": "other frameworks",
        "Lösungen": "solutions",
        "auf Basis": "based on",
        "attackiert": "attacked",
        "attackieren": "attack",
        "betrifft": "affects",
        "entdeckt": "discovered",
        # Connecteurs, avec espaces pour ne pas casser un nom de produit (« Juniper und Cisco »).
        " und ": " and ",
        " für ": " for ",
        " mit ": " with ",
    },
    "fr": {
        "Multiples vulnérabilités dans les produits": "Multiple vulnerabilities in",
        "Multiples vulnérabilités dans": "Multiple vulnerabilities in",
        "Vulnérabilités dans les produits": "Vulnerabilities in",
        "Vulnérabilité dans les produits": "Vulnerability in",
        "Multiples vulnérabilités": "Multiple vulnerabilities",
        "Vulnérabilités": "Vulnerabilities",
        "Vulnérabilité": "Vulnerability",
        "vulnérabilités": "vulnerabilities",
        "vulnérabilité": "vulnerability",
        " dans les produits ": " in ",
        " dans ": " in ",
        "Alerte": "Alert",
        "Avis": "Advisory",
    },
    "nl": {
        "Kwetsbaarheden verholpen in": "Vulnerabilities fixed in",
        "Kwetsbaarheid verholpen in": "Vulnerability fixed in",
        "Kwetsbaarheden": "Vulnerabilities",
        "Kwetsbaarheid": "Vulnerability",
        "verholpen": "fixed",
        "-producten": " products",
        "producten": "products",
        " in ": " in ",
    },
    "pl": {
        "Podatności w oprogramowaniu": "Vulnerabilities in software",
        "Podatność w oprogramowaniu": "Vulnerability in software",
        "Podatności": "Vulnerabilities",
        "Podatność": "Vulnerability",
        "podatności": "vulnerabilities",
        "podatność": "vulnerability",
        "oprogramowaniu": "software",
    },
    "sl": {
        "Kritične ranljivosti v spletnem strežniku": "Critical vulnerabilities in web server",
        "Kritične ranljivosti v": "Critical vulnerabilities in",
        "Kritična ranljivost v": "Critical vulnerability in",
        "Kritične ranljivosti": "Critical vulnerabilities",
        "Kritična ranljivost": "Critical vulnerability",
        "ranljivosti": "vulnerabilities",
        "ranljivost": "vulnerability",
        "spletnem strežniku": "web server",
        " v ": " in ",
    },
    "sv": {
        "Allvarliga sårbarheter i": "Serious vulnerabilities in",
        "Allvarlig sårbarhet i": "Serious vulnerability in",
        "Kritiska sårbarheter i": "Critical vulnerabilities in",
        "Kritisk sårbarhet i": "Critical vulnerability in",
        "Allvarliga sårbarheter": "Serious vulnerabilities",
        "Allvarlig sårbarhet": "Serious vulnerability",
        "Kritiska sårbarheter": "Critical vulnerabilities",
        "Kritisk sårbarhet": "Critical vulnerability",
        "sårbarheter": "vulnerabilities",
        "sårbarhet": "vulnerability",
        "Uppmaning till": "Call for",
        "Patchtisdag": "Patch Tuesday",
        "veckobrev": "weekly newsletter",
        " i ": " in ",
    },
    "hr": {
        "KRITIČNE RANJIVOSTI": "CRITICAL VULNERABILITIES",
        "Kritične ranjivosti": "Critical vulnerabilities",
        "kritične ranjivosti": "critical vulnerabilities",
        "ranjivosti": "vulnerabilities",
        "ranjivost": "vulnerability",
        "[VAŽNO]": "[IMPORTANT]",
        "Sigurnosna ažuriranja": "Security updates",
        "sigurnosna ažuriranja": "security updates",
        "dostupna": "available",
        "Lažne": "Fake",
        "poruke": "messages",
        "upozorava": "warns",
        " za ": " for ",
    },
    "it": {
        "Risolte vulnerabilità in prodotti": "Vulnerabilities fixed in",
        "Rilevate vulnerabilità in prodotti": "Vulnerabilities found in",
        "Rilevata vulnerabilità in prodotti": "Vulnerability found in",
        "Rilevato sfruttamento attivo in rete della": "Active exploitation detected in the wild for",
        "Rilevato sfruttamento attivo in rete": "Active exploitation detected in the wild",
        "sfruttamento attivo in rete": "active exploitation in the wild",
        "Aggiornamenti di sicurezza per prodotti": "Security updates for",
        "Aggiornamenti di sicurezza per": "Security updates for",
        "Aggiornamenti di sicurezza": "Security updates",
        "Aggiornamento di sicurezza": "Security update",
        "Risolte vulnerabilità": "Vulnerabilities fixed",
        "Rilevate vulnerabilità": "Vulnerabilities found",
        "Rilevata vulnerabilità": "Vulnerability found",
        "Vulnerabilità in prodotti": "Vulnerabilities in",
        "vulnerabilità": "vulnerabilities",
        "Vulnerabilità": "Vulnerabilities",
        " in prodotti": " in",
        "Disponibile": "Available",
        "disponibile": "available",
        # Variantes minuscules : après un nom d'éditeur, le titre reprend en bas de casse
        # (« Adobe: aggiornamenti di sicurezza »). Les locutions longues passent d'abord, donc
        # ces entrées ne tronquent pas les formes capitalisées.
        "aggiornamenti di sicurezza per prodotti": "security updates for",
        "aggiornamenti di sicurezza": "security updates",
        "aggiornamento di sicurezza": "security update",
        "risolte vulnerabilità": "vulnerabilities fixed",
        "rilevate vulnerabilità": "vulnerabilities found",
        "rilevato sfruttamento attivo in rete": "active exploitation detected in the wild",
        "vulnerabilità in prodotti": "vulnerabilities in",
    },
    "no": {
        "Flere kritiske sårbarheter i": "Several critical vulnerabilities in",
        "To kritiske sårbarheter i": "Two critical vulnerabilities in",
        "Microsoft patchetirsdag": "Microsoft Patch Tuesday",
        "Oppdatert varsel:": "Updated advisory:",
        "Sikkerhetsoppdatering tilgjengelig for": "Security update available for",
        "Ny sårbarhet i": "New vulnerability in",
        "observert aktivt utnyttet": "observed actively exploited",
        "Aktivt utnyttelse av": "Active exploitation of",
        "kritiske sårbarheter": "critical vulnerabilities",
        "kritisk sårbarhet": "critical vulnerability",
        "aktivt utnyttet": "actively exploited",
        "sårbarheter": "vulnerabilities",
        "sårbarhet": "vulnerability",
        "tiltak mot": "measures against",
        "deler": "shares",
        " og ": " and ",
    },
    "hu": {
        # Restes fréquents après réécriture : substantifs techniques et mois.
        "futtatókörnyezet": "runtime",
        "rendszereket": "systems",
        "rendszer": "system",
        "termékeket": "products",
        "termékek": "products",
        "szoftvereket": "software",
        "szoftvert": "software",
        "szoftver": "software",
        "hűtésfelügyeleti": "refrigeration control",
        " és a ": " and ",
        " és ": " and ",
        "szeptemberben": "in September",
        "októberben": "in October",
        "novemberben": "in November",
        "decemberben": "in December",
        "januárban": "in January",
        "februárban": "in February",
        "márciusban": "in March",
        "áprilisban": "in April",
        "májusban": "in May",
        "júniusban": "in June",
        "júliusban": "in July",
        "augusztusában": "in August",
    },
    "sk": {
        # Le slovaque suit l'ordre sujet-verbe-objet : une table de mots suffit, contrairement
        # au hongrois. Les formes longues passent d'abord (tri par longueur décroissante).
        "Kritické zraniteľnosti": "Critical vulnerabilities",
        "Kritická zraniteľnosť": "Critical vulnerability",
        "kritické zraniteľnosti": "critical vulnerabilities",
        "kritická zraniteľnosť": "critical vulnerability",
        "VAROVANIE:": "WARNING:",
        "Varovanie:": "Warning:",
        "Útočníci aktívne zneužívajú": "Attackers actively exploit",
        "riadiace systémy": "control systems",
        "chladiarenské": "refrigeration",
        " v jadre ": " in the kernel ",
        "smerovačov": "routers",
        "zraniteľnosti": "vulnerabilities",
        "zraniteľnosť": "vulnerability",
        " a EE": " and EE",
        " v ": " in ",
    },
}

# Les mois apparaissent en clair dans les titres CERT-FR (« 17 novembre 2026 ») et CSIRT Italia
# (« ottobre 2026 ») : sans eux, la traduction laisserait une date à moitié française.
_MOIS: dict[str, dict[str, str]] = {
    "fr": {"janvier": "January", "février": "February", "mars": "March", "avril": "April",
           "mai": "May", "juin": "June", "juillet": "July", "août": "August",
           "septembre": "September", "octobre": "October", "novembre": "November",
           "décembre": "December"},
    "it": {"gennaio": "January", "febbraio": "February", "marzo": "March", "aprile": "April",
           "maggio": "May", "giugno": "June", "luglio": "July", "agosto": "August",
           "settembre": "September", "ottobre": "October", "novembre": "November",
           "dicembre": "December"},
    "de": {"Januar": "January", "Februar": "February", "März": "March", "Mai": "May",
           "Juni": "June", "Juli": "July", "Oktober": "October", "Dezember": "December"},
}

_TERMES = {langue: tuple(sorted(table.items(), key=lambda kv: -len(kv[0])))
           for langue, table in _TRADUCTIONS.items()}

# Certaines langues placent le produit au milieu de la phrase : « Riasztás az NGINX kritikus
# sérülékenységeiről » signifie « Alerte sur les vulnérabilités critiques de NGINX ». Aucune
# substitution de mots ne peut réordonner cela, d'où des motifs qui capturent le produit et le
# replacent dans un gabarit anglais. Les motifs sont essayés avant la table de locutions.
_MOTIFS: dict[str, list[tuple[str, str]]] = {
    "hu": [
        # Les motifs spécifiques passent avant les génériques : « X-t érintő sérülékenységről »
        # doit être reconnu avant « X sérülékenységről », sinon la fin de phrase reste hongroise.
        # La CVE intercalée (« … rendszert érintő CVE-… sérülékenységről ») passe en tête.
        (r"^Riasztás (?:az|a) (.+?) rendszert érintő (CVE-\d{4}-\d+) sérülékenységről$",
         "Alert: vulnerability {1} affecting {0}"),
        (r"^Riasztás (?:az|a) (.+?) kritikus sérülékenységeiről$",
         "Alert: critical vulnerabilities in {0}"),
        (r"^Riasztás (?:az|a) (.+?) kritikus sérülékenységéről$",
         "Alert: critical vulnerability in {0}"),
        (r"^Riasztás (?:az|a) (.+?)(?:-t)? érintő sérülékenységekről$",
         "Alert: vulnerabilities affecting {0}"),
        (r"^Riasztás (?:az|a) (.+?)(?:-t)? érintő sérülékenységről$",
         "Alert: vulnerability affecting {0}"),
        # Variante sans article : « Riasztás Check Point Security Management Server-t érintő … ».
        (r"^Riasztás (.+?)(?:-t)? érintő sérülékenységről$",
         "Alert: vulnerability affecting {0}"),
        (r"^Riasztás (?:az|a) (.+?) sérülékenységről$", "Alert: vulnerability in {0}"),
        (r"^Riasztás (.+?) rendszereket érintő sérülékenységekről$",
         "Alert: vulnerabilities affecting {0} systems"),
        (r"^Riasztás (.+?) rendszert érintő sérülékenységekről$",
         "Alert: vulnerabilities affecting {0}"),
        # « … szoftvereket érintő sérülékenységekről » : le produit précède « szoftverek ».
        (r"^Riasztás (.+?) szoftvereket érintő sérülékenységekről$",
         "Alert: vulnerabilities affecting {0} software"),
        (r"^Riasztás (.+?) szoftvert érintő sérülékenységről$",
         "Alert: vulnerability affecting {0} software"),
        # « Microsoft szoftverek 2026 szeptemberben javított sérülékenységeiről ».
        (r"^Riasztás (.+?) szoftverek (.+?) javított sérülékenységeiről$",
         "Alert: vulnerabilities fixed in {0} software ({1})"),
        (r"^Riasztás (.+?) szoftverek (.+?) javított sérülékenységéről$",
         "Alert: vulnerability fixed in {0} software ({1})"),
        (r"^Riasztás (?:az|a) (.+?) sérülékenységeiről$", "Alert: vulnerabilities in {0}"),
        (r"^Riasztás (?:az|a) (.+?) sérülékenységéről$", "Alert: vulnerability in {0}"),
    ],
    "ro": [
        # DNSC mêle alertes, communiqués et revues hebdomadaires ; le filtre de source ne garde
        # que les lignes « ALERTĂ ». Les motifs ci-dessous réordonnent la formule roumaine.
        (r"^ALERTĂ: Vulnerabilitate critică la nivelul unei biblioteci (.+)$",
         "Alert: critical vulnerability in a {0} library"),
        (r"^ALERTĂ: Vulnerabilități critice identificate (?:la nivelul|în) (.+)$",
         "Alert: critical vulnerabilities identified in {0}"),
        (r"^ALERTĂ: Vulnerabilități critice exploatate activ (?:la nivelul|în) (.+)$",
         "Alert: critical vulnerabilities actively exploited in {0}"),
        (r"^ALERTĂ: Vulnerabilitate critică (?:la nivelul|în) (.+)$",
         "Alert: critical vulnerability in {0}"),
        (r"^ALERTĂ: Vulnerabilități critice (?:la nivelul|în) (.+)$",
         "Alert: critical vulnerabilities in {0}"),
        (r"^ALERTĂ: (.+)$", "Alert: {0}"),
    ],
    "sk": [
        # « Kritická zraniteľnosť TCP v jadre Linux » : la table de mots donnerait « in the
        # kernel Linux » ; le motif replace « kernel » du bon côté.
        (r"^Kritická zraniteľnosť (.+) v jadre Linux$",
         "Critical vulnerability {0} in the Linux kernel"),
        (r"^Kritické zraniteľnosti v jadre Linux$",
         "Critical vulnerabilities in the Linux kernel"),
    ],
}


def translate_title(title: str, langue: str = "de") -> str:
    """Traduit les locutions d'un titre d'avis, sans toucher au nom du produit."""
    # Certains flux laissent des espaces doubles (« identificate  la nivelul NGINX ») : les
    # motifs ne les prévoyaient pas, et la ligne retombait en roumain.
    title = re.sub(r"\s+", " ", title.strip())
    for motif, gabarit in _MOTIFS.get(langue, ()):
        trouve = re.match(motif, title.strip())
        if trouve:
            # Certains gabarits utilisent plusieurs groupes (produit + identifiant CVE). On
            # continue ensuite avec la table de mots : un titre réécrit garde parfois un
            # substantif hongrois au milieu (« PHP futtatókörnyezet »).
            title = gabarit.format(*trouve.groups())
            break
    for source, cible in _TERMES.get(langue, ()):
        if source in title:
            title = title.replace(source, cible)
    for mois, anglais in _MOIS.get(langue, {}).items():
        title = re.sub(rf"\b{mois}\b", anglais, title)
    return title


def translate_german(title: str) -> str:
    """Compatibilité : l'allemand restait le seul cas traduit avant l'ouverture aux autres CERT."""
    return translate_title(title, "de")


ALERTS = "Alerts & Vulnerabilities"
DARKWEB = "Dark web & Ransomware"
NEWS = "News & Media"
INTEL = "Threat Intelligence"
BLOGS = "Blogs & OSINT"
AI_AGENTS = "AI Incidents & Agents"
CATEGORY_ORDER = [ALERTS, AI_AGENTS, DARKWEB, NEWS, INTEL, BLOGS]
#: Cadence attendue par categorie, en jours : au-dela, une source est en retard, pas seulement
#: lente. Un CERT publie quand il a un avis, une source d'intelligence environ une fois par
#: mois ; un seuil unique a quinze jours criait « muette » sur les seconds (VirusTotal, 20 jours).
CADENCE_JOURS = {ALERTS: 14, DARKWEB: 14, NEWS: 7, INTEL: 30, BLOGS: SEUIL_SILENCE_BLOG}
CADENCE_PAR_DEFAUT = 14

#: Cadence propre par source, en jours, quand la mesure la donne plus lente que sa categorie.
#: Mesuree sur les intervalles des vingt derniers billets (1,5 x la mediane, arrondi superieur).
#: Seules les sources plus lentes que leur categorie figurent ici : baisser la cadence d'une
#: source rapide ne ferait qu'ajouter des alertes. Mesure du 11 decembre 2026.
CADENCE_SOURCES = {
    # Dormantes depuis des mois (DFIR : 24 aout ; Embrace The Red : 13 octobre), gardees pour
    # leurs archives : une cadence d'un an les sort du bandeau sans les retirer du code.
    "The DFIR Report": 365,
    "Embrace The Red": 365,
    "Apple Security Research": 180,
    "Detectify Labs": 90,
    "HP Wolf Security": 90,
    "Shielder": 90,
    "Volexity": 90,
    "Kevin Beaumont (Medium)": 60,
    "Objective-See": 60,
    "Ivanti Advisories": 45,
    "Jenkins": 45,
    "Embee Research": 45,
    "JPCERT/CC": 30,
    "NCSC-FI": 30,
    "RIA (Estonia)": 30,
    "Ars Technica (Security)": 30,
    "BleepingComputer": 14,
    "CNIL": 14,
    "CSO Online": 14,
    "CyberScoop": 14,
    "Cybersecurity Dive": 14,
    "Dark Reading": 14,
    "Graham Cluley": 14,
    "Help Net Security": 14,
    "IT-Connect": 14,
    "Infosecurity Magazine": 14,
    "Krebs on Security": 14,
    "Le Monde Informatique Sécurité": 14,
    "Security Affairs": 14,
    "Security.nl": 14,
    "SecurityWeek": 14,
    "TechCrunch (Security)": 14,
    "The Hacker News": 14,
    "The Record": 14,
    "The Register": 14,
    "UnderNews": 14,
    "Wired Security": 14,
    "MITRE ATT&CK": 180,
    "VirusTotal Blog": 45,
    "Oracle Security Alerts": 60,
}


def cadence_source(source: dict) -> int:
    """Jours attendus entre deux publications de cette source.

    Trois niveaux : la table par source (`CADENCE_SOURCES`), puis un `cadence_jours` pose sur
    l'entree, puis la cadence de la categorie. MITRE publie deux versions d'ATT&CK par an, la
    signaler a trente jours serait un faux positif permanent.
    """
    nom = source.get("name")
    if nom in CADENCE_SOURCES:
        return CADENCE_SOURCES[nom]
    propre = source.get("cadence_jours")
    if isinstance(propre, int) and propre > 0:
        return propre
    return CADENCE_JOURS.get(source.get("category"), CADENCE_PAR_DEFAUT)


SOURCE_RANSOMWARE_LIVE = "Ransomware.live"
SOURCE_KEV = "CISA KEV"
SOURCE_GITHUB = "GitHub Advisory"
SOURCE_RANSOMWARE_API = "Ransomware.live (victims)"
SOURCE_HIBP = "Have I Been Pwned"
SOURCE_EUVD = "EUVD (ENISA)"
SOURCE_REDHAT = "Red Hat (CVE)"
SOURCE_NVD = "NVD (éditeurs)"
SOURCE_METASPLOIT = "Metasploit (CVE armées)"
SOURCE_SIEMENS = "Siemens ProductCERT"
SIEMENS_CSAF = "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json"
SOURCE_GCP = "GCP (bulletins)"
SOURCE_ORCA = "Orca AI Incident Archive"
ORCA_REPOSITORY = "https://github.com/Continuum-AI-Corp/Orca-AI-Incident-Archive"
ORCA_API = "https://api.github.com/repos/Continuum-AI-Corp/Orca-AI-Incident-Archive/commits/main"
ORCA_RAW = ("https://raw.githubusercontent.com/Continuum-AI-Corp/"
            "Orca-AI-Incident-Archive/{commit}/dist/incidents.json")
ORCA_LICENSE = "CC BY 4.0"
ORCA_STATE_FILE = "orca_state.json"
ORCA_MAX_RECORDS = 2000
ORCA_MAX_ARTICLES = 8
ORCA_INITIAL_DAYS = 7
# VulnCheck KEV (community, gratuit) : catalogue plus large que CISA, et publie plus tot.
# Le jeton se prend sur console.vulncheck.com ; sans lui le collecteur ne fait rien.
SOURCE_VULNCHECK = "VulnCheck KEV"
VULNCHECK_URL = "https://api.vulncheck.com/v3/backup/vulncheck-kev"
VULNCHECK_FICHIER = "vulncheck_known_exploited_vulnerabilities.json"
#: Le catalogue complet pese ~24 Mo compresses (101 461 412 octets decompresses, mesure du
#: 13 decembre 2026) et grossit : plafond dedie, plus de deux fois la mesure, comme Elastic.
TAILLE_MAX_VULNCHECK = 64_000_000
#: Plafond de la taille **decompressee** du catalogue : le zip borne ci-dessus peut contenir
#: bien plus que ce qu'il pese, et `getinfo` le dit avant la lecture. Mesure du 13 decembre
#: 2026 : 101 461 412 octets decompresses pour ~24 Mo telecharges (facteur 4,2) ; 48 Mo
#: refusaient donc le vrai catalogue a chaque run. Separe du plafond de telechargement pour
#: que les tests puissent eprouver la garde sans faire echouer le telechargement.
TAILLE_MAX_CATALOGUE = 256_000_000
MAX_VULNCHECK = 20
#: Fenetre propre : les dates du catalogue sont souvent a minuit, et la fenetre du rapport
#: (27 h) manquerait un ajout de la veille au soir. Trois jours, comme CISA KEV en a deux.
VULNCHECK_DAYS = _env_int("VULNCHECK_DAYS", 3, 1)
#: Flux des bulletins de sécurité Google Cloud : securite uniquement, mais a part.
#: Toutes les entrees partagent le meme `<updated>` (la reconstruction du flux), le titre est
#: un identifiant, et la date, la severite et les CVE vivent dans le HTML.
GCP_FEED = "https://docs.cloud.google.com/feeds/google-cloud-security-bulletins.xml"
# Cle facultative de l'API PRO (gratuite). Sans elle, le collecteur utilise l'acces anonyme.
RANSOMWARE_API_KEY = _env_str("RANSOMWARE_API_KEY", "")
# Jeton GitHub pour l'API Advisory : 5 000 requetes/heure au lieu de 60, quota partage entre tous
# les runners. Le workflow le fournit via ${{ github.token }}.
GITHUB_TOKEN = _env_str("GITHUB_TOKEN", "", "GH_TOKEN")

# Sources hors flux RSS, collectees par du code dedie. Cette liste fait foi : le total affiche
# s'en deduit, donc ajouter un collecteur sans mettre le compteur a jour devient impossible.
# Red Hat y manquait : `collect_redhat` tournait a chaque passage, mais le total affiche
# (122 + 7) ignorait cette huitieme source. Le test de completude le verifie desormais.
EXTRA_SOURCE_NAMES = (
    SOURCE_KEV, SOURCE_GITHUB, SOURCE_RANSOMWARE_API,
    SOURCE_HIBP, SOURCE_EUVD, SOURCE_REDHAT, SOURCE_NVD, SOURCE_METASPLOIT,
    SOURCE_GCP, SOURCE_SIEMENS, SOURCE_VULNCHECK,
)
EXTRA_SOURCES = len(EXTRA_SOURCE_NAMES)
# Pistes API non câblées ici car elles ne produisent pas des articles RSS :
# CIRCL CVE Search (JSON CVE), Feodo Tracker (IP de C2), GitHub Search (PoC).
# GitHub Advisory, lui, est branché dans collect_github_advisories().

# Une source en erreur n'empêche pas le rapport : elle apparaît dans le bandeau jaune du mail.
RSS_SOURCES = [
    # CERT & autorités. Les titres des CERT non anglophones suivent des formules fixes : la clé
    # « translate » nomme la table de locutions à appliquer (voir _TRADUCTIONS), pour que le flux
    # reste lisible en anglais sans toucher au nom du produit.
    # CERT-FR ne publie qu'un flux utile : le combiné /feed/ contient les mêmes quarante avis que
    # /avis/feed/, et les alertes séparées sont mortes (/alert/feed/ vide, /alerte/feed/ figé en
    # 2024). Déclarer les deux doublait la requête pour un contenu identique.
    {"name": "CERT-FR", "url": "https://cert.cyber.gouv.fr/feed/", "category": ALERTS, "country": "FR", "translate": "fr"},
    # CERT Santé : CERT sectoriel français de la santé. Flux d'avis et non de sensibilisation —
    # chaque entrée porte un produit, un CVE et un correctif — et il comble l'angle « secteur
    # santé » noté plus bas comme absent. Titres « Produit - CVE », donc sans table de traduction.
    # Désactivé temporairement le 18 décembre 2026 : le portail a migré vers esante.gouv.fr
    # et le flux RSS officiel y répond par une page anti-robot Incapsula, pas du XML.
    # Retirer `disabled` quand l'ANS rend le flux de nouveau lisible par le moteur.
    {"name": "CERT Santé (FR)", "url": "https://esante.gouv.fr/rss-alertes-vulnerabilites.xml", "category": ALERTS, "country": "FR", "max": 10, "disabled": True},
    # CERT-FR SCADA : avis ICS du CERT-FR. Flux distinct de /feed/ (un seul lien commun sur
    # dix en soixante jours), il apporte les éditeurs que CISA ICS ne couvre pas toujours
    # (Moxa, Belden, macmon) et suit la même formule française, donc la même table.
    {"name": "CERT-FR SCADA", "url": "https://cert.cyber.gouv.fr/feed/scada/", "category": ALERTS, "country": "FR", "translate": "fr"},
    {"name": "CERT-EU", "url": "https://cert.europa.eu/publications/security-advisories-rss", "category": ALERTS, "country": "EU"},
    {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "category": ALERTS},
    {"name": "NCSC UK", "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "category": ALERTS, "country": "GB"},
    # CSIRT Italia : le flux du CSIRT, hébergé par l'ACN (autorité nationale italienne).
    {"name": "CSIRT Italia", "url": "https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192", "category": ALERTS, "country": "IT", "translate": "it"},
    # CIRCL publie en anglais : aucune traduction à appliquer.
    {"name": "CIRCL (Luxembourg)", "url": "https://www.circl.lu/rss.xml", "category": ALERTS, "country": "LU"},
    # CERT.at : flux « Warnungen », en allemand, même formule que le BSI.
    {"name": "CERT.at", "url": "https://cert.at/cert-at.de.warnings.rss_2.0.xml", "category": ALERTS, "country": "AT", "translate": "de"},
    # NSM : « sårbarhetsvarsler » (alertes de vulnérabilité), en norvégien.
    {"name": "NSM (Norvège)", "url": "https://nsm.no/rss/sarbarhetsvarsler-fra-nsm/", "category": ALERTS, "country": "NO", "translate": "no"},
    # NKI : le flux mêle avis techniques et campagnes de sensibilisation hongroises. « require »
    # ne garde que les titres qui parlent de vulnérabilité (sérülékenység), avant traduction.
    # Adresse déplacée : l'ancienne /figyelmeztetesek/riasztas/ redirige vers /feed/riasztasok/.
    {"name": "NKI (Hongrie)", "url": "https://nki.gov.hu/feed/riasztasok/", "category": ALERTS, "country": "HU", "translate": "hu", "require": "sérülékenység"},
    # DNSC : alertes « ALERTĂ », communiqués et revues hebdomadaires dans le même flux.
    {"name": "DNSC (Roumanie)", "url": "https://dnsc.ro/feed", "category": ALERTS, "country": "RO", "translate": "ro", "require": "ALERTĂ"},
    # SK-CERT : le flux n'existe que sous cette forme encodée (%3F à la place de « ? »), et
    # ses entrées ne portent aucune date — d'où « sans_date », qui les date à l'arrivée.
    {"name": "SK-CERT (Slovaquie)", "url": "https://www.sk-cert.sk/index.html%3Ffeed=rss", "category": ALERTS, "country": "SK", "translate": "sk", "require": "zraniteľn", "sans_date": True},
    # INCIBE : titres espagnols, mais chaque entrée porte son titre anglais dans la description.
    {"name": "INCIBE-CERT (Espagne)", "url": "https://www.incibe.es/en/incibe-cert/alerta-temprana/avisos/feed", "category": ALERTS, "country": "ES", "english_title": True},
    # NCSC Ireland publie ses avis en anglais, avec les CVE : aucune traduction à appliquer.
    {"name": "NCSC Ireland", "url": "https://www.ncsc.gov.ie/news/alerts.rss", "category": ALERTS, "country": "IE"},
    # NCSC-FI existe en finnois et en anglais : on prend l'anglais, aucun entretien de traduction.
    {"name": "NCSC-FI", "url": "https://www.kyberturvallisuuskeskus.fi/feed/rss/en", "category": ALERTS, "country": "FI"},
    {"name": "JPCERT/CC", "url": "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf", "category": ALERTS},
    {"name": "CERT/CC", "url": "https://kb.cert.org/vuls/atomfeed/", "category": ALERTS},
    # /fr/rss.xml répond encore 200 mais reste figé au 26 août 2025 (six entrées mortes, deux
    # langues mélangées) ; /fr/rss porte les dix dernières actualités. Un 200 ne prouve pas
    # qu'un flux vit : audit_sortie voyait Safeonweb à 470 jours sans nouvel article.
    {"name": "Safeonweb (Belgique)", "url": "https://safeonweb.be/fr/rss", "category": ALERTS, "country": "BE", "translate": "fr"},
    {"name": "CCB Belgique", "url": "https://ccb.belgium.be/advisories.xml", "category": ALERTS, "country": "BE"},
    {"name": "NCSC-NL", "url": "https://advisories.ncsc.nl/rss/advisories", "category": ALERTS, "country": "NL", "translate": "nl"},
    {"name": "CERT Polska", "url": "https://cert.pl/rss.xml", "category": ALERTS, "country": "PL", "translate": "pl"},
    {"name": "BSI CERT-Bund", "url": "https://wid.cert-bund.de/content/public/securityAdvisory/rss", "category": ALERTS, "country": "DE", "translate": "de", "max": 30},
    {"name": "CERT-SE", "url": "https://www.cert.se/feed", "category": ALERTS, "country": "SE", "translate": "sv"},
    {"name": "CERT.hr", "url": "https://www.cert.hr/feed/", "category": ALERTS, "country": "HR", "translate": "hr"},
    {"name": "SI-CERT", "url": "https://www.cert.si/feed/", "category": ALERTS, "country": "SI", "translate": "sl"},
    {"name": "Full Disclosure", "url": "https://seclists.org/rss/fulldisclosure.rss", "category": ALERTS},
    {"name": "SANS ISC Diary", "url": "https://isc.sans.edu/rssfeed.xml", "category": ALERTS},
    # Vulnérabilités / exploits / avis fournisseurs
    {"name": "FortiGuard PSIRT", "url": "https://filestore.fortinet.com/fortiguard/rss/ir.xml", "category": ALERTS},
    {"name": "Microsoft MSRC", "url": "https://api.msrc.microsoft.com/update-guide/rss", "category": ALERTS, "max": 10},
    {"name": "Palo Alto Advisories", "url": "https://security.paloaltonetworks.com/rss.xml", "category": ALERTS},
    {"name": "Cisco PSIRT", "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", "category": ALERTS},
    {"name": "CIS Advisories", "url": "https://www.cisecurity.org/feed/advisories", "category": ALERTS},
    # Deux avis retenus du depot dnlongen/Infosec-News (11 decembre 2026).
    {"name": "Splunk Security Announcements",
     "url": "https://advisory.splunk.com/feed.xml", "category": ALERTS},
    {"name": "Oracle Security Alerts",
     "url": "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml",
     "category": ALERTS},
    # Cinq avis et alertes retenus du depot phretor/infosec-opml (11 decembre 2026).
    {"name": "Canadian Centre for Cyber Security",
     "url": "https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en",
     "category": ALERTS},
    {"name": "NHS Digital Cyber Alerts",
     "url": "https://digital.nhs.uk/feed/cyber-alerts-feed.xml", "category": ALERTS},
    {"name": "Linux kernel CVE announcements",
     "url": "https://lore.kernel.org/linux-cve-announce/new.atom", "category": ALERTS},
    {"name": "Kaspersky ICS CERT", "url": "https://ics-cert.kaspersky.com/feed/", "category": ALERTS},
    {"name": "RIA (Estonia)", "url": "https://www.ria.ee/en/rss-feeds/rss.xml", "category": ALERTS,
     "country": "EE"},
    # Ivanti : un bulletin mensuel qui recense les correctifs par produit, sans CVE dans le
    # résumé du flux. Le titre est générique, le détail est dans la page liée. Il n'entre dans
    # le mode alerte que si « Ivanti » est dans le périmètre de l'utilisateur (nom de source).
    {"name": "Ivanti Advisories", "url": "https://www.ivanti.com/blog/topics/security-advisory/rss", "category": ALERTS},
    # Ubuntu publie des avis numerotes USN, en anglais, avec la version corrigee.
    {"name": "Ubuntu (USN)", "url": "https://ubuntu.com/security/notices/rss.xml", "category": ALERTS},
    {"name": "oss-security", "url": "https://seclists.org/rss/oss-sec.rss", "category": ALERTS, "filter": True},
    {"name": "Chrome Releases", "url": "https://feeds.feedburner.com/GoogleChromeReleases", "category": ALERTS, "filter": True, "max": 5},
    {"name": "GitLab", "url": "https://docs.gitlab.com/releases/patch-releases.xml", "category": ALERTS},
    {"name": "Jenkins", "url": "https://www.jenkins.io/security/advisories/rss.xml", "category": ALERTS},
    # Agregateur d'exploits : prend le relais d'Exploit-DB, dont le flux ne bouge plus qu'une fois par quinzaine.
    {"name": "Sploitus", "url": "https://sploitus.com/rss", "category": ALERTS, "age_cap": True},
    # OT / ICS : seul canal couvrant les automates, que les CERT generalistes ne traitent pas.
    {"name": "CISA ICS Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml", "category": ALERTS},
    {"name": "CVEfeed", "url": "https://cvefeed.io/rssfeed/latest.xml", "category": ALERTS, "max": 5},
    {"name": "Zero Day Initiative", "url": "https://www.zerodayinitiative.com/rss/published/", "category": ALERTS},
    {"name": "Exploit-DB", "url": "https://www.exploit-db.com/rss.xml", "category": ALERTS},
    # Dark web / ransomware
    {"name": SOURCE_RANSOMWARE_LIVE, "url": "https://ransomware.live/cyberattacks.xml", "multilingue": True, "category": DARKWEB},
    # RansomLook (CC BY 4.0) : agrege les blogs de groupes, forums et canaux Telegram publics.
    {"name": "RansomLook", "url": "https://www.ransomlook.io/rss.xml", "category": DARKWEB},
    # Flux thématisés : ils sont collectés avant les flux généralistes des mêmes sites, donc
    # l'article ransomware est rattaché à cette rubrique et le doublon est écarté plus loin.
    {"name": "Help Net Security (Ransomware)", "url": "https://www.helpnetsecurity.com/tag/ransomware/feed/", "category": DARKWEB},
    {"name": "CyberScoop (Ransomware)", "url": "https://cyberscoop.com/tag/ransomware/feed/", "category": DARKWEB},
    {"name": "FrenchBreaches", "url": "https://frenchbreaches.com/feed.xml", "category": DARKWEB, "country": "FR"},
    {"name": "Databreaches.net", "url": "https://databreaches.net/feed/", "category": DARKWEB},
    # Autorite francaise : sanctions RGPD et suites des fuites de donnees.
    {"name": "CNIL", "url": "https://www.cnil.fr/fr/rss.xml", "category": NEWS, "country": "FR",
     # Un regulateur publie des sanctions et des guides : seules les premieres nous parlent.
     "require_any": ["sanction", "amende", "mise en demeure", "violation", "fuite",
                      "piratage", "atteinte", "plainte", "condamne"]},
    # Ventes de bases revendiquees, souvent publiees avant toute confirmation : poids modere.
    {"name": "Dark Web Informer", "url": "https://darkwebinformer.com/rss/", "category": DARKWEB},
    # Actualités & médias
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "category": NEWS},
    {"name": "Cybersecurity Dive", "url": "https://www.cybersecuritydive.com/feeds/news/", "category": NEWS},
    {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "category": NEWS},
    {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "category": NEWS},
    {"name": "The Record", "url": "https://therecord.media/feed", "category": NEWS},
    {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/", "category": NEWS},
    # Dark Reading ne publie plus de flux par rubrique (tous en 404) : le flux global est filtre
    # sur les mots-cles pour ecarter les sujets carriere/gouvernance, comme le faisait la rubrique.
    {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml", "category": NEWS, "filter": True},
    {"name": "Help Net Security", "url": "https://www.helpnetsecurity.com/feed/", "category": NEWS},
    {"name": "CyberScoop", "url": "https://cyberscoop.com/feed/", "category": NEWS},
    {"name": "Security Affairs", "url": "https://securityaffairs.com/feed", "category": NEWS},
    {"name": "Wired Security", "url": "https://www.wired.com/feed/category/security/latest/rss", "category": NEWS},
    {"name": "CSO Online", "url": "https://www.csoonline.com/feed/", "category": NEWS},
    {"name": "UnderNews", "url": "https://www.undernews.fr/feed", "category": NEWS},
    {"name": "Le Monde Informatique Sécurité", "url": "https://www.lemondeinformatique.fr/flux/cybersecurite-conformite.xml", "category": NEWS},
    {"name": "IT-Connect", "url": "https://www.it-connect.fr/feed/", "category": NEWS, "filter": True},
            {"name": "Ars Technica (Security)", "url": "https://arstechnica.com/tag/security/feed/", "category": NEWS, "filter": True},
        {"name": "TechCrunch (Security)", "url": "https://techcrunch.com/tag/cybersecurity/feed/", "category": NEWS, "filter": True, "max": 5},
    {"name": "Graham Cluley", "url": "https://www.grahamcluley.com/feed/", "category": NEWS},
    {"name": "Security.nl", "url": "https://www.security.nl/rss/headlines.xml", "category": NEWS, "country": "NL"},
    {"name": "The Register", "url": "https://api.theregister.com/api/v1/article?orderBy=published&site_id=2&remapper=rss&content=node", "category": NEWS},
    {"name": "Infosecurity Magazine", "url": "https://www.infosecurity-magazine.com/rss/news/", "category": NEWS},
    # Threat intelligence / recherche
    {"name": "Google Project Zero", "url": "https://projectzero.google/feed.xml", "category": INTEL},
    # VulnCheck : recherche offensive (exploitation, chasse aux IOC, analyse produit). Le flux
    # porte aussi des billets corporate ; ils restent rares, et `filter` ne les écarterait pas
    # (le nom de l'éditeur contient « vuln »).
    {"name": "VulnCheck", "url": "https://www.vulncheck.com/feed/blog/atom.xml", "category": INTEL},
    {"name": "Google Security Blog", "url": "https://blog.google/innovation-and-ai/technology/safety-security/rss/", "category": INTEL},
    {"name": "VirusTotal Blog", "url": "https://blog.virustotal.com/feeds/posts/default", "category": INTEL},
    # Mandiant a rejoint Google Cloud : mandiant.com redirige, le flux vit chez FeedBurner.
    {"name": "Mandiant (GTIG)", "url": "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v", "category": INTEL},
    {"name": "Kubernetes Blog", "url": "https://kubernetes.io/feed.xml", "category": INTEL},
    {"name": "Malwarebytes Labs", "url": "https://www.malwarebytes.com/blog/feed/index.xml", "category": INTEL},
    # Cloud, supply chain et réseau : trois angles que les éditeurs de sécurité ne couvrent pas.
    {"name": "AWS Security Blog", "url": "https://aws.amazon.com/blogs/security/feed/", "category": INTEL},
    # Secteur santé et plateforme macOS : deux angles absents, tous deux anglophones.
    {"name": "HIPAA Journal", "url": "https://www.hipaajournal.com/feed/", "category": INTEL},
    {"name": "Objective-See", "url": "https://objective-see.org/rss.xml", "category": INTEL},
    {"name": "Snyk", "url": "https://snyk.io/blog/feed/", "category": INTEL},
    {"name": "Cloudflare Blog", "url": "https://blog.cloudflare.com/rss/", "category": INTEL},
    {"name": "Bitdefender Labs", "url": "https://www.bitdefender.com/nuxt/api/en-us/rss/labs/", "category": INTEL},
    {"name": "Qualys", "url": "https://blog.qualys.com/feed", "category": INTEL},
    {"name": "Unit 42 (Palo Alto)", "url": "https://unit42.paloaltonetworks.com/feed/", "category": INTEL},
    {"name": "Securelist (Kaspersky)", "url": "https://securelist.com/feed/", "category": INTEL},
    {"name": "Sekoia", "url": "https://www.sekoia.com/blog/rss.xml", "category": INTEL},
    {"name": "Check Point Research", "url": "https://research.checkpoint.com/feed/", "category": INTEL},
    {"name": "Rapid7", "url": "https://www.rapid7.com/rss.xml", "category": INTEL},
    {"name": "Proofpoint", "url": "https://www.proofpoint.com/us/threat-insight-blog.xml", "category": INTEL},
    {"name": "Group-IB", "url": "https://www.group-ib.com/feed/blogfeed/", "category": INTEL},
    # Deux éditeurs absents de la liste : X-Force (IBM) et AhnLab/ASEC. Le flux IBM est le
    # sous-flux « Threat Intelligence » de security.com (/221), celui que la page déclare ;
    # /rss/v1/blogs/rss.xml sans suffixe couvre tout le blog, publicité comprise.
    {"name": "IBM Security", "url": "https://www.security.com/rss/v1/blogs/rss.xml/221", "category": INTEL},
    {"name": "ASEC (AhnLab)", "url": "https://asec.ahnlab.com/en/feed/", "category": INTEL},
    {"name": "Wiz", "url": "https://www.wiz.io/feed/rss.xml", "category": INTEL},
    {"name": "ReversingLabs", "url": "https://www.reversinglabs.com/blog/rss.xml", "category": INTEL},
    {"name": "watchTowr Labs", "url": "https://labs.watchtowr.com/rss/", "category": INTEL},
    {"name": "Cisco Talos", "url": "https://blog.talosintelligence.com/rss/", "category": INTEL},
    {"name": "Microsoft Security", "url": "https://www.microsoft.com/en-us/security/blog/feed/", "category": INTEL},
    {"name": "The DFIR Report", "url": "https://thedfirreport.com/feed/", "category": INTEL},
    {"name": "SentinelOne Labs", "url": "https://www.sentinelone.com/labs/feed/", "category": INTEL},
    {"name": "Elastic Security Labs", "url": "https://www.elastic.co/security-labs/rss/feed.xml",
     "category": INTEL, "taille_max": 12_000_000},
    {"name": "Recorded Future", "url": "https://www.recordedfuture.com/feed/", "category": INTEL},
    {"name": "Zscaler ThreatLabz (Red Canary)",
     "url": "https://www.zscaler.com/blogs/feeds/security-research", "category": INTEL},
    # Onze sources retenues apres examen du depot iNadeemDev/cyber-threat-intel-rss-feeds
    # (11 decembre 2026) : vivantes, dates presentes, recherche propre. Les agregateurs
    # (Cyber Security News, GBHackers) sont ecartes : ils recontrent les editeurs deja suivis.
    {"name": "Symantec (Broadcom)", "url": "https://sed-cms.broadcom.com/rss/v1/blogs/rss.xml", "category": INTEL},
    {"name": "HP Wolf Security", "url": "https://threatresearch.ext.hp.com/feed/", "category": INTEL},
    {"name": "Moonlock", "url": "https://moonlock.com/feed", "category": INTEL},
    {"name": "Silent Push", "url": "https://www.silentpush.com/feed/", "category": INTEL},
    {"name": "Cyble", "url": "https://cyble.com/feed/", "category": INTEL},
    {"name": "SOCRadar", "url": "https://socradar.io/feed/", "category": INTEL},
    {"name": "ThreatMon", "url": "https://threatmon.io/feed/", "category": INTEL},
    {"name": "Cofense", "url": "https://cofense.com/feed", "category": INTEL},
    {"name": "Forescout", "url": "https://www.forescout.com/feed/", "category": INTEL},
    {"name": "Darktrace", "url": "https://www.darktrace.com/blog/rss.xml", "category": INTEL},
    {"name": "Morphisec", "url": "https://www.morphisec.com/feed/?post_type=blog", "category": INTEL},
    # Huit sources retenues apres examen du depot zer0yu/CyberSecurityRSS (11 decembre 2026) :
    # recherche propre, en anglais, dates presentes. Les flux chinois et les agregateurs du
    # depot sont ecartes (voir SOURCES.md).
    {"name": "Trail of Bits", "url": "https://blog.trailofbits.com/index.xml", "category": INTEL},
    {"name": "Quarkslab", "url": "https://blog.quarkslab.com/feeds/all.rss.xml", "category": INTEL},
    {"name": "Telekom Security", "url": "https://github.security.telekom.com/atom.xml", "category": INTEL},
    {"name": "Praetorian", "url": "https://www.praetorian.com/blog/feed", "category": INTEL},
    {"name": "Fuzzing Labs", "url": "https://webassembly-security.com/feed/", "category": INTEL},
    {"name": "InfoStealers", "url": "https://www.infostealers.com/learn-info-stealers/feed", "category": INTEL},
    {"name": "Kevin Beaumont (Medium)", "url": "https://medium.com/feed/@networksecurity", "category": INTEL},
    {"name": "Binary Ninja", "url": "https://binary.ninja/feed.xml", "category": INTEL},
    # Trois sources retenues du depot thehappydinoa/awesome-threat-intel-rss (11 decembre 2026).
    {"name": "SOC Prime", "url": "https://socprime.com/blog/feed/", "category": INTEL},
    {"name": "0patch Blog", "url": "https://0patch.com/rss.xml", "category": INTEL},
    # Dix-sept sources retenues du depot phretor/infosec-opml (11 decembre 2026).
    {"name": "Flashpoint", "url": "https://flashpoint.io/blog/feed/", "category": INTEL},
    {"name": "F5 Labs", "url": "https://www.f5.com/labs/rss-feeds/all.xml", "category": INTEL},
    {"name": "SpecterOps", "url": "https://specterops.io/feed/", "category": INTEL},
    {"name": "Datadog Security Labs", "url": "https://securitylabs.datadoghq.com/rss/feed.xml", "category": INTEL},
    {"name": "WithSecure", "url": "https://www.withsecure.com/feed/", "category": INTEL},
    {"name": "LevelBlue SpiderLabs", "url": "https://www.levelblue.com/blogs/spiderlabs-blog/rss.xml", "category": INTEL},
    {"name": "Nextron Systems", "url": "https://www.nextron-systems.com/feed/", "category": INTEL},
    {"name": "Adversa AI", "url": "https://adversa.ai/rss.xml", "category": INTEL},
    {"name": "Apple Security Research", "url": "https://security.apple.com/blog/feed.rss", "category": INTEL},
    {"name": "OpenSSF", "url": "https://openssf.org/feed/", "category": INTEL},
    {"name": "Shielder", "url": "https://www.shielder.com/blog/index.xml", "category": INTEL},
    {"name": "SecureLayer7", "url": "https://blog.securelayer7.net/feed/", "category": INTEL},
    {"name": "Uptycs", "url": "https://www.uptycs.com/blog/rss.xml", "category": INTEL},
    {"name": "runZero", "url": "https://www.runzero.com/blog/index.xml", "category": INTEL},
    {"name": "Embee Research", "url": "https://www.embeeresearch.io/rss/", "category": INTEL},
    {"name": "Resecurity", "url": "https://www.resecurity.com/feed", "category": INTEL},
    {"name": "Criminal IP", "url": "https://blog.criminalip.io/feed/", "category": INTEL},
    # Quatre sources retenues du depot cudeso/OPML-Security-Feeds (11 decembre 2026).
    {"name": "Stormshield", "url": "https://www.stormshield.com/feed/", "category": INTEL},
    {"name": "Detectify Labs", "url": "https://detectify.com/blog/category/labs/feed", "category": INTEL},
    {"name": "AttackIQ", "url": "https://attackiq.com/blog/feed/", "category": INTEL},
    # ATT&CK sort deux versions par an (avril et octobre) : cadence propre de 180 jours.
    {"name": "MITRE ATT&CK", "url": "https://medium.com/feed/mitre-attack", "category": INTEL},
    # Quatre sources retenues du depot ransomfeed/cyber-news (11 decembre 2026).
    {"name": "TrustedSec", "url": "https://www.trustedsec.com/feed.rss", "category": INTEL},
    {"name": "Bishop Fox", "url": "https://bishopfox.com/feeds/blog.rss", "category": INTEL},
    {"name": "Compass Security", "url": "https://blog.compass-security.com/feed/", "category": INTEL},
    {"name": "Embrace The Red", "url": "https://embracethered.com/blog/index.xml", "category": INTEL},
    # Cinq sources retenues du depot dnlongen/Infosec-News (11 decembre 2026).
    {"name": "Huntress", "url": "https://www.huntress.com/blog/rss.xml", "category": INTEL},
    {"name": "Fortinet Threat Research",
     "url": "https://feeds.fortinet.com/fortinet/blog/threat-research", "category": INTEL},
    {"name": "Didier Stevens", "url": "https://blog.didierstevens.com/feed/", "category": INTEL},
    {"name": "Windows Incident Response",
     "url": "https://windowsir.blogspot.com/feeds/posts/default", "category": INTEL},
    {"name": "Cyber Threat Alliance",
     "url": "https://www.cyberthreatalliance.org/feed/", "category": INTEL},
    # Huit sources retenues du depot inneromost/CybeRSS (11 decembre 2026).
    {"name": "NetSPI", "url": "https://www.netspi.com/feed/", "category": INTEL},
    {"name": "FourCore", "url": "https://feeds.feedburner.com/fourcore/84qwrnfiny4", "category": INTEL},
    {"name": "Lenny Zeltser", "url": "https://zeltser.com/rss.xml", "category": INTEL},
    {"name": "JerryGamblin", "url": "https://jerrygamblin.com/feed/", "category": INTEL},
    {"name": "ITRES Labs", "url": "https://labs.itresit.es/feed/", "category": INTEL},
    {"name": "it4sec", "url": "https://it4sec.substack.com/feed", "category": INTEL},
    {"name": "cocomelonc", "url": "https://cocomelonc.github.io/feed.xml", "category": INTEL},
    {"name": "CVE Program Blog", "url": "https://medium.com/feed/@cve_program", "category": INTEL},
    {"name": "GreyNoise", "url": "https://www.greynoise.io/blog/rss.xml", "category": INTEL},
    {"name": "Citizen Lab", "url": "https://citizenlab.ca/feed/", "category": INTEL},
    {"name": "Google Cloud Threat Intelligence", "url": "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", "category": INTEL},
    {"name": "CrowdStrike", "url": "https://www.crowdstrike.com/en-us/blog/feed", "category": INTEL},
    {"name": "Volexity", "url": "https://www.volexity.com/feed/", "category": INTEL},
    {"name": "NVISO Labs", "url": "https://blog.nviso.eu/feed/", "category": INTEL, "country": "BE"},
    {"name": "PortSwigger Research", "url": "https://portswigger.net/research/rss", "category": INTEL},
    {"name": "Hackmageddon", "url": "https://www.hackmageddon.com/feed/", "category": INTEL},
    # Blogs & OSINT
        {"name": "Zataz", "url": "https://www.zataz.com/feed/", "category": BLOGS},
            {"name": "Bellingcat", "url": "https://www.bellingcat.com/feed/", "category": BLOGS},
    {"name": "Risky Business", "url": "https://risky.biz/feeds/risky-business/", "category": BLOGS},
    {"name": "Troy Hunt", "url": "https://www.troyhunt.com/rss/", "category": BLOGS},
    {"name": "Schneier on Security", "url": "https://www.schneier.com/feed/atom/", "category": BLOGS},
    {"name": "DoublePulsar", "url": "https://doublepulsar.com/feed", "category": BLOGS},
    {"name": "Pen Test Partners", "url": "https://www.pentestpartners.com/feed/", "category": BLOGS},
    # infosec.exchange ne publie plus de flux par hashtag ; mastodon.social, si.
    {"name": "Mastodon (infosec)", "url": "https://mastodon.social/tags/infosec.rss", "category": BLOGS, "filter": True, "strong": True, "max": 8},
]

# Le mode alerte parcourait tous les flux : 43 Mo par passage, dont deux tiers pour trois
# hôtes (elastic.co, MSRC, feedburner). L'alerte n'a pas besoin des blogs — elle regarde les
# CERT nationaux, donc tout flux portant un pays, plus trois organismes sans pays qui
# publient des avis techniques. Mesuré : 11,5 Mo par passage au lieu de 43,5.
ALERT_EXTRA = ("CISA Advisories", "JPCERT/CC", "CERT/CC")
ALERT_SOURCES = tuple(source for source in RSS_SOURCES
                      if not source.get("disabled")
                      and (source.get("country") or source["name"] in ALERT_EXTRA))


def sources_alerte() -> tuple[dict, ...]:
    """Flux du mode alerte : les CERT, plus les PSIRT des éditeurs présents dans la stack.

    La liste restreinte aux CERT ramenait le passage de 43 à 11 Mo, mais elle perdait aussi
    les avis Cisco PSIRT et Microsoft MSRC. Mesuré sur un rapport réel : **aucun** des
    articles citant la stack de l'utilisateur ne venait d'une source d'alerte. Les flux dont
    le nom contient un mot de la stack rentrent donc dans l'alerte — les blogs restent
    dehors, ils ne portent pas d'avis — ce qui coûte 3,3 Mo sur 43.
    """
    selection = list(ALERT_SOURCES)
    vus = {source["name"] for source in selection}
    mots: set[str] = set()
    for variantes in STACK_PRODUCTS.values():
        for variante in variantes:
            texte = str(variante).strip().lower()
            if len(texte) > 2:
                mots.add(texte)
                mots.add(texte.split()[0])
    for source in RSS_SOURCES:
        # Seuls les avis comptent : un blog Cisco Talos ou Microsoft Security parle de la
        # stack sans publier de correctif, et n'a rien à faire dans une alerte.
        if source.get("disabled") or source["name"] in vus or source.get("category") != ALERTS:
            continue
        nom = source["name"].lower()
        if any(mot in nom for mot in mots if len(mot) > 2):
            selection.append(source)
            vus.add(source["name"])
    return tuple(selection)

# Lien affiché derrière le nom d'une source : la racine de son site, jamais son flux RSS — ouvrir
# du XML n'aurait aucun intérêt à l'écran.
_SITE_ALIASES = {"wid.cert-bund.de": "https://www.bsi.bund.de/"}


def _site_root(url: str) -> str:
    host = urlsplit(url).netloc
    if host in _SITE_ALIASES:
        return _SITE_ALIASES[host]
    return f"https://{host}/" if host else url


SOURCE_LINKS: dict[str, str] = {s["name"]: _site_root(s["url"]) for s in RSS_SOURCES}
SOURCE_LINKS[SOURCE_KEV] = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
SOURCE_LINKS[SOURCE_GITHUB] = "https://github.com/advisories"
SOURCE_LINKS[SOURCE_RANSOMWARE_API] = "https://www.ransomware.live/"
SOURCE_LINKS[SOURCE_HIBP] = "https://haveibeenpwned.com/"
SOURCE_LINKS[SOURCE_EUVD] = "https://euvd.enisa.europa.eu/"
SOURCE_LINKS[SOURCE_REDHAT] = "https://access.redhat.com/security/"
SOURCE_LINKS[SOURCE_NVD] = "https://nvd.nist.gov/"
SOURCE_LINKS[SOURCE_METASPLOIT] = "https://www.metasploit.com/"
SOURCE_LINKS[SOURCE_GCP] = "https://docs.cloud.google.com/support/bulletins"
SOURCE_LINKS[SOURCE_SIEMENS] = "https://cert-portal.siemens.com/productcert/"
SOURCE_LINKS[SOURCE_VULNCHECK] = "https://www.vulncheck.com/kev"
# Quatre sources vivent chez feedburner : le lien affiche doit mener a leur site, pas a celui
# de The Hacker News (« feeds.feedburner.com » ne dit pas qui publie).
SOURCE_LINKS["The Hacker News"] = "https://thehackernews.com/"
SOURCE_LINKS["Chrome Releases"] = "https://chromereleases.googleblog.com/"
SOURCE_LINKS["Mandiant (GTIG)"] = "https://www.mandiant.com/"
SOURCE_LINKS["FourCore"] = "https://fourcore.io/"

# Pondération des sources (idée reprise de CyberWatch) : 3 = autorité, 2 = recherche,
# 1 = actualité, 0 = blog/OSINT. Le score final est ajusté dans collect_rss.
SOURCE_WEIGHTS = {
    "CERT-FR": 3, "CERT-FR SCADA": 3, "CERT-EU": 3, "CISA Advisories": 3,
    "NCSC UK": 3, "JPCERT/CC": 3, "CCB Belgique": 3,
    "CERT/CC": 3,
    "CSIRT Italia": 3, "CIRCL (Luxembourg)": 3, "CERT.at": 3,
    "NSM (Norvège)": 3, "NCSC-FI": 3,
    "CERT Santé (FR)": 3, "NKI (Hongrie)": 3, "DNSC (Roumanie)": 3,
    "SK-CERT (Slovaquie)": 3, "INCIBE-CERT (Espagne)": 3, "NCSC Ireland": 3,
    "NCSC-NL": 3, "CERT Polska": 3,
    "BSI CERT-Bund": 3, "CERT-SE": 3, "CERT.hr": 3, "SI-CERT": 3, "Full Disclosure": 2,
    "Safeonweb (Belgique)": 2, "SANS ISC Diary": 2,
    "FortiGuard PSIRT": 3, "Microsoft MSRC": 3, "Palo Alto Advisories": 3,
    "Cisco PSIRT": 3, "Ivanti Advisories": 3, "oss-security": 2, "Chrome Releases": 2,
    "GitLab": 3, "Jenkins": 3, "Sploitus": 2,
    "Ubuntu (USN)": 3, "Red Hat (CVE)": 3,
    "CVEfeed": 2, "Zero Day Initiative": 3, "Exploit-DB": 2,
    "Ransomware.live": 1, "Help Net Security (Ransomware)": 1,
    "Ransomware.live (victims)": 2,
    "Have I Been Pwned": 2, "EUVD (ENISA)": 3,
    "NVD (éditeurs)": 3,
    "Metasploit (CVE armées)": 3,
    "GCP (bulletins)": 3,
    "RansomLook": 2,
    "CyberScoop (Ransomware)": 2, "FrenchBreaches": 2,
    "Databreaches.net": 2, "CNIL": 1, "Dark Web Informer": 2,
    "GitHub Advisory": 3, "CISA KEV": 3,
    "BleepingComputer": 1, "The Hacker News": 1, "Krebs on Security": 2,
    "Cybersecurity Dive": 2,
    "The Record": 2, "SecurityWeek": 1, "Dark Reading": 2, "Help Net Security": 1,
    "CyberScoop": 2, "Security Affairs": 1, "Wired Security": 1,
    "CSO Online": 1, "UnderNews": 1,
    "Le Monde Informatique Sécurité": 1, "IT-Connect": 1, 
    "Ars Technica (Security)": 1, "TechCrunch (Security)": 1,
    "Graham Cluley": 2, "Security.nl": 1, "The Register": 2,
    "Infosecurity Magazine": 1,
    "Google Project Zero": 3, "VulnCheck": 2, "Unit 42 (Palo Alto)": 3, "Securelist (Kaspersky)": 2,
    "Google Security Blog": 2, "VirusTotal Blog": 2,
    "Bitdefender Labs": 2, "Qualys": 2,
    "Mandiant (GTIG)": 3,
    "CISA ICS Advisories": 3, "Kubernetes Blog": 2, "Malwarebytes Labs": 2,
    "AWS Security Blog": 2, "Snyk": 2, "Cloudflare Blog": 2,
    "HIPAA Journal": 2, "Objective-See": 2,
    "Cisco Talos": 3, "Microsoft Security": 2,
    "The DFIR Report": 3, "SentinelOne Labs": 2,
    "Check Point Research": 3, "Rapid7": 2, "Proofpoint": 3,
    "Group-IB": 3, "IBM Security": 3, "ASEC (AhnLab)": 2,
    "Wiz": 2, "ReversingLabs": 2, "watchTowr Labs": 3,
    "Google Cloud Threat Intelligence": 3, "CrowdStrike": 2, "Volexity": 3,
    "NVISO Labs": 2, "PortSwigger Research": 1, "Hackmageddon": 1,
    "Elastic Security Labs": 2, "Sekoia": 2, "Recorded Future": 2,
    "Zscaler ThreatLabz (Red Canary)": 2, "GreyNoise": 2, "Citizen Lab": 2,
    "Symantec (Broadcom)": 2, "HP Wolf Security": 2, "Moonlock": 2, "Silent Push": 2,
    "Cyble": 2, "SOCRadar": 2, "ThreatMon": 2, "Cofense": 2, "Forescout": 2,
    "Darktrace": 2, "Morphisec": 2,
    "Trail of Bits": 2, "Quarkslab": 2, "Telekom Security": 2, "Praetorian": 2,
    "Fuzzing Labs": 2, "InfoStealers": 2, "Kevin Beaumont (Medium)": 2, "Binary Ninja": 2,
    "CIS Advisories": 2, "SOC Prime": 2, "0patch Blog": 2,
    "Canadian Centre for Cyber Security": 2, "NHS Digital Cyber Alerts": 2,
    "Linux kernel CVE announcements": 2, "Kaspersky ICS CERT": 2, "RIA (Estonia)": 2,
    "Flashpoint": 2, "F5 Labs": 2, "SpecterOps": 2, "Datadog Security Labs": 2,
    "WithSecure": 2, "LevelBlue SpiderLabs": 2, "Nextron Systems": 2, "Adversa AI": 2,
    "Apple Security Research": 2, "OpenSSF": 2, "Shielder": 2, "SecureLayer7": 2,
    "Uptycs": 2, "runZero": 2, "Embee Research": 2, "Resecurity": 2, "Criminal IP": 2,
    "Stormshield": 2, "Detectify Labs": 2, "AttackIQ": 2, "MITRE ATT&CK": 2,
    "TrustedSec": 2, "Bishop Fox": 2, "Compass Security": 2, "Embrace The Red": 2,
    "Huntress": 2, "Fortinet Threat Research": 2, "Didier Stevens": 2,
    "Windows Incident Response": 2, "Cyber Threat Alliance": 2,
    "Splunk Security Announcements": 3, "Oracle Security Alerts": 3,
    "NetSPI": 2, "FourCore": 2, "Lenny Zeltser": 2, "JerryGamblin": 2,
    "ITRES Labs": 2, "it4sec": 2, "cocomelonc": 2, "CVE Program Blog": 2,
    "Zataz": 1, 
    "Bellingcat": 1, "Risky Business": 2, "Troy Hunt": 2,
    "Schneier on Security": 1, "DoublePulsar": 2, "Pen Test Partners": 1,
    "Mastodon (infosec)": 1,
}

# Les avis OT de Siemens valent une alerte fournisseur : le flux RSS repond 403, mais le flux
# CSAF publie le meme contenu en JSON.
SOURCE_WEIGHTS[SOURCE_SIEMENS] = 3
# Meme poids que CISA KEV : une exploitation confirmee, avec preuve et date.
SOURCE_WEIGHTS[SOURCE_VULNCHECK] = 3


def _normaliser_titre(titre: str) -> str:
    """Un titre tient sur une ligne : retours et indentation d'un flux ne sont pas du sens.

    Le rendu texte, la synthese de l'application et le PDF relisent le rapport ligne par
    ligne. Un <title> replie pouvait ainsi ressembler a une priorite, une URL ou une section.
    """
    return re.sub(r"\s+", " ", str(titre or "")).strip()


@dataclass
class Article:
    source: str
    title: str
    link: str
    date: datetime
    category: str = ALERTS
    detail: str = ""
    tags: str = ""
    score: int = 0
    severity: str = ""
    countries: tuple[str, ...] = ()                    # pays de l'empreinte IBM cités
    stack: tuple[str, ...] = ()                        # produits de ta stack cités (Box, Slack…)
    cves: tuple = ()                                   # CVE distinctes citées (titre + résumé)
    ttps: tuple[str, ...] = ()                         # techniques MITRE ATT&CK détectées
    actors: tuple[str, ...] = ()                       # acteurs canoniques détectés
    epss: float | None = None                          # probabilité d'exploitation (0 à 1)
    cvss: float | None = None                          # gravité technique (0 à 10)
    product: str | None = None                         # éditeur et produit visés (issu du CPE NVD)
    corroborated: int = 0                              # sources distinctes ayant couvert la CVE
    corroborated_forts: int = 0                        # dont sources de poids >= 3
    also_covered: list[tuple[str, str]] = field(default_factory=list)  # (source, lien) de la même CVE
    orca: dict = field(default_factory=dict)          # preuve et classement d'une fiche Orca

    def __post_init__(self) -> None:
        # Point unique : tous les collecteurs RSS et API passent par ce constructeur.
        self.title = _normaliser_titre(self.title)


# --- Mémoire des articles déjà envoyés --------------------------------------
def load_seen_links() -> list[str]:
    """Liste ORDONNÉE (du plus ancien au plus récent) : permet de tronquer proprement."""
    try:
        data = json.loads(Path(SEEN_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        log.warning("seen.json unreadable (%s): starting from scratch", exc)
        return []
    return [str(x) for x in data] if isinstance(data, list) else []


def _write_json_atomic(path: str | Path, data) -> bool:
    """Écrit un JSON via un fichier temporaire puis os.replace (atomique).

    Le temporaire est unique (`mkstemp`) : deux ecrivains sur le meme fichier ne peuvent plus
    entrelacer leurs octets dans un `path.tmp` commun, ce qui laissait un `seen.json` ou un
    `alertes_envoyees.json` illisible. Le renommage est rendu durable sur POSIX.
    """
    cible = Path(path)
    provisoire = ""
    try:
        fd, provisoire = tempfile.mkstemp(prefix=cible.name + ".", suffix=".tmp", dir=cible.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(provisoire, cible)
        provisoire = ""
        if os.name == "posix":
            # Un systeme de fichiers qui refuse le fsync d'un dossier (CIFS, FUSE, 9p) ne
            # doit pas transformer un remplacement deja effectue en echec.
            with contextlib.suppress(OSError):
                d = os.open(cible.parent, os.O_RDONLY)
                try:
                    os.fsync(d)
                finally:
                    os.close(d)
        return True
    except OSError as exc:
        log.warning("Cannot write %s: %s", cible, exc)
        if provisoire:
            with contextlib.suppress(OSError):
                os.unlink(provisoire)
        return False


def save_seen_links(previous: list[str], new_links: list[str]) -> None:
    known = set(previous)
    merged = previous + [link for link in new_links if link not in known]
    _write_json_atomic(SEEN_FILE, merged[-SEEN_MAX:])


# --- Statistiques historiques (SQLite) --------------------------------------
# Les noms de colonnes restent en français : les bases déjà commitées dans le dépôt
# doivent rester lisibles sans migration.
def open_db() -> sqlite3.Connection | None:
    try:
        conn = sqlite3.connect(DB_FILE)
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS articles (
                lien TEXT PRIMARY KEY, vu_le TEXT NOT NULL, source TEXT, categorie TEXT,
                titre TEXT, score INTEGER, criticite TEXT, nb_cves INTEGER, ransomware INTEGER
            );
            CREATE TABLE IF NOT EXISTS cves (
                cve TEXT PRIMARY KEY, vue_le TEXT NOT NULL, epss REAL, cvss REAL, kev INTEGER DEFAULT 0,
                ransomware INTEGER DEFAULT 0, produit TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_articles_date ON articles(vu_le);
            CREATE INDEX IF NOT EXISTS idx_cves_date ON cves(vue_le);
            CREATE TABLE IF NOT EXISTS meta (
                cle TEXT PRIMARY KEY, valeur TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sources (
                nom TEXT PRIMARY KEY, url TEXT, categorie TEXT, poids INTEGER,
                dernier_ok TEXT, dernier_article TEXT,
                erreurs_consecutives INTEGER DEFAULT 0,
                type_erreur TEXT, derniere_erreur TEXT, total_articles INTEGER DEFAULT 0,
                candidat TEXT
            );
            """
        )
        # Migration : les bases créées par les anciennes versions n'ont pas la colonne « ransomware »
        columns = {row[1] for row in conn.execute("PRAGMA table_info(cves)")}
        if "ransomware" not in columns:
            conn.execute("ALTER TABLE cves ADD COLUMN ransomware INTEGER DEFAULT 0")
            conn.commit()
        # Migration : le produit visé n'était pas stocké avant l'affichage des cibles.
        if "produit" not in columns:
            conn.execute("ALTER TABLE cves ADD COLUMN produit TEXT")
            conn.commit()
        # Migration : la colonne « candidat » n'existait pas avant la recherche d'adresse.
        colonnes_sources = {row[1] for row in conn.execute("PRAGMA table_info(sources)")}
        if "candidat" not in colonnes_sources:
            conn.execute("ALTER TABLE sources ADD COLUMN candidat TEXT")
            conn.commit()
        return conn
    except sqlite3.Error as exc:
        log.warning("Stats database unavailable (%s): report sent without history", exc)
        return None


def meta_get(conn: sqlite3.Connection | None, cle: str) -> str | None:
    """Table clé/valeur minuscule : retient la date du dernier rapport envoyé."""
    if conn is None:
        return None
    try:
        row = conn.execute("SELECT valeur FROM meta WHERE cle = ?", (cle,)).fetchone()
        return row[0] if row else None
    except sqlite3.Error:
        return None


def meta_set(conn: sqlite3.Connection | None, cle: str, valeur: str) -> None:
    if conn is None:
        return
    try:
        conn.execute(
            "INSERT INTO meta (cle, valeur) VALUES (?, ?) "
            "ON CONFLICT(cle) DO UPDATE SET valeur = excluded.valeur", (cle, valeur))
        conn.commit()
    except sqlite3.Error as exc:
        log.warning("Could not store %s: %s", cle, exc)


def marqueur_lu() -> str | None:
    """Jour du dernier rapport, lu dans le marqueur fichier.

    La garde anti-doublon vivait dans `stats.db` seule : une base verrouillee, en lecture seule,
    pleine ou corrompue la faisait echouer ouverte, et deux creneaux le meme jour envoyaient
    deux courriels identiques. Le marqueur est ecrit atomiquement a cote de la base.
    """
    try:
        data = json.loads(Path(MARQUEUR_DERNIERE_VEILLE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    jour = data.get("date")
    return str(jour) if jour else None


def _marquer_journee(conn: sqlite3.Connection | None, jour: str) -> None:
    """Retient le jour envoye : la base, et le marqueur fichier dans tous les cas.

    La base peut manquer (open_db sans connexion) ou refuser l'ecriture (lecture seule, disque
    plein) ; c'est pourquoi le marqueur est ecrit a chaque envoi, et lu quand la base n'a pas le
    jour. Une base en lecture seule qui a deja servi rend la date d'hier, pas `None` : la garde
    compare donc les deux memoires, et un marqueur d'hier ne bloque rien.
    """
    meta_set(conn, META_DERNIERE_VEILLE, jour)
    if not _write_json_atomic(MARQUEUR_DERNIERE_VEILLE, {"date": jour}):
        log.warning("Marqueur %s non ecrit : si la base a aussi refuse l'ecriture, la garde "
                    "n'a plus aucune memoire pour ce jour", MARQUEUR_DERNIERE_VEILLE)


def record_source_results(conn: sqlite3.Connection | None,
                          resultats: dict[str, tuple[bool, str | None, int]]) -> None:
    """Met à jour l'état de chaque source : une ligne par source, écrasée à chaque run.

    `resultats` associe le nom de la source à (succès, message d'erreur, nombre d'articles).
    On ne garde pas d'historique : seul l'état courant et le compteur d'échecs consécutifs
    comptent, et le statut s'en déduit à la lecture.
    """
    if conn is None or not resultats:
        return
    maintenant = datetime.now(timezone.utc).isoformat()
    try:
        for nom, (ok, erreur, nb) in resultats.items():
            source = next((s for s in RSS_SOURCES if s["name"] == nom), None)
            url = source["url"] if source else ""
            categorie = source["category"] if source else ""
            poids = SOURCE_WEIGHTS.get(nom, 0)
            ligne = conn.execute("SELECT erreurs_consecutives, total_articles, dernier_ok, "
                                 "dernier_article FROM sources WHERE nom = ?", (nom,)).fetchone()
            echecs, total, dernier_ok, dernier_article = ligne or (0, 0, None, None)
            deplace = SOURCE_MOVED.get(nom)
            if ok:
                conn.execute(
                    "INSERT INTO sources (nom, url, categorie, poids, dernier_ok, dernier_article,"
                    " erreurs_consecutives, type_erreur, derniere_erreur, total_articles)"
                    " VALUES (?,?,?,?,?,?,0,?,?,?)"
                    " ON CONFLICT(nom) DO UPDATE SET url=excluded.url,"
                    " categorie=excluded.categorie, poids=excluded.poids,"
                    " dernier_ok=excluded.dernier_ok,"
                    " dernier_article=excluded.dernier_article, erreurs_consecutives=0,"
                    " type_erreur=excluded.type_erreur, derniere_erreur=excluded.derniere_erreur,"
                    " total_articles=excluded.total_articles",
                    (nom, url, categorie, poids, maintenant,
                     SOURCE_FRAICHEUR.get(nom) or (maintenant if nb else dernier_article),
                     "deplace" if deplace else None,
                     f"moved to {deplace}" if deplace else None, total + nb))
            else:
                conn.execute(
                    "INSERT INTO sources (nom, url, categorie, poids, dernier_ok, dernier_article,"
                    " erreurs_consecutives, type_erreur, derniere_erreur, total_articles)"
                    " VALUES (?,?,?,?,?,?,1,?,?,?)"
                    " ON CONFLICT(nom) DO UPDATE SET url=excluded.url,"
                    " categorie=excluded.categorie, poids=excluded.poids,"
                    " erreurs_consecutives = sources.erreurs_consecutives + 1,"
                    " type_erreur=excluded.type_erreur, derniere_erreur=excluded.derniere_erreur",
                    (nom, url, categorie, poids, dernier_ok, dernier_article,
                     _error_kind(erreur), (erreur or "")[:300], total))
        conn.commit()
    except sqlite3.Error as exc:
        log.warning("Could not store source state: %s", exc)


def prune_orphan_sources(conn: sqlite3.Connection | None) -> int:
    """Supprime les lignes des sources qui ne sont plus dans le code.

    Sans ça, une source renommée ou retirée garde sa ligne et continue d'apparaître dans le
    bandeau des mois après sa disparition — c'est ce qui est arrivé à « CERT-FR alertes ».
    """
    if conn is None:
        return 0
    connues = tuple(s["name"] for s in RSS_SOURCES)
    if not connues:
        return 0
    try:
        avant = conn.execute("SELECT count(*) FROM sources").fetchone()[0]
        conn.execute("DELETE FROM sources WHERE nom NOT IN (%s)" % ",".join("?" * len(connues)),
                     connues)
        conn.commit()
        return max(0, avant - conn.execute("SELECT count(*) FROM sources").fetchone()[0])
    except sqlite3.Error as exc:
        log.warning("Could not prune orphan sources: %s", exc)
        return 0


def _error_kind(erreur: str | None) -> str:
    """Classe un message d'erreur pour que la lecture n'ait pas à le réanalyser."""
    texte = (erreur or "").lower()
    if "301" in texte or "302" in texte:
        return "deplace"
    if "403" in texte or "429" in texte:
        return "bloque"
    if "404" in texte or "410" in texte:
        return "disparu"
    if "timeout" in texte or "timed out" in texte:
        return "timeout"
    if "vide" in texte or "empty" in texte:
        return "vide"
    return "autre"


def source_statuses(conn: sqlite3.Connection | None, today: datetime) -> list[dict]:
    """État déduit de chaque source : jamais stocké, donc jamais périmé.

    Le silence se juge par rapport au rythme propre de la source : une publication mensuelle
    n'est pas « muette » après vingt jours, alors qu'une source quotidienne l'est après trois.
    """
    if conn is None:
        return []
    try:
        lignes = list(conn.execute(
            "SELECT nom, url, dernier_ok, dernier_article, erreurs_consecutives,"
            " type_erreur, derniere_erreur, total_articles, candidat FROM sources"))
        cadences = {}
        for source, dates in conn.execute(
                "SELECT source, GROUP_CONCAT(DISTINCT substr(vu_le,1,10)) FROM articles"
                " GROUP BY source"):
            jours = sorted({d for d in (dates or "").split(",") if d})
            if len(jours) >= 3:
                ecarts = [(datetime.fromisoformat(b).date() - datetime.fromisoformat(a).date()).days
                          for a, b in zip(jours, jours[1:], strict=False)]
                ecarts = [e for e in ecarts if e > 0]
                if ecarts:
                    cadences[source] = sorted(ecarts)[len(ecarts) // 2]
    except sqlite3.Error:
        return []

    etats = []
    desactivees = {s["name"] for s in RSS_SOURCES if s.get("disabled")}
    for (nom, url, _dernier_ok, dernier_article, echecs, type_erreur, erreur,
         total, candidat) in lignes:
        # Une source volontairement suspendue n'est ni en panne ni a relancer : son ancienne
        # ligne de sante reste en base pour un reactivation future, mais ne doit plus etre
        # comptee, ni affichee dans le bandeau, ni envoyer le moteur chercher une autre URL.
        if nom in desactivees:
            continue
        cadence = cadences.get(nom, 1)
        seuil = max(7, cadence * 3)
        age_article = None
        if dernier_article:
            try:
                age_article = (today.date() - datetime.fromisoformat(dernier_article[:19]).date()).days
            except ValueError:
                age_article = None
        # Un déplacement passe avant tout : le correctif est connu et tient en une ligne d'URL.
        if type_erreur == "deplace":
            statut = "moved"
        elif echecs >= 3:
            statut = "dead"
        elif echecs >= 1 and type_erreur == "bloque":
            statut = "blocked"
        elif echecs >= 1:
            statut = "flaky"
        elif age_article is not None and age_article >= seuil:
            statut = "quiet"
        else:
            statut = "active"
        etats.append({
            "nom": nom, "url": url, "statut": statut, "echecs": echecs,
            "type_erreur": type_erreur, "erreur": erreur, "total": total,
            "age_article": age_article, "cadence": cadence, "candidat": candidat,
        })
    ordre = {"dead": 0, "moved": 1, "blocked": 2, "flaky": 3, "quiet": 4, "active": 5}
    return sorted(etats, key=lambda e: (ordre.get(e["statut"], 9), -(e["echecs"] or 0), e["nom"]))


def feed_search_url(nom: str) -> str:
    """Lien de recherche pour retrouver le flux d'une source que le bot n'a pas suivi.

    La requête utile n'est pas « où est passé X » : un moteur répond mieux au nom exact de la
    source suivi de « RSS feed ». Le suffixe entre parenthèses est retiré, car « Mandiant
    (GTIG) » ne renvoie presque rien alors que « Mandiant » trouve la page en premier.
    """
    propre = re.sub(r"\s*\([^)]*\)\s*$", "", nom).strip() or nom
    return "https://www.google.com/search?q=" + quote_plus(f'"{propre}" RSS feed')


def source_label(etat: dict) -> str:
    """Libellé court d'une source en panne, pour le bandeau.

    Un déplacement affiche la nouvelle adresse : c'est le correctif, autant le donner tel quel.
    """
    nom = etat.get("nom", "?")
    if etat.get("statut") == "moved":
        cible = (etat.get("erreur") or "").replace("moved to ", "").strip()
        return f"{nom} → {cible}" if cible else f"{nom} (moved)"
    if etat.get("candidat"):
        return f"{nom} (dead) → feed found: {etat['candidat']}"
    echecs = etat.get("echecs") or 0
    return f"{nom} ({etat.get('statut')}, {echecs} run{'s' if echecs > 1 else ''})"


def load_cvss_cache(conn: sqlite3.Connection | None) -> dict[str, float]:
    """CVSS déjà connus : évite de ré-interroger le NVD (limité en débit)."""
    if conn is None:
        return {}
    try:
        return {c: float(s) for c, s in conn.execute("SELECT cve, cvss FROM cves WHERE cvss IS NOT NULL")}
    except sqlite3.Error:
        return {}


def load_products(conn: sqlite3.Connection | None) -> dict[str, str]:
    """Produits déjà connus : un CVE vu hier n'a pas besoin d'être réinterrogé pour son CPE."""
    if conn is None:
        return {}
    try:
        return {c: p for c, p in conn.execute(
            "SELECT cve, produit FROM cves WHERE produit IS NOT NULL AND produit != ''")}
    except sqlite3.Error:
        return {}


def store_stats(conn: sqlite3.Connection | None, groups: dict[str, list[Article]],
                infos: dict[str, dict], today: str) -> None:
    if conn is None:
        return
    try:
        articles = [a for v in groups.values() for a in v]
        conn.executemany(
            "INSERT OR IGNORE INTO articles "
            "(lien, vu_le, source, categorie, titre, score, criticite, nb_cves, ransomware) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            [(a.link, today, a.source, a.category, a.title, a.score, a.severity,
              len(a.cves), int("🔥" in a.tags)) for a in articles],
        )
        # La CVE d'une entrée KEV est celle de son titre (la description peut en citer d'autres)
        kev = {c for a in articles if a.source == SOURCE_KEV for c in extract_cves(a.title)}
        ransom = {c for a in articles if a.source == SOURCE_KEV and "🔥" in a.tags
                  for c in extract_cves(a.title)}
        conn.executemany(
            "INSERT INTO cves (cve, vue_le, epss, cvss, kev, ransomware, produit)"
            " VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(cve) DO UPDATE SET "
            "epss=COALESCE(excluded.epss, cves.epss), cvss=COALESCE(excluded.cvss, cves.cvss), "
            "kev=MAX(COALESCE(cves.kev, 0), excluded.kev), "
            "ransomware=MAX(COALESCE(cves.ransomware, 0), excluded.ransomware), "
            "produit=COALESCE(excluded.produit, cves.produit)",
            [(c, today, i.get("epss"), i.get("cvss"), int(c in kev), int(c in ransom),
              i.get("produit")) for c, i in infos.items()],
        )
        cutoff = (datetime.fromisoformat(today) - timedelta(days=DB_RETENTION_DAYS)).date().isoformat()
        conn.execute("DELETE FROM articles WHERE vu_le < ?", (cutoff,))
        # On garde les CVE KEV : elles servent aux rappels et au classement des fournisseurs.
        conn.execute("DELETE FROM cves WHERE vue_le < ? AND COALESCE(kev, 0) = 0", (cutoff,))
        conn.commit()
    except (sqlite3.Error, ValueError) as exc:
        log.warning("Could not store statistics: %s", exc)


def sync_kev(conn: sqlite3.Connection | None, vulns: list[dict]) -> None:
    """Aligne la base sur le catalogue KEV complet.

    Une CVE vue d'abord dans un article puis entrée au KEV est marquée kev=1 (et ransomware=1 si le
    CISA le signale), même si l'entrée KEV elle-même n'a pas été affichée."""
    if conn is None or not vulns:
        return
    try:
        conn.executemany(
            "UPDATE cves SET kev=1, ransomware=MAX(COALESCE(ransomware, 0), ?) WHERE cve=?",
            [(int(v.get("knownRansomwareCampaignUse") == "Known"), str(v["cveID"]).upper())
             for v in vulns if isinstance(v, dict) and v.get("cveID")],
        )
        conn.commit()
    except sqlite3.Error as exc:
        log.warning("KEV synchronization failed: %s", exc)


def _oldest_cve_year(cves) -> int | None:
    """Année de la plus ancienne CVE citée, lue dans l'identifiant (CVE-2022-1234 → 2022)."""
    annees = []
    for cve in cves:
        morceaux = str(cve).split("-")
        if len(morceaux) >= 2 and morceaux[1].isdigit():
            annees.append(int(morceaux[1]))
    return min(annees) if annees else None


def kev_reminders(conn: sqlite3.Connection | None, session: requests.Session, today: str,
                  already_shown: set[str], n: int = REMINDERS_N, max_days: int = REMINDERS_DAYS,
                  min_days: int = REMINDERS_MIN_DAYS,
                  epss_min: float = REMINDERS_EPSS_MIN) -> list[dict]:
    """CVE du KEV vues pour la 1re fois il y a 1 à `max_days` jours et toujours dangereuses.

    « Dangereuse » = EPSS du jour >= epss_min, ou utilisée par des ransomwares. L'EPSS est
    re-téléchargé (il évolue chaque jour). `days` = ancienneté de la 1re mention dans CE rapport."""
    if conn is None:
        return []
    try:
        now = datetime.fromisoformat(today).date()
        start = (now - timedelta(days=max_days)).isoformat()
        rows = conn.execute(
            "SELECT cve, vue_le, COALESCE(ransomware, 0) FROM cves "
            "WHERE kev=1 AND vue_le < ? AND vue_le >= ?", (today, start)).fetchall()
    except (sqlite3.Error, ValueError) as exc:
        log.warning("Reminders unavailable: %s", exc)
        return []
    # « Vue il y a deux jours » n'est pas un rappel : on ne retient que ce qui a déjà vieilli.
    plancher = (now - timedelta(days=min_days)).isoformat()
    rows = [row for row in rows
            if row[0] not in already_shown and str(row[1]) <= plancher]
    if not rows:
        return []
    epss = fetch_epss(session, [cve for cve, _, _ in rows])
    reminders = []
    for cve, seen_on, ransom in rows:
        probability = epss.get(cve)
        if not ransom and (probability is None or probability < epss_min):
            continue
        reminders.append({
            "cve": cve,
            "days": (now - datetime.fromisoformat(seen_on).date()).days,
            "epss": probability,
            "ransomware": bool(ransom),
        })
    reminders.sort(key=lambda r: (r["ransomware"], r["epss"] or 0.0), reverse=True)
    return reminders[:n]


SEUIL_COMPARAISON = 21   # jours d'historique necessaires avant d'afficher un ecart
JOURS_AMORCAGE = 3       # jours ignores au demarrage : la base est vide, tout y est « nouveau »


def _mediane(valeurs: list[int]) -> float:
    """Mediane, pas moyenne : un jour a 375 articles ne doit pas piloter la tendance."""
    if not valeurs:
        return 0.0
    triees = sorted(valeurs)
    milieu = len(triees) // 2
    if len(triees) % 2:
        return float(triees[milieu])
    return (triees[milieu - 1] + triees[milieu]) / 2


def weekly_stats(conn: sqlite3.Connection | None, today: str) -> dict | None:
    """L'activite recente, et un ecart avec le mois precedent seulement s'il veut dire quelque chose.

    Trois precisions qui manquaient :

    - la periode d'amorcage est ignoree. La premiere journee d'une veille qui deduplique compte
      chaque article comme nouveau, parce que la base est vide, puis plus jamais : le 23 novembre
      a 375 articles quand les jours suivants en comptent 116 a 290 ;
    - les totaux sont remplaces par des medianes de la serie quotidienne, un pic isole ne
      deplace donc plus le chiffre ;
    - aucun ecart n'est affiche avant SEUIL_COMPARAISON jours d'historique : comparer une semaine
      a une semaine vide n'est pas une tendance.
    """
    if conn is None:
        return None
    try:
        now = datetime.fromisoformat(today).date()
        d7 = (now - timedelta(days=7)).isoformat()
        d21 = (now - timedelta(days=28)).isoformat()

        def window(start: str, end: str) -> dict:
            total, crit, imp = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(criticite='🔴'),0), COALESCE(SUM(criticite='🟠'),0) "
                "FROM articles WHERE vu_le >= ? AND vu_le < ?", (start, end)).fetchone()
            cves = conn.execute(
                "SELECT COUNT(*) FROM cves WHERE vue_le >= ? AND vue_le < ?", (start, end)).fetchone()[0]
            return {"articles": total, "critical": crit, "important": imp, "cves": cves}

        jours = conn.execute(
            "SELECT vu_le, COUNT(*), COALESCE(SUM(criticite='🔴'),0) FROM articles "
            "GROUP BY vu_le ORDER BY vu_le").fetchall()
        if len(jours) < 2:
            return None

        # La serie utile : tout sauf les premiers jours, qui ne mesurent que le remplissage.
        series = [(jour, n, rouges) for jour, n, rouges in jours][JOURS_AMORCAGE:]
        if not series:
            return None

        recents = [(jour, n, r) for jour, n, r in series if jour >= d7]
        anciens = [(jour, n, r) for jour, n, r in series if d21 <= jour < d7]
        if not recents:
            return None

        jours_actifs = len(series)
        comparable = jours_actifs >= SEUIL_COMPARAISON and len(anciens) >= 7

        total_recent = sum(n for _, n, _ in recents)
        rouges_recent = sum(r for _, _, r in recents)
        stats = {
            "current": window(d7, today),
            "jours_actifs": jours_actifs,
            "age_jours": (now - datetime.fromisoformat(str(jours[0][0])[:10]).date()).days,
            "mediane_recente": _mediane([n for _, n, _ in recents]),
            "part_rouges": (rouges_recent / total_recent) if total_recent else 0.0,
            "comparable": comparable,
            "top": conn.execute(
                "SELECT source, COUNT(*) AS n FROM articles WHERE vu_le >= ? AND vu_le < ? "
                "GROUP BY source ORDER BY n DESC, source LIMIT 3", (d7, today)).fetchall(),
            # Le volume et la valeur sont deux choses : Sploitus et BSI remplissent le rapport,
            # Zero Day Initiative, GitHub Advisory et le KEV fournissent l'essentiel des rouges.
            "cruciales": conn.execute(
                "SELECT source, COUNT(*) AS n FROM articles WHERE vu_le >= ? AND vu_le < ? "
                "AND score >= ? GROUP BY source ORDER BY n DESC, source LIMIT 3",
                (d7, today, CRITICAL_THRESHOLD)).fetchall(),
        }
        if comparable:
            total_ancien = sum(n for _, n, _ in anciens)
            rouges_ancien = sum(r for _, _, r in anciens)
            stats["mediane_ancienne"] = _mediane([n for _, n, _ in anciens])
            stats["part_rouges_ancienne"] = (rouges_ancien / total_ancien) if total_ancien else 0.0
        return stats
    except (sqlite3.Error, ValueError) as exc:
        log.warning("Statistics unavailable: %s", exc)
        return None


def trend_line(stats: dict) -> str:
    """Le niveau, et un ecart seulement s'il repose sur assez d'historique."""
    current = stats["current"]
    prefixe = (f"{current['articles']} items · 🔴 {current['critical']} · "
               f"🟠 {current['important']} · {current['cves']} new CVE")

    mediane = stats.get("mediane_recente") or 0
    if not stats.get("comparable"):
        # Un programme jeune doit dire sa jeunesse plutot que d'inventer une tendance.
        return (f"{prefixe} · {mediane:.0f} items/day (median) · "
                f"{stats.get('age_jours', stats['jours_actifs']) + 1} days of history, "
                f"no comparison yet")

    evolution = ""
    ancienne = stats.get("mediane_ancienne") or 0
    if ancienne:
        evolution = f" ({(mediane - ancienne) / ancienne * 100:+.0f} % vs previous 3 weeks)"
    part = stats.get("part_rouges") or 0
    part_avant = stats.get("part_rouges_ancienne") or 0
    composition = f" · 🔴 {100 * part:.0f} % of items"
    # Un ecart en points n'a pas besoin de denominateur : une base sans aucun rouge reste
    # une base, et passer de 0 % a 30 % est une information.
    if "part_rouges_ancienne" in stats:
        composition += f" ({100 * (part - part_avant):+.0f} points)"
    return f"{prefixe} · {mediane:.0f} items/day (median){evolution}{composition}"


def sources_line(stats: dict) -> str:
    """Qui fournit les alertes, et qui remplit le reste : deux lignes, pas une.

    Une seule ligne « most active sources » designait Sploitus, BSI et The Register, c'est-a-dire
    les plus bavards, en laissant croire que c'etaient les plus utiles. Zero Day Initiative,
    GitHub Advisory et CISA KEV, qui portent la moitie des rouges, n'y apparaissaient jamais.

    Le texte rendu n'est pas echappe : le rapport HTML l'echappe une fois a l'insertion, la
    sortie texte le garde tel quel. L'echapper ici le faisait echapper deux fois dans le
    rapport, et affichait « &amp; » a la place de « & » dans la sortie texte.
    """
    cruciales = ", ".join(f"{s} ({n})" for s, n in stats.get("cruciales") or [])
    prolifiques = ", ".join(f"{s} ({n})" for s, n in stats.get("top") or [])
    morceaux = []
    if cruciales:
        morceaux.append(f"Most critical sources: {cruciales}")
    if prolifiques:
        morceaux.append(f"Most prolific: {prolifiques}")
    return " · ".join(morceaux)


# --- Collecte ----------------------------------------------------------------
def create_session() -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=3,
        backoff_factor=1,
        status_forcelist=(429, 500, 502, 503, 504),
        # Un serveur peut renvoyer Retry-After: 3600 : ne pas bloquer le run une heure.
        respect_retry_after_header=False,
    )
    session.mount("https://", HTTPAdapter(max_retries=retry))
    session.mount("http://", HTTPAdapter(max_retries=retry))
    # Certains pare-feux refusent un client qui n'annonce pas de langue ; c'est sans risque ici.
    session.headers.update({"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9,fr;q=0.6"})
    return session


_local = threading.local()


def thread_session() -> requests.Session:
    """Une session par thread : requests ne garantit pas le partage d'une Session."""
    session = getattr(_local, "session", None)
    if session is None:
        session = _local.session = create_session()
    return session


def analyse_badges(text: str, countries: tuple[str, ...] = ()) -> str:
    """Drapeaux des pays cités, puis les marqueurs de nature (cible, campagne, menace, acteur)."""
    badges = [COUNTRIES[code]["flag"] for code in countries[:MAX_COUNTRY_FLAGS] if code in COUNTRIES]
    if detect_stack(text):
        badges.append("🧰")
    if RE_TARGETS.search(text):
        badges.append("🎯")
    if _positive(RE_CAMPAIGN, text):
        badges.append("⚡")
    if _positive(RE_THREATS, text):
        badges.append("💥")
    if RE_ACTORS.search(text):
        badges.append("🕵️")
    return " ".join(badges)


def _raison_courte(exc: Exception) -> str:
    """Raison lisible d'un échec de source, pour la ligne « sources en erreur » du courriel.

    Le rapport affichait l'exception complète — « HTTPSConnectionPool(host='sploitus.com',
    port=443): Max retries exceeded … Read timed out. (read timeout=15) » — illisible dans un
    mail et sans utilité pour qui le lit. Le détail complet reste dans le journal.
    """
    nom = type(exc).__name__
    texte = str(exc)
    if "Timeout" in nom or "timed out" in texte:
        return "délai dépassé"
    if "SSLError" in nom or "certificate" in texte:
        return "certificat TLS refusé"
    if "ConnectionError" in nom or "Max retries" in texte:
        return "injoignable"
    if "TooManyRedirects" in nom:
        return "redirections en boucle"
    code = re.search(r"\b(4\d\d|5\d\d)\b", texte)
    if code:
        return f"HTTP {code.group(1)}"
    if isinstance(exc, (ValueError, json.JSONDecodeError)):
        return "flux illisible"
    return nom


def lire_borne(reponse, plafond: int | None = None, delai: float | None = None) -> bytes:
    """Corps d'une reponse, borne en taille et en duree ; refuse au-dela du plafond.

    `r.content` charge tout en memoire : un flux hostile, ou un export qui grossit, faisait
    monter le processus a plusieurs Go sans nommer la source fautive. La lecture se fait par
    morceaux et s'arrete au plafond ; un `Content-Length` deja trop grand est refuse avant.
    `delai` borne la duree totale : un serveur qui distille ne tient pas la requete ouverte.
    Une lecture bloquee dans `iter_content` n'est preemptee qu'au delai de la session
    (15 s) : le depassement est borne par `budget` plus ce delai (M-101).
    """
    plafond = TAILLE_MAX_REPONSE if plafond is None else plafond
    budget = DELAI_TOTAL_REPONSE if delai is None else delai
    echeance = time.monotonic() + budget
    entetes = getattr(reponse, "headers", None) or {}
    annonce = str(entetes.get("Content-Length") or "").strip()
    if annonce.isdigit() and int(annonce) > plafond:
        raise ValueError(f"reponse annoncee trop volumineuse ({annonce} octets)")
    morceaux = []
    taille = 0
    for morceau in reponse.iter_content(chunk_size=64 * 1024):
        if time.monotonic() > echeance:
            # requests.Timeout est une RequestException : la couche de collecte la traduit
            # deja en « delai depasse ».
            raise requests.Timeout(f"corps trop lent (> {budget} s)")
        if not morceau:
            continue
        taille += len(morceau)
        if taille > plafond:
            raise ValueError(f"reponse trop volumineuse (> {plafond} octets)")
        morceaux.append(morceau)
    return b"".join(morceaux)


def _lire_borne_ferme(reponse, plafond: int | None = None) -> bytes:
    """`lire_borne`, puis ferme la réponse — même quand le plafond est dépassé."""
    try:
        return lire_borne(reponse, plafond)
    finally:
        reponse.close()


def _debut_borne(reponse, limite: int = 160) -> str:
    """Premiers octets d'une réponse en flux, sans charger le corps, puis ferme.

    `r.text` lit tout `content` avant la troncature : un 403 volumineux (proxy, TLS
    inspecté, service hostile) chargeait le corps entier pour n'en garder que 160 octets.
    """
    morceaux: list[bytes] = []
    taille = 0
    try:
        for morceau in reponse.iter_content(limite):
            morceaux.append(morceau)
            taille += len(morceau)
            if taille >= limite:
                break
    except (requests.RequestException, OSError):
        pass  # le motif est un confort : une lecture abimee ne change pas le verdict
    finally:
        reponse.close()
    return b"".join(morceaux)[:limite].decode("utf-8", "replace")


def _verifier(reponse) -> None:
    """`raise_for_status`, mais ferme la réponse en cas d'erreur HTTP.

    Avec `stream=True`, une réponse dont on ne lit pas le corps garde sa connexion : le
    chemin nominal du repli 403 en laissait une par tentative, et chaque 429/5xx aussi.
    """
    try:
        reponse.raise_for_status()
    except BaseException:
        reponse.close()
        raise


def decompresser_borne(donnees: bytes, plafond: int | None = None) -> bytes:
    """Décompression gzip bornée : un fichier piégé peut rendre plusieurs Go."""
    plafond = TAILLE_MAX_REPONSE if plafond is None else plafond
    flux = zlib.decompressobj(16 + zlib.MAX_WBITS)
    sortie = flux.decompress(donnees, plafond)
    if flux.unconsumed_tail or not flux.eof:
        raise ValueError(f"flux gzip interrompu ou trop volumineux (> {plafond} octets)")
    return sortie


def _valeur_cvss(brut) -> float | None:
    """Score CVSS d'un champ JSON, ou None : un type inattendu ne doit pas perdre la source."""
    if isinstance(brut, dict):
        brut = brut.get("score")
    if brut is None or isinstance(brut, bool):
        return None
    try:
        return float(brut)
    except (TypeError, ValueError):
        return None


def _cvss_du_cve(cve: dict) -> tuple[float | None, str]:
    """(score CVSS, gravite du fournisseur) depuis les metriques d'une fiche NVD."""
    for cle in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for metrique in cve.get("metrics", {}).get(cle) or []:
            if not isinstance(metrique, dict):
                continue
            donnees = metrique.get("cvssData") or {}
            score = _valeur_cvss(donnees.get("baseScore"))
            if score is not None:
                return score, str(donnees.get("baseSeverity") or "").lower()
    return None, ""


def _corps_borne(reponse, plafond: int | None = None) -> bytes:
    """Corps lu sous le plafond, connexion fermée, rendu en octets.

    Avant, la fonction posait le corps dans `reponse._content` et `_content_consumed` pour
    faire croire à `requests` que la réponse était déjà lue : deux attributs privés, qu'une
    version future de `requests` peut renommer ou réinterpréter — le flux serait alors déclaré
    illisible sans que la copie vendorisée du moteur change. Les appelants lisent les octets.
    `plafond` permet a une source legitime de dire son propre plafond (Elastic publie un flux
    de 9 Mo) sans relever celui des autres.
    """
    return _lire_borne_ferme(reponse, plafond)


def _json_borne(reponse):
    """Corps JSON lu sous le plafond, puis fermé."""
    return json.loads(_corps_borne(reponse))


@dataclass(frozen=True)
class CorpsLu:
    """Corps d'une reponse lu sous plafond, et l'URL finale suivie par `requests`.

    Le corps voyage en octets, hors de `response._content` : aucun appelant ne depend plus
    d'un attribut prive de `requests`, et `_redirect_target` garde l'URL effective a lire.
    """
    url: str
    donnees: bytes


def _decoder_texte(donnees: bytes, encodage: str | None) -> str:
    """Decode une page : l'encodage annonce, sinon UTF-8, sinon cp1252.

    `requests` choisissait `apparent_encoding` (devine sur le corps) quand l'en-tete ne disait
    rien. Le corps est ici lu en flux borne, donc on essaie dans l'ordre : une page latine sans
    en-tete garde ses accents, et ses liens de decouverte restent lisibles.
    """
    for codec in (encodage or "utf-8", "utf-8", "cp1252"):
        try:
            return donnees.decode(codec)
        except (LookupError, UnicodeDecodeError):
            continue
    return donnees.decode("utf-8", "replace")


def fetch_feed(session: requests.Session, url: str, reader_only: bool = False,
               plafond: int | None = None):
    """Récupère un flux borné, avec une seconde tentative sous un agent de lecteur.

    L'en-tête Accept reste local à cet appel pour ne pas modifier les réponses JSON (NVD, KEV,
    GitHub). Certains sites refusent un client qui se déclare navigateur sans en être un : ils
    répondent 403 ou coupent la connexion, mais acceptent un agent honnête. C'est la seule
    différence qui débloque Schneier, NVISO et Hackmageddon.

    `reader_only` saute la première tentative : utile quand elle a déjà rendu du HTML au lieu
    d'un flux, cas où aucune exception n'est levée et où le repli ne se déclencherait pas.

    `plafond` est le plafond de lecture de cette source ; None garde `TAILLE_MAX_REPONSE`.
    """
    if reader_only:
        response = _get_publique(
            session, url, timeout=TIMEOUT, stream=True,
            headers={"Accept": _FEED_ACCEPT, "User-Agent": FEED_READER_UA})
        _verifier(response)
        return CorpsLu(str(getattr(response, "url", "") or ""),
                       _corps_borne(response, plafond))

    def _essai(entetes):
        reponse = _get_publique(session, url, timeout=TIMEOUT, stream=True,
                                headers=entetes)
        _verifier(reponse)
        return CorpsLu(str(getattr(reponse, "url", "") or ""),
                       _corps_borne(reponse, plafond))

    try:
        return _essai({"Accept": _FEED_ACCEPT})
    except requests.RequestException as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        if code in _PAS_DE_REPLI:
            raise
        premiere = exc
    # Deux replis successifs : un agent de lecteur, puis aucune compression.
    # Hackmageddon coupe la connexion quand on accepte gzip, et repond sans broncher quand
    # on demande identity : le flux compresse est casse chez son hebergeur, pas chez nous.
    for entetes in ({"Accept": _FEED_ACCEPT, "User-Agent": FEED_READER_UA},
                    {"Accept": _FEED_ACCEPT, "User-Agent": FEED_READER_UA,
                     "Accept-Encoding": "identity"}):
        try:
            return _essai(entetes)
        except requests.RequestException as exc:
            code = getattr(getattr(exc, "response", None), "status_code", None)
            if code in _PAS_DE_REPLI:
                raise
            continue
    raise premiere


FEED_GUESS_PATHS = ("/feed/", "/feed", "/rss", "/rss.xml", "/feed.xml", "/atom.xml",
                    "/index.xml", "/feeds/posts/default")


def discover_feed(session: requests.Session, url: str) -> str | None:
    """Cherche l'adresse actuelle d'un flux dont l'URL configurée ne répond plus.

    Deux pistes, dans cet ordre : ce que la page d'accueil déclare en `<link rel="alternate">`,
    puis les chemins convenus. Chaque candidat est réellement parsé — un flux qui ne rend pas
    au moins trois entrées n'est pas une trouvaille, c'est une page d'erreur bien habillée.
    """
    parties = urlsplit(url)
    base = f"{parties.scheme}://{parties.netloc}"
    candidats: list[str] = []

    # La page d'accueil : deux agents, car plusieurs sites refusent celui qui se dit navigateur.
    page = None
    page_url = ""
    page_encodage = "utf-8"
    for entetes in ({"Accept": "text/html,*/*;q=0.8"},
                    {"Accept": "text/html,*/*;q=0.8", "User-Agent": FEED_READER_UA}):
        try:
            reponse_page = _get_publique(session, base + "/", timeout=15,
                                         headers=entetes, stream=True)
            if reponse_page.ok:
                page_url = str(getattr(reponse_page, "url", "") or base + "/")
                # `requests` decode `.text` avec l'encodage annonce : on garde le meme choix.
                page_encodage = getattr(reponse_page, "encoding", None) or "utf-8"
                page = _corps_borne(reponse_page)
                break
            reponse_page.close()
        except (requests.RequestException, ValueError, OSError):
            continue
    if page is not None:
        try:
            texte = _decoder_texte(page, page_encodage)
            # follow_redirects déjà appliqué par requests : une page d'accueil déplacée chez un
            # autre domaine nous donne directement la bonne base de résolution.
            base = f"{urlsplit(page_url).scheme}://{urlsplit(page_url).netloc}"
            # Une page compromise peut lister des milliers de liens : la decouverte garde
            # le plafond que se fixait deja la seconde boucle (8 candidats lus dans la page).
            for m in re.finditer(
                    r'<link[^>]+type="application/(?:rss|atom)\+xml"[^>]+href="([^"]+)"',
                    texte, re.I):
                if len(candidats) >= 8:
                    break
                candidats.append(urljoin(base, m.group(1)))
            for m in re.finditer(r'href="([^"]*(?:/feed|/rss|\.xml)[^"]*)"', texte, re.I):
                if len(candidats) >= 8:
                    break
                candidats.append(urljoin(base, m.group(1)))
        except (AttributeError, ValueError):
            pass  # URL non analysable dans la page : le candidat est simplement omis

    candidats += [base + chemin for chemin in FEED_GUESS_PATHS]

    deja_vus = {url}
    for candidat in candidats:
        if candidat in deja_vus or not _url_publique(
                candidat, proxy_autorise=_proxy_actif(session, candidat)):
            continue
        deja_vus.add(candidat)
        try:
            reponse = fetch_feed(session, candidat)   # bénéficie du repli d'agent
            flux = feedparser.parse(reponse.donnees)
        except (requests.RequestException, ValueError, AttributeError, OSError):
            continue
        if len(flux.entries) >= 3:
            return candidat
    return None


def _redirect_target(source: dict, response) -> str | None:
    """URL finale si le flux a changé d'adresse, None sinon.

    requests suit les redirections sans rien dire : un flux qui déménage se contente de
    répondre depuis sa nouvelle adresse et personne ne s'en aperçoit. On compare donc le
    domaine et le chemin effectifs à ceux demandés.
    """
    origine = source.get("url") or ""
    finale = getattr(response, "url", "") or ""
    if not finale or finale == origine:
        return None
    demande, obtenu = urlsplit(origine), urlsplit(finale)
    # L'hote seul, sans le port : « https://exemple.test:443/feed » et « https://exemple.test/feed »
    # sont la meme adresse. Comparer le netloc faisait signaler AttackIQ comme deplace a chaque
    # passage, et aucune correction d'URL n'aurait pu l'eteindre.
    domaine = lambda u: (u.hostname or "").lower().removeprefix("www.")
    if domaine(demande) != domaine(obtenu):
        return finale
    if demande.path.rstrip("/") != obtenu.path.rstrip("/"):
        return finale
    return None


def _titre_anglais(entry) -> str | None:
    """Titre anglais porté dans la description, pour les flux qui en publient un.

    INCIBE-CERT (Espagne) titre en espagnol mais place, dans la description, un champ
    « field--name-title » qui contient le même titre en anglais. L'extraire vaut mieux que le
    traduire : la formule espagnole intercale sa grammaire entre les mots et aucun remplacement
    de locutions ne la remet dans l'ordre anglais.
    """
    brut = html.unescape(str(entry.get("description") or entry.get("summary") or ""))
    trouve = re.search(r"field--name-title[^>]*>(.*?)</span>", brut, re.S)
    if not trouve:
        return None
    titre = re.sub(r"<[^>]+>", " ", trouve.group(1))
    titre = re.sub(r"\s+", " ", titre).strip()
    return titre or None


def _entry_date(entry) -> datetime | None:
    """Date d'une entrée, avec repli sur les formats non conformes.

    Certains flux omettent le fuseau horaire — « Wed, 18 Nov 2026 14:30:33 » — ce que la norme
    exige : feedparser rejette alors la date et l'entrée est ignorée en silence. C'est ainsi que
    Group-IB publiait 373 articles que le bot n'a jamais vus.
    """
    brut = (entry.get("published_parsed") or entry.get("updated_parsed")
            or entry.get("created_parsed"))
    if brut:
        try:
            return datetime(*brut[:6], tzinfo=timezone.utc)
        except (TypeError, ValueError):
            pass
    for cle in ("published", "updated", "created"):
        texte = str(entry.get(cle) or "").strip()
        if not texte:
            continue
        for modele in ("%a, %d %b %Y %H:%M:%S", "%a, %d %b %Y %H:%M",
                       "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(texte[:25], modele).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def collect_rss(session: requests.Session, source: dict, since: datetime,
                seen: set[str]) -> tuple[list[Article], str | None]:
    """Retourne (articles, erreur_ou_None)."""
    plafond = source.get("taille_max")
    try:
        response = fetch_feed(session, source["url"], plafond=plafond)
    except (requests.RequestException, ValueError) as exc:
        log.warning("%s: %s", source["name"], exc)
        if isinstance(exc, AdresseRefusee):
            raison = "adresse non publique"
        elif isinstance(exc, ValueError):
            raison = "flux trop volumineux"
        else:
            raison = _raison_courte(exc)
        return [], f"{source['name']}: {raison}"

    deplace = _redirect_target(source, response)
    if deplace:
        SOURCE_MOVED[source["name"]] = deplace
        log.warning("%s: flux déplacé vers %s", source["name"], deplace)

    try:
        feed = feedparser.parse(response.donnees)
    except Exception as exc:  # noqa: BLE001 - un flux exotique ne doit pas tuer la source
        log.warning("%s: unreadable feed (%s)", source["name"], exc)
        return [], f"{source['name']}: unreadable feed ({type(exc).__name__})"

    _noter_fraicheur(source["name"], feed.entries)

    if not feed.entries:
        # Aucune entrée : soit une page anti-robot servie au client qui se dit navigateur, soit
        # un flux réellement vide. feedparser ne marque pas toujours `bozo` sur du HTML, donc on
        # retente avec l'agent de lecteur dès qu'il n'y a rien, avant de conclure.
        try:
            seconde = fetch_feed(session, source["url"], reader_only=True, plafond=plafond)
            feed_lecteur = feedparser.parse(seconde.donnees)
        except Exception:  # noqa: BLE001 - un repli qui échoue ne doit pas tuer la source
            feed_lecteur = None
        if feed_lecteur is not None and feed_lecteur.entries:
            log.info("%s: flux lisible avec l'agent de lecteur", source["name"])
            feed = feed_lecteur
        elif feed.bozo or not feed.get("version"):
            # Pas de `version` = le contenu n'était pas un flux du tout (page HTML). Un flux
            # réellement vide, lui, déclare sa version : il ne doit pas être signalé en erreur.
            log.warning("%s: unreadable feed (no entries, bozo=%s, version=%r)",
                        source["name"], feed.bozo, feed.get("version"))
            return [], f"{source['name']}: unreadable feed"

    articles = []
    filtered = source.get("filter", False)
    skipped = 0
    for entry in feed.entries:
        date = _entry_date(entry)
        datee_a_l_arrivee = False
        if date is None:
            if not source.get("sans_date"):
                continue
            # Certains flux ne portent aucune date (SK-CERT) : les ignorer reviendrait à ne
            # jamais les lire. On les date à l'arrivée ; la déduplication par lien empêche de
            # republier les mêmes entrées, et ces flux tiennent en une dizaine d'éléments.
            date = datetime.now(timezone.utc)
            datee_a_l_arrivee = True
        if date < since:
            continue
        # Un article sans lien n'a pas de page à ouvrir : ne pas utiliser l'URL du flux.
        raw_link = (entry.get("link") or "").strip()
        if not raw_link:
            continue
        link = urljoin(source["url"], raw_link)
        if not link.startswith(("http://", "https://")):
            continue  # refuse javascript:, data:, etc. : le lien finit dans un href du mail
        if (datee_a_l_arrivee or not IGNORE_SEEN) and link in seen:
            continue
        titre = (entry.get("title") or "").strip()
        if not titre:
            # Mastodon n'expose aucun titre : sans ce repli, ses billets arrivent en
            # « Untitled item », illisibles et pourtant comptés dans le volume.
            texte = str(entry.get("summary") or entry.get("description") or "")
            titre = re.sub(r"<[^>]+>", " ", html.unescape(texte))
            titre = re.sub(r"\s+", " ", titre).strip()
        title = (titre or "Untitled item")[:300]
        # Certains flux publient eux-mêmes le titre anglais dans leur description : le lire
        # est plus sûr que le reconstruire par traduction.
        if source.get("english_title"):
            anglais = _titre_anglais(entry)
            if anglais:
                title = anglais[:300]
        # « require » : le titre doit contenir ce fragment pour être retenu. Certains CERT
        # mêlent avis techniques et campagnes de sensibilisation ; le filtre les sépare sans
        # dépendre de la langue. Il s'applique AVANT la traduction, qui peut effacer le mot.
        requis = source.get("require")
        if requis and requis.casefold() not in title.casefold():
            skipped += 1
            log.info("  skipped (sans %s) [%s]: %s", requis, source["name"], title)
            continue
        # « require_any » : admission par liste, pour les sources dont on ne veut qu'une partie
        # de la production — un regulateur publie des sanctions et des guides, pas les deux.
        requis_parmi = source.get("require_any")
        if requis_parmi and not any(f.casefold() in title.casefold() for f in requis_parmi):
            skipped += 1
            log.info("  skipped (hors liste) [%s]: %s", source["name"], title)
            continue
        # « translate » vaut une langue depuis l'ouverture aux CERT nationaux ; True reste
        # accepté et signifie l'allemand, pour ne pas casser les sources déjà déclarées.
        langue = source.get("translate")
        if langue:
            title = translate_title(title, "de" if langue is True else str(langue))
        # Une écriture que nous ne pouvons ni traduire ni interpréter n'apporte rien au
        # lecteur : elle est écartée des flux multilingues, et comptée.
        if source.get("multilingue"):
            langue = detecter_langue(title)
            if langue in ("ja", "zh", "ko", "ru", "el", "ar", "he"):
                LANGUES_ECARTEES[source["name"]] = LANGUES_ECARTEES.get(source["name"], 0) + 1
                continue
        # Le titre decide de l'admission ; le resume informe le score. Juger sur le resume
        # laissait passer un article sur macOS parce qu'il contenait le mot « securite ».
        if filtered and not source.get("require_any") and not is_relevant(title):
            skipped += 1
            log.info("  skipped (off-topic) [%s]: %s", source["name"], title)
            continue
        short = _short_text(entry)
        countries = detect_countries(short)
        # Une source nationale est rattachée à son pays même si le texte ne le nomme pas.
        home = source.get("country")
        if home and home not in countries:
            countries = (home,) + countries
        score, _ = compute_criticality(short)
        score += SOURCE_WEIGHTS.get(source["name"], 0)
        # Le plafond d'âge n'est plus décidé ici : il dépend de la couverture du jour, donc il
        # s'applique après le regroupement (voir apply_corroboration).
        badges = analyse_badges(short, countries)
        cves_trouvees = tuple(sorted(extract_cves(short)))
        ttps_trouves = detect_ttps(short)
        acteurs_trouves = detect_actors(short)
        # Sources bavardes (Mastodon) : sans CVE, sans acteur, sans TTP et sans rançongiciel,
        # le billet est une opinion ou une offre d'emploi, pas une information de veille.
        if source.get("strong") and not (cves_trouvees or ttps_trouves or acteurs_trouves
                                         or "🔥" in badges):
            skipped += 1
            log.info("  skipped (no strong signal) [%s]: %s", source["name"], title)
            continue
        articles.append(
            Article(
                source=source["name"],
                title=title,
                link=link,
                date=date,
                category=source["category"],
                tags=badges,
                score=score,
                severity=severity_badge(score),
                countries=countries,
                stack=detect_stack(short),
                cves=cves_trouvees,
                ttps=ttps_trouves,
                actors=acteurs_trouves,
            )
        )
    # Les plus dangereux d'abord : si le plafond par source est atteint, on garde l'essentiel
    articles.sort(key=lambda a: (a.score, a.date), reverse=True)
    log.info("%s: %d new%s", source["name"], len(articles),
             f", {skipped} off-topic skipped" if skipped else "")
    return _plafonner(articles, source.get("max", MAX_PER_SOURCE), source["name"]), None


def _plafonner(articles: list[Article], plafond: int, nom: str) -> list[Article]:
    """Coupe `articles` au plafond **en le disant** : une source tronquee doit se voir.

    Le journal annoncait « N new » avant la coupe : un operateur ne pouvait pas savoir que
    des articles avaient ete ecartes (M-1, audit du 13 decembre 2026).
    """
    if len(articles) <= plafond:
        return articles
    log.info("%s: %d kept of %d (cap %d)", nom, plafond, len(articles), plafond)
    return articles[:plafond]


def collect_source(source: dict, since: datetime, seen: set[str]) -> tuple[list[Article], str | None]:
    """Frontière de fiabilité : aucune exception inattendue ne sort d'une source."""
    try:
        articles, erreur = collect_rss(thread_session(), source, since, seen)
    except Exception as exc:  # noqa: BLE001
        log.exception("Source %s: unexpected failure", source["name"])
        articles, erreur = [], f"{source['name']}: unexpected error ({type(exc).__name__})"
    # Mémorisé ici car c'est le seul endroit qui connaît le nom de la source et son résultat.
    # L'écriture SQLite se fait plus tard, hors des fils d'exécution.
    SOURCE_RESULTS[source["name"]] = (erreur is None, erreur, len(articles))
    return articles, erreur


def check_feeds(session: requests.Session | None = None) -> int:
    """Mode `--check-feeds` : teste les flux et signale les morts, sans envoyer d'e-mail."""
    charger_perimetre()
    session = session or create_session()
    ok = 0
    problems: list[str] = []
    sources_actives = [s for s in RSS_SOURCES if not s.get("disabled")]
    for source in sources_actives:
        try:
            # Le plafond de la source, sinon « Tester les sources » declare Elastic morte
            # alors que le run quotidien la lit (son flux pese 8,9 Mo).
            response = fetch_feed(session, source["url"], plafond=source.get("taille_max"))
            feed = feedparser.parse(response.donnees)
            if not feed.entries:
                problems.append(source["name"])
                print(f"KO   {source['name']:<32} 0 entry")
                continue
            latest = ""
            for entry in feed.entries:
                t = entry.get("published_parsed") or entry.get("updated_parsed")
                if t:
                    try:
                        latest = datetime(*t[:6], tzinfo=timezone.utc).strftime("%Y-%m-%d")
                    except (TypeError, ValueError):
                        pass  # date de publication illisible : la fraicheur n est pas calculee
                    break
            ok += 1
            print(f"OK   {source['name']:<32} {len(feed.entries):3d} entries  latest={latest or '?'}")
        except (requests.RequestException, ValueError, OSError) as exc:
            problems.append(source["name"])
            print(f"KO   {source['name']:<32} {exc}")
    print(f"\n{ok}/{len(sources_actives)} feeds OK; problems: {', '.join(problems) or 'none'}")
    # L'état enregistré par les runs précédents : un test isolé ne dit rien de la durée d'une panne.
    conn = open_db()
    etats = source_statuses(conn, datetime.now(timezone.utc))
    if conn is not None:
        conn.close()
    en_panne = [e for e in etats if e["statut"] in ("dead", "moved", "blocked", "quiet")]
    if en_panne:
        print("\nÉtat enregistré par les runs précédents :")
        for e in en_panne[:20]:
            duree = f", muet depuis {e['age_article']} j" if e["age_article"] is not None else ""
            print(f"  {e['statut']:<9} {e['nom']:<32} {e['echecs']} échec(s){duree}")
    return 0 if not problems else 1


def check_country_links(session: requests.Session | None = None) -> int:
    """Mode `--check-links` : vérifie que tous les liens nationaux des rubriques répondent."""
    charger_perimetre()
    session = session or create_session()
    ok = 0
    problems: list[str] = []
    for code, info in COUNTRIES.items():
        for label, url in info["links"]:
            try:
                response = session.get(url, timeout=TIMEOUT, allow_redirects=True, stream=True)
                try:
                    status = response.status_code
                finally:
                    response.close()
            except requests.RequestException as exc:
                problems.append(f"{code} {label}")
                print(f"KO   {info['flag']} {label:<24} {exc}")
                continue
            if status >= 400:
                problems.append(f"{code} {label} ({status})")
                print(f"KO   {info['flag']} {label:<24} HTTP {status}")
            else:
                ok += 1
                print(f"OK   {info['flag']} {label:<24} HTTP {status}")
    print(f"\n{ok}/{ok + len(problems)} country links OK; problems: {', '.join(problems) or 'none'}")
    return 0 if not problems else 1


# --- Cache du catalogue KEV ---------------------------------------------------
def _read_kev_cache() -> list[dict]:
    try:
        data = json.loads(Path(KEV_CACHE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    vulns = data.get("vulnerabilities", [])
    return [v for v in vulns if isinstance(v, dict)] if isinstance(vulns, list) else []


def _write_kev_cache(vulns: list[dict]) -> None:
    keep = ("cveID", "dateAdded", "vendorProject", "product", "shortDescription",
            "knownRansomwareCampaignUse", "requiredAction", "dueDate", "cwes")
    reduced = [{k: v.get(k) for k in keep} for v in vulns if isinstance(v, dict) and v.get("cveID")]
    _write_json_atomic(
        KEV_CACHE_FILE,
        {"fetched_at": datetime.now(timezone.utc).isoformat(), "vulnerabilities": reduced},
    )


#: Le patch de `getaddrinfo` est global au processus : deux appels simultanes se marcheraient
#: dessus, et le premier restaurerait la fonction pendant que le second la remplace encore. Le
#: pool de fils ne doit jamais entrer ici sans ce verrou.
_LOCK_DNS = threading.Lock()


@contextlib.contextmanager
def ipv4_only():
    """Force IPv4 le temps d'un appel.

    L'API Ransomware.live publie un enregistrement AAAA, mais le vhost IPv6 sert le site et
    renvoie 404 sur /v2/... : depuis un reseau qui privilegie IPv6 (Windows, la plupart des
    operateurs), l'API parait hors service alors qu'elle repond parfaitement en IPv4.
    """
    if not _LOCK_DNS.acquire(blocking=False):
        raise RuntimeError("ipv4_only() ne peut pas etre imbrique ni concurrent")
    original = socket.getaddrinfo

    def _filtre(*args, **kwargs):
        return [r for r in original(*args, **kwargs) if r[0] == socket.AF_INET]

    socket.getaddrinfo = _filtre
    try:
        yield
    finally:
        socket.getaddrinfo = original
        _LOCK_DNS.release()


def collect_ransomware_victims(session: requests.Session, since: datetime):
    """Victimes publiees sur les sites de fuite (API v2), avec leur pays en champ structure.

    Complementaire du flux RSS Ransomware.live : celui-ci suit la couverture de presse, pas les
    publications des groupes. Aucun recouvrement constate entre les deux jeux de liens.
    """
    url = "https://api.ransomware.live/v2/recentvictims"
    entetes: dict[str, str] = {}
    # API PRO : cle gratuite, en-tete X-Api-Key, mais hote distinct. Non deployee a ce jour
    # (api-pro renvoie 404 sur /v2/*) : on tente puis on retombe sur l'acces anonyme.
    if RANSOMWARE_API_KEY:
        url = "https://api-pro.ransomware.live/v2/recentvictims"
        entetes = {"X-Api-Key": RANSOMWARE_API_KEY}
    try:
        with ipv4_only():
            # Une cle dans les en-tetes ne doit pas suivre une redirection : requests ne
            # retire que `Authorization`, jamais `X-Api-Key`. Sans cle, la redirection reste
            # suivie normalement, car l'API anonyme peut en poser une.
            response = session.get(url, timeout=TIMEOUT, headers=entetes, stream=True,
                                   allow_redirects=not entetes)
            if entetes and (response.status_code == 404
                            or 300 <= response.status_code < 400):
                log.warning("%s: PRO endpoint indisponible (HTTP %s), repli anonyme",
                            SOURCE_RANSOMWARE_API, response.status_code)
                response.close()
                url = "https://api.ransomware.live/v2/recentvictims"
                response = session.get(url, timeout=TIMEOUT, headers={}, stream=True)
            _verifier(response)
            victimes = _json_borne(response)
        if not isinstance(victimes, list):
            raise ValueError("invalid payload")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_RANSOMWARE_API, exc)
        return [], f"{SOURCE_RANSOMWARE_API}: {_raison_courte(exc)}"

    articles = []
    for v in victimes:
        if not isinstance(v, dict):
            continue
        try:
            date = datetime.strptime(str(v.get("attackdate") or "")[:10], "%Y-%m-%d")
            date = date.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        if date < since:
            continue
        victim = str(v.get("victim") or "").strip()
        group = str(v.get("group") or "").strip()
        link = str(v.get("url") or "").strip()
        if not victim or not link.startswith(("http://", "https://")):
            continue
        code = str(v.get("country") or "").strip().upper()
        # Le pays vient du champ structure : la rubrique nationale se remplit sans detection textuelle.
        pays = (code,) if code in COUNTRIES else ()
        # Meme logique que le KEV : la publication d'une victime est une attaque averee, donc un
        # socle de points au-dessus de la detection par mots-cles.
        texte = f"{victim} {group} ransomware attack"
        score, _ = compute_criticality(texte)
        score += 3
        if pays:
            # Benelux et France pesent plus lourd que le reste de l'empreinte.
            score += 3 if code in HOME_COUNTRIES else 1
        detail = " · ".join(x for x in (
            f"Groupe : {group}" if group else "",
            f"Secteur : {v.get('activity')}" if v.get("activity") else "",
            f"Données : {v.get('data_size')}" if v.get("data_size") else "",
        ) if x)
        articles.append(Article(
            source=SOURCE_RANSOMWARE_API,
            title=(f"{victim} — revendiqué par {group}" if group else victim)[:300],
            link=link,
            date=date,
            category=DARKWEB,
            detail=detail,
            tags=analyse_badges(texte, pays),
            score=score,
            severity=severity_badge(score),
            countries=pays,
        ))
    log.info("%s: %d new", SOURCE_RANSOMWARE_API, len(articles))
    return articles, None


# Suffixes de domaine utilises pour rattacher une fuite a un pays de l'empreinte.
_TLD_COUNTRY = {
    "fr": "FR", "be": "BE", "nl": "NL", "lu": "LU", "de": "DE", "uk": "GB",
    "it": "IT", "es": "ES", "pl": "PL", "se": "SE", "dk": "DK", "fi": "FI",
    "at": "AT", "ch": "CH", "cz": "CZ", "pt": "PT", "gr": "GR", "ie": "IE",
    "lt": "LT", "lv": "LV", "ee": "EE", "hu": "HU", "ro": "RO", "sk": "SK",
    "si": "SI", "hr": "HR", "bg": "BG", "no": "NO",
}


def tld_country(domain: str) -> str:
    """Pays deduit du suffixe de domaine, uniquement s'il appartient a l'empreinte IBM."""
    domaine = (domain or "").strip().lower().rstrip(".")
    if "." not in domaine:
        return ""
    code = _TLD_COUNTRY.get(domaine.rsplit(".", 1)[-1], "")
    return code if code in COUNTRIES else ""


def collect_redhat(session: requests.Session, since: datetime):
    """CVE suivies par Red Hat, toutes distributions confondues.

    Red Hat n'expose pas de flux RSS : son API JSON rend, pour chaque CVE, la sévérité, la date
    de publication, le score CVSS et la description du Bugzilla — qui sert de titre. Le
    paramètre « after » travaille au jour près, donc on demande la veille et on refiltre sur
    l'horodatage exact.
    """
    url = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
    params = {"per_page": 500, "after": (since - timedelta(days=1)).strftime("%Y-%m-%d")}
    try:
        response = session.get(url, params=params, timeout=TIMEOUT, stream=True,
                               headers={"Accept": "application/json", "User-Agent": USER_AGENT})
        _verifier(response)
        entrees = _json_borne(response)
        if not isinstance(entrees, list):
            raise ValueError("invalid payload")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_REDHAT, exc)
        return [], f"{SOURCE_REDHAT}: {_raison_courte(exc)}"

    articles = []
    for entree in entrees:
        if not isinstance(entree, dict):
            continue
        cve = str(entree.get("CVE") or "").strip()
        if not cve.upper().startswith("CVE-"):
            continue
        try:
            date = datetime.strptime(str(entree.get("public_date") or "")[:19],
                                     "%Y-%m-%dT%H:%M:%S")
            date = date.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        if date < since:
            continue
        description = str(entree.get("bugzilla_description") or "").strip()
        # Red Hat répète le nom du paquet dans sa description : « rsyslog: rsyslog: omdtls… ».
        description = re.sub(r"^([\w.+-]+): \1: ", r"\1: ", description)
        titre = description or cve
        if cve not in titre:
            titre = f"{cve}: {titre}"
        severite = str(entree.get("severity") or "").strip()
        brut = entree.get("cvss3_score") or entree.get("cvss_score")
        try:
            cvss = float(brut) if brut not in (None, "") else None
        except (TypeError, ValueError):
            cvss = None
        lien = str(entree.get("resource_url") or "").strip()
        if not lien.startswith(("http://", "https://")):
            lien = f"https://access.redhat.com/security/cve/{cve}"
        articles.append(Article(
            source=SOURCE_REDHAT,
            title=titre[:300],
            link=lien,
            date=date,
            category=ALERTS,
            detail=description[:400],
            tags=severite,
            severity=severite,
            cvss=cvss,
            cves=(cve,),
        ))
    log.info("%s: %d articles", SOURCE_REDHAT, len(articles))
    return articles, None


def collect_siemens(session: requests.Session, since: datetime):
    """Avis OT de Siemens, lus dans son flux CSAF (ROLIE JSON).

    Le flux RSS de Siemens repond 403 depuis le 11 decembre 2026 ; le flux CSAF, lui, rend 200
    et publie les memes avis : identifiant SSA, titre, resume et lien vers l'avis complet. Une
    mise a jour d'avis porte une date `updated` recente : c'est la plus recente des deux dates
    qui compte, sinon un avis corrige passerait inapercu.
    """
    try:
        response = session.get(SIEMENS_CSAF, timeout=TIMEOUT, stream=True,
                               headers={"Accept": "application/json", "User-Agent": USER_AGENT})
        _verifier(response)
        donnees = _json_borne(response)
        entrees = donnees["feed"]["entry"]
        if not isinstance(entrees, list):
            raise ValueError("invalid payload")
    except (requests.RequestException, ValueError, AttributeError, KeyError, TypeError) as exc:
        log.warning("%s: %s", SOURCE_SIEMENS, exc)
        return [], f"{SOURCE_SIEMENS}: {_raison_courte(exc)}"

    articles = []
    for entree in entrees:
        if not isinstance(entree, dict):
            continue
        identifiant = str(entree.get("id") or "").strip()
        dates = []
        for cle in ("published", "updated"):
            brut = str(entree.get(cle) or "").strip()
            if not brut:
                continue
            try:
                quand = datetime.fromisoformat(brut.replace("Z", "+00:00"))
            except ValueError:
                continue
            dates.append(quand if quand.tzinfo else quand.replace(tzinfo=timezone.utc))
        if not dates:
            continue
        date = max(dates)
        if date < since:
            continue
        titre = str(entree.get("title") or "").strip() or identifiant
        if identifiant and identifiant not in titre:
            titre = f"{identifiant}: {titre}"
        # La page HTML de l'avis, pas le JSON CSAF : c'est elle qu'un lecteur peut ouvrir.
        lien = (f"https://cert-portal.siemens.com/productcert/html/{identifiant.lower()}.html"
                if identifiant else "")
        if not lien.startswith(("http://", "https://")):
            for candidat in entree.get("link") or []:
                if isinstance(candidat, dict) and str(candidat.get("rel")) == "self":
                    lien = str(candidat.get("href") or "").strip()
                    break
        if not lien.startswith(("http://", "https://")):
            lien = "https://cert-portal.siemens.com/productcert/"
        resume = ""
        contenu = entree.get("summary")
        if isinstance(contenu, dict):
            resume = re.sub(r"\s+", " ", str(contenu.get("content") or "")).strip()
        cves = tuple(sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", titre + " " + resume))))
        # Sans ce calcul, l'avis restait a zero et le poids 3 de la source ne s'appliquait
        # jamais : une SSA critique ne pouvait pas franchir le seuil d'alerte.
        texte = f"{titre} {resume}"
        score, _ = compute_criticality(texte)
        score += SOURCE_WEIGHTS.get(SOURCE_SIEMENS, 0)
        articles.append(Article(
            source=SOURCE_SIEMENS,
            title=titre[:300],
            link=lien,
            date=date,
            category=ALERTS,
            detail=resume[:400],
            tags=analyse_badges(texte, ()),
            score=score,
            severity=severity_badge(score),
            cves=cves,
        ))
    log.info("%s: %d articles", SOURCE_SIEMENS, len(articles))
    return articles, None


def _bulletin_gcp(entree: dict) -> dict | None:
    """Date réelle, sévérité, résumé et CVE d'un bulletin, lus dans son HTML.

    Le flux partage un seul `<updated>` (l'heure de reconstruction) et titre chaque entrée par
    un identifiant `GCP-2026-NNN` : sans lire le bloc « Published », les trente bulletins
    seraient datés du même instant et la source paraîtrait fraîche chaque jour.
    """
    contenu_html = ""
    contenu = entree.get("content") or []
    if contenu:
        contenu_html = str(contenu[0].get("value") or "")
    if not contenu_html:
        contenu_html = str(entree.get("summary") or "")
    if not contenu_html:
        return None
    trouve = re.search(r"Published:\s*(?:</strong>)?\s*(\d{4}-\d{2}-\d{2})", contenu_html)
    if not trouve:
        return None
    try:
        date = datetime.strptime(trouve.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    severite = ""
    cellule = re.search(r"<td>\s*(Critical|High|Medium|Low)\s*</td>", contenu_html, re.I)
    if cellule:
        severite = cellule.group(1).capitalize()
    resume = ""
    bloc = re.search(r"<td>\s*(.*?)</td>", contenu_html, re.S)
    if bloc:
        resume = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ",
                                            html.unescape(bloc.group(1)))).strip()
    texte = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", contenu_html))).strip()
    return {"date": date, "severite": severite, "resume": resume, "texte": texte,
            "cves": tuple(sorted(extract_cves(texte)))}


def collect_gcp(session: requests.Session, since: datetime):
    """Bulletins de sécurité Google Cloud, un flux Atom à part entière.

    `RSS_SOURCES` ne peut pas l'accueillir : les entrées ne portent ni date réelle ni sévérité
    dans les champs Atom, et les liens ne se distinguent que par leur ancre — les trente
    bulletins vivent sur une seule page. Le collecteur lit donc le HTML, garde le fragment dans
    le lien (deux bulletins, deux clés), date chaque article du `Published:` du bulletin, et
    note la fraîcheur de la même source : sans cela, la source serait datée de la reconstruction
    du flux et paraîtrait fraîche tous les jours, y compris le jour où Google cesse de publier.
    """
    try:
        reponse = session.get(GCP_FEED, timeout=TIMEOUT, stream=True,
                              headers={"User-Agent": USER_AGENT})
        _verifier(reponse)
        flux = feedparser.parse(_corps_borne(reponse))
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_GCP, exc)
        return [], f"{SOURCE_GCP}: {_raison_courte(exc)}"
    if not flux.entries:
        log.warning("%s: unreadable feed", SOURCE_GCP)
        return [], f"{SOURCE_GCP}: unreadable feed"

    articles = []
    fraicheur: datetime | None = None
    for entree in flux.entries:
        lu = _bulletin_gcp(entree)
        if lu is None:
            continue
        date = lu["date"]
        # La fraîcheur suit le bulletin le plus récent, même quand il sort de la fenêtre.
        if fraicheur is None or date > fraicheur:
            fraicheur = date
        if date < since:
            continue
        lien = str(entree.get("link") or "").strip()
        if not lien.startswith(("http://", "https://")):
            continue
        identifiant = str(entree.get("title") or "").strip() or "GCP"
        titre = f"{identifiant}: {lu['resume']}" if lu["resume"] else identifiant
        texte = f"{titre} {lu['texte']}"
        score, _ = compute_criticality(texte)
        score += SOURCE_WEIGHTS.get(SOURCE_GCP, 0)
        articles.append(Article(
            source=SOURCE_GCP,
            title=titre[:300],
            link=lien,
            date=date,
            category=ALERTS,
            detail=lu["resume"][:400],
            tags=analyse_badges(texte, ()),
            score=score,
            severity=lu["severite"] or severity_badge(score),
            cves=lu["cves"],
        ))
    if fraicheur is not None:
        SOURCE_FRAICHEUR[SOURCE_GCP] = fraicheur.date().isoformat()
    log.info("%s: %d articles", SOURCE_GCP, len(articles))
    return articles, None


def collect_hibp(session: requests.Session, since: datetime):
    """Fuites publiees par Have I Been Pwned : nom, volume et date d'ajout.

    L'endpoint /breaches est public (pas de cle) ; il est filtre sur AddedDate pour ne garder
    que les fuites nouvelles depuis la derniere collecte.
    """
    url = "https://haveibeenpwned.com/api/v3/breaches"
    try:
        response = session.get(url, timeout=TIMEOUT, stream=True,
                               headers={"User-Agent": USER_AGENT})
        _verifier(response)
        fuites = _json_borne(response)
        if not isinstance(fuites, list):
            raise ValueError("invalid payload")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_HIBP, exc)
        return [], f"{SOURCE_HIBP}: {_raison_courte(exc)}"

    articles = []
    for f in fuites:
        if not isinstance(f, dict):
            continue
        # Les listes de spam et les fuites fabriquees ne sont pas des incidents.
        if f.get("IsFabricated") or f.get("IsRetired") or f.get("IsSpamList"):
            continue
        try:
            ajout = datetime.strptime(str(f.get("AddedDate") or "")[:10], "%Y-%m-%d")
            ajout = ajout.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        if ajout < since:
            continue
        nom = str(f.get("Name") or f.get("Title") or "").strip()
        if not nom:
            continue
        try:
            comptes = int(f.get("PwnCount") or 0)
        except (TypeError, ValueError):
            comptes = 0
        domaine = f.get("Domain")
        # Un champ de type inattendu ne doit pas supprimer la source entiere : l'entree garde sa
        # valeur par defaut et le reste du flux reste lisible (M-6).
        code = tld_country(domaine) if isinstance(domaine, str) else ""
        score = 6 + (1 if comptes >= 100_000 else 0) + (1 if comptes >= 1_000_000 else 0)
        if code:
            score += 3 if code in HOME_COUNTRIES else 1
        brutes = f.get("DataClasses")
        donnees = (", ".join(str(x) for x in brutes if isinstance(x, (str, int)))[:120]
                   if isinstance(brutes, list) else "")
        articles.append(Article(
            source=SOURCE_HIBP,
            title=f"{nom} — {comptes:,} accounts exposed".replace(",", " ")[:300],
            link=f"https://haveibeenpwned.com/PwnedWebsites#{nom}",
            date=ajout,
            category=DARKWEB,
            detail=" · ".join(x for x in (f"Domain: {f.get('Domain')}" if f.get("Domain") else "",
                                          f"Data: {donnees}" if donnees else "") if x),
            tags="🔥" if f.get("IsSensitive") else "",
            score=score,
            severity=severity_badge(score),
            countries=(code,) if code else (),
        ))
    log.info("%s: %d new", SOURCE_HIBP, len(articles))
    return articles, None


def collect_euvd(session: requests.Session, since: datetime):
    """Vulnerabilites europeennes exploitees (EUVD KEV, ENISA).

    /api/kev/dump rend le catalogue complet (1 783 entrees) avec cveId, euvdId, dateAdded et les
    sources : c'est l'equivalent europeen du KEV americain. On ne garde que les ajouts recents,
    comme pour CISA KEV. L'endpoint /api/lastvulnerabilities, lui, ne rend que quatre avis et
    beaucoup de severite moyenne : il n'apportait presque rien.
    """
    url = "https://euvdservices.enisa.europa.eu/api/kev/dump"
    try:
        response = session.get(url, timeout=TIMEOUT,
                               headers={"Accept": "application/json"}, stream=True)
        _verifier(response)
        entrees = json.loads(_lire_borne_ferme(response))
        if isinstance(entrees, dict):
            entrees = entrees.get("items") or entrees.get("data") or []
        if not isinstance(entrees, list):
            raise ValueError("invalid payload")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_EUVD, exc)
        return [], f"{SOURCE_EUVD}: {_raison_courte(exc)}"

    articles = []
    # Le catalogue europeen reprend en grande partie celui de la CISA : ne garder que les CVE que
    # le KEV americain ne liste pas, sinon le mail affiche deux fois la meme faille.
    deja_connues = {str(v.get("cveID") or "").upper() for v in KEV_VULNS if isinstance(v, dict)}
    for v in entrees:
        if not isinstance(v, dict):
            continue
        try:
            date = datetime.strptime(str(v.get("dateAdded") or "")[:10], "%Y-%m-%d")
            date = date.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        if date < since:
            continue
        cve = str(v.get("cveId") or "").strip()
        euvd = str(v.get("euvdId") or "").strip()
        if not cve and not euvd:
            continue
        if cve and cve.upper() in deja_connues:
            continue
        etiquette = cve or euvd
        # Titre neutre volontairement : le bonus fixe ci-dessous remplace la detection textuelle,
        # exactement comme pour CISA KEV, pour ne pas declencher l'alerte immediate a chaque ajout.
        titre = f"{etiquette} — EUVD KEV (exploitation confirmée)"
        score, _ = compute_criticality(titre)
        score += 5
        sources = v.get("sources")
        articles.append(Article(
            source=SOURCE_EUVD,
            title=titre[:300],
            link=f"https://euvd.enisa.europa.eu/vulnerability/{euvd or cve}",
            date=date,
            category=ALERTS,
            detail=" · ".join(x for x in (
                f"EUVD {euvd}" if euvd else "",
                f"Sources : {', '.join(map(str, sources))[:120]}" if isinstance(sources, list) and sources else "",
            ) if x),
            score=score,
            severity=severity_badge(score),
            cves=(cve,) if cve else (),
        ))
    log.info("%s: %d new", SOURCE_EUVD, len(articles))
    return articles, None


# Editeurs interroges directement chez le NVD : equipements de bordure, logiciels d'entreprise et
# la gamme Proton, que l'employeur soit concerne ou non.
NVD_VENDORS = (
    "ivanti", "citrix", "netscaler", "sonicwall", "fortinet", "palo alto", "big-ip",
    "veeam", "juniper", "vmware", "moveit",
    # Produits suivis comme cibles mais sans flux : NVD est leur seul canal rapide.
    "confluence", "jira", "okta", "adobe", "oracle", "manageengine",
    "proton", "yahoo", "ibm", "qradar", "aspera", "avigilon",
)
NVD_VENDOR_MAX = 10   # par editeur : un produit charge ne doit plus cacher les autres
NVD_MAX = 100         # total par collecte


def collect_nvd_vendors(session: requests.Session, since: datetime):
    """CVE recentes des editeurs cibles, interrogees une par une chez le NVD.

    Le KEV ne liste qu'apres coup une exploitation confirmee, et les flux PSIRT ne couvrent que
    les editeurs qui publient un RSS : une requete par mot-cle editeur capte les nouveautes avant.
    """
    fin = datetime.now(timezone.utc)
    debut = since
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    entetes = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    pause = 0.7 if NVD_API_KEY else 6.5
    articles: list[Article] = []
    erreurs: list[str] = []

    for editeur in NVD_VENDORS:
        if len(articles) >= NVD_MAX:
            break
        # Sans keywordExactMatch, le NVD cherche les mots separement : « exchange server »
        # ramenait tout CVE contenant a la fois « exchange » et « server ».
        exact = "&keywordExactMatch" if " " in editeur else ""
        url = (f"{NVD_URL}?keywordSearch={quote(editeur)}{exact}"
               f"&pubStartDate={fmt(debut)}&pubEndDate={fmt(fin)}&resultsPerPage=50")
        try:
            # Meme regle que pour Ransomware.live : la cle NVD ne suit pas une redirection.
            response = session.get(url, timeout=30, headers=entetes, stream=True,
                                   allow_redirects=not entetes)
            if entetes and 300 <= response.status_code < 400:
                response.close()
                erreurs.append(f"{editeur}: redirection refusee (cle API non transmise)")
                continue
            _verifier(response)
            data = _json_borne(response)
        except (requests.RequestException, ValueError, AttributeError) as exc:
            erreurs.append(f"{editeur}: {_raison_courte(exc)}")
            continue
        gardes = 0
        for item in data.get("vulnerabilities", []):
            if gardes >= NVD_VENDOR_MAX or len(articles) >= NVD_MAX:
                break
            cve = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve, dict):
                continue
            ident = str(cve.get("id") or "")
            if not ident:
                continue
            description = ""
            for d in cve.get("descriptions") or []:
                if isinstance(d, dict) and d.get("lang") == "en":
                    description = str(d.get("value") or "")
                    break
            try:
                date = datetime.strptime(str(cve.get("published") or "")[:19], "%Y-%m-%dT%H:%M:%S")
                date = date.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                continue
            if date < since:
                continue
            # La recherche NVD par mot-clé est floue : « oracle » ramenait un greffon WordPress
            # citant Oracle dans sa description. Le CPE tranche.
            produit_cpe = extract_product(cve)
            if produit_cpe and editeur.split()[0] not in produit_cpe:
                continue
            texte = f"{ident} {description}"
            cvss, _gravite = _cvss_du_cve(cve)
            score, _ = compute_criticality(texte)
            # La fiche NVD porte le CVSS : sans lui, une CVE 9.8 ne pesait que 2 points et
            # le second observateur (NVD) ne comptait que par sa presence (audit du 14/12).
            if cvss is not None:
                if cvss >= 9:
                    score += 3
                elif cvss >= 7:
                    score += 1
            articles.append(Article(
                source=SOURCE_NVD,
                title=f"{ident}: {description[:170]}"[:300],
                link=f"https://nvd.nist.gov/vuln/detail/{ident}",
                date=date,
                category=ALERTS,
                # « Éditeur interrogé » laissait croire que la CVE appartenait à cet éditeur :
                # la recherche NVD par mot-clé est floue, seuls les CPE vérifiés le prouvent.
                detail=(f"NVD search: {editeur} · product: {produit_cpe}"
                        if produit_cpe else f"NVD search: {editeur} (product not yet analysed)"),
                score=score,
                severity=severity_badge(score),
                cvss=cvss,
                cves=(ident,),
            ))
            gardes += 1
        # 50 requetes par 30 s avec cle, 5 sans : cette pause couvre les deux cas.
        time.sleep(pause)

    if erreurs and not articles:
        return [], f"{SOURCE_NVD}: {'; '.join(erreurs[:2])}"
    log.info("%s: %d new", SOURCE_NVD, len(articles))
    if len(articles) >= NVD_MAX:
        log.info("NVD (éditeurs): plafond %d atteint, la suite au run suivant", NVD_MAX)
    return articles, None


def victim_key(title: str) -> str:
    """Cle de rapprochement entre les deux sources dark web.

    L'API ecrit « Astino Berhad — revendique par qilin », RansomLook « Astino Berhad By qilin » :
    deux libelles, un seul evenement, et surtout deux liens differents que le dedoublonnage par
    URL ne peut pas rapprocher.
    """
    t = title.lower()
    for sep in (" — revendiqué par ", " by "):
        if sep in t:
            t = t.split(sep)[0]
            break
    t = re.sub(r"^\[disclosed\]\s*", "", t)
    t = re.sub(r"[^a-z0-9@. ]", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def dedupe_ransomware(results: list) -> list:
    """Ecarte les victimes RansomLook deja publiees par l'API Ransomware.live.

    La version de l'API est conservee : elle porte le pays, le secteur et un score plus eleve.
    Les victimes propres a RansomLook sont evidemment gardees.
    """
    connues = {victim_key(a.title) for articles, _ in results for a in articles
               if a.source == SOURCE_RANSOMWARE_API}
    if not connues:
        return results
    sortie = []
    for articles, err in results:
        sortie.append(([a for a in articles
                        if not (a.source == "RansomLook" and victim_key(a.title) in connues)], err))
    return sortie


def _date_iso(valeur) -> datetime | None:
    """Date ISO d'un champ VulnCheck, ou None : un champ absent ne doit pas perdre la source."""
    try:
        return datetime.fromisoformat(str(valeur).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def collect_vulncheck_kev(session: requests.Session, since: datetime):
    """VulnCheck KEV : les exploitations que CISA n'a pas encore listees.

    Community gratuit, attribution obligatoire. Le catalogue est un zip derriere une URL
    pre-signee : le jeton ne part que vers l'API, jamais vers l'hote de stockage. Deux
    signaux retenus, pour ne pas noyer le rapport : canaries (exploitation observee) ou
    rancon connu. Les CVE deja dans CISA KEV sont ecartees, comme pour EUVD.
    """
    jeton = _secret("VULNCHECK_API_KEY").strip()
    if not jeton:
        return [], None
    try:
        reponse = _get_publique(
            session, VULNCHECK_URL, timeout=TIMEOUT, stream=True, https_seulement=True,
            headers={"Accept": "application/json",
                     "Authorization": f"Bearer {jeton}"})
        _verifier(reponse)
        meta = json.loads(_lire_borne_ferme(reponse))
        data = meta.get("data") if isinstance(meta, dict) else None
        if not data or not isinstance(data[0], dict) or not data[0].get("url"):
            raise ValueError("reponse de backup sans url")
        entree = data[0]
        url_backup = str(entree["url"]).strip()
        if urlsplit(url_backup).scheme != "https":
            raise AdresseRefusee("url de backup non https")
        # URL pre-signee : aucune en-tete d'autorisation sur cette requete.
        reponse = _get_publique(session, url_backup, timeout=TIMEOUT, stream=True,
                                https_seulement=True)
        _verifier(reponse)
        archive = _lire_borne_ferme(reponse, TAILLE_MAX_VULNCHECK)
        annonce = str(entree.get("sha256") or entree.get("checksum") or "").strip().lower()
        if annonce and hashlib.sha256(archive).hexdigest() != annonce:
            raise ValueError("empreinte du catalogue differente")
        with zipfile.ZipFile(io.BytesIO(archive)) as paquet:
            noms = paquet.namelist()
            nom = VULNCHECK_FICHIER if VULNCHECK_FICHIER in noms else next(
                (n for n in noms if n.endswith(".json")), None)
            if nom is None:
                raise ValueError("zip sans JSON")
            # Le plafond borne le telechargement ; la taille decompressee est une autre
            # porte, et `getinfo` la donne avant de lire.
            info_zip = paquet.getinfo(nom)
            # ZIP_BZIP2 et ZIP_LZMA sont decompresses sans longueur maximale par `zipfile` :
            # on ne les accepte pas. Pour STORED et DEFLATED, `read(n)` transmet n au
            # decompresseur, et la lecture reste bornee meme si `file_size` est falsifie.
            if info_zip.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise ValueError("compression zip non supportee")
            if info_zip.file_size > TAILLE_MAX_CATALOGUE:
                taille = info_zip.file_size
                log.warning("%s: catalogue decompresse trop volumineux (%d octets)",
                            SOURCE_VULNCHECK, taille)
                raise ValueError(f"catalogue decompresse trop volumineux ({taille} octets)")
            with paquet.open(nom) as flux_zip:
                brut_json = flux_zip.read(TAILLE_MAX_CATALOGUE + 1)
            if len(brut_json) > TAILLE_MAX_CATALOGUE:
                log.warning("%s: catalogue decompresse trop volumineux (plus de %d octets)",
                            SOURCE_VULNCHECK, TAILLE_MAX_CATALOGUE)
                raise ValueError("catalogue decompresse depasse le plafond")
            entrees = json.loads(brut_json)
        if not isinstance(entrees, list):
            raise ValueError("catalogue illisible")
    except (requests.RequestException, ValueError, OSError, zipfile.BadZipFile) as exc:
        log.warning("%s: %s", SOURCE_VULNCHECK, _raison_courte(exc))
        log.debug("%s: %r", SOURCE_VULNCHECK, exc)
        return [], f"{SOURCE_VULNCHECK}: {_raison_courte(exc)}"

    connues = {str(v.get("cveID") or "").upper() for v in KEV_VULNS if isinstance(v, dict)}
    # Fenetre plus large que celle du rapport : une entree datee de la veille a minuit
    # tomberait entre deux runs de 07:00 et ne serait jamais vue.
    depuis = min(since, datetime.now(timezone.utc) - timedelta(days=VULNCHECK_DAYS))
    articles = []
    for e in entrees:
        if not isinstance(e, dict):
            continue
        ajout = _date_iso(e.get("date_added"))
        if ajout is None or ajout < depuis:
            continue
        cves = tuple(str(c).strip().upper() for c in (e.get("cve") or []) if str(c).strip())
        if not cves or all(c in connues for c in cves):
            continue
        canaries = bool(e.get("reported_exploited_by_vulncheck_canaries"))
        rancon = e.get("knownRansomwareCampaignUse") == "Known"
        if not (canaries or rancon):
            continue
        cve = cves[0]
        link = f"https://nvd.nist.gov/vuln/detail/{cve}"
        titre = f"{cve}: {e.get('vendorProject') or '?'} {e.get('product') or '?'}"[:300]
        description = e.get("shortDescription") or ""
        marques = [nom for nom, vrai in (("canaries", canaries), ("rancon", rancon)) if vrai]
        cisa = _date_iso(e.get("cisa_date_added"))
        avant = "hors CISA"
        if cisa is not None:
            jours = (cisa - ajout).days
            avant = f"VulnCheck {jours} j avant CISA" if jours > 0 else "dans CISA"
        detail = " · ".join([x for x in (f"ajouté au KEV le {ajout:%Y-%m-%d}", avant,
                                          ", ".join(marques), description) if x])
        text = f"{titre} {description}"
        countries = detect_countries(text)
        tags = analyse_badges(text, countries)
        if rancon:
            tags = f"🔥 {tags}".strip()
        score, _ = compute_criticality(text)
        score += 5
        if rancon:
            score += 5
        if canaries:
            score += 2
        if KEV_ALWAYS_CRITICAL:
            score = max(score, CRITICAL_THRESHOLD)
        articles.append(
            Article(
                source=SOURCE_VULNCHECK,
                title=titre,
                link=link,
                date=ajout,
                category=ALERTS,
                detail=detail,
                tags=tags,
                score=score,
                severity=severity_badge(score),
                countries=countries,
                stack=detect_stack(text),
                cves=tuple(sorted(extract_cves(titre) | extract_cves(description))),
                ttps=detect_ttps(text),
                actors=detect_actors(text),
            )
        )
    articles.sort(key=lambda a: (a.score, a.date), reverse=True)
    log.info("%s: %d new", SOURCE_VULNCHECK, len(articles))
    return _plafonner(articles, MAX_VULNCHECK, SOURCE_VULNCHECK), None


def collect_cisa_kev(session: requests.Session, seen: set[str]):
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        response = session.get(url, timeout=TIMEOUT, stream=True)
        _verifier(response)
        data = json.loads(_lire_borne_ferme(response))
        vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
        if not isinstance(vulns, list):
            raise ValueError("invalid vulnerabilities field")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        vulns = _read_kev_cache()
        if not vulns:
            log.warning("CISA KEV: %s", exc)
            return [], f"CISA KEV: {_raison_courte(exc)}"
        log.warning("CISA KEV unavailable (%s): using local cache (%d entries)",
                    exc, len(vulns))
    else:
        if vulns:  # ne jamais écraser un cache valide avec une réponse vide
            _write_kev_cache(vulns)

    KEV_VULNS[:] = vulns  # catalogue complet : classement des fournisseurs + synchronisation de la base
    cutoff = (datetime.now(timezone.utc) - timedelta(days=KEV_DAYS)).date()
    articles = []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        try:
            date = datetime.strptime(v["dateAdded"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError):
            continue
        if date.date() < cutoff:
            continue
        cve = str(v.get("cveID") or "unknown CVE")
        link = f"https://nvd.nist.gov/vuln/detail/{cve}"
        if not IGNORE_SEEN and link in seen:
            continue
        title = f"{cve}: {v.get('vendorProject', '?')} {v.get('product', '?')}"[:300]
        description = v.get("shortDescription") or ""
        # L'échéance fédérale de remédiation est l'information la plus actionnable du KEV : elle
        # passe en tête du détail, sinon le résumé la repousse hors de l'extrait du mail.
        detail = description
        echeance = str(v.get("dueDate") or "").strip()
        if echeance:
            try:
                jour = datetime.strptime(echeance, "%Y-%m-%d").strftime("%d/%m/%Y")
            except ValueError:
                jour = echeance
            detail = f"échéance CISA : {jour} · {description}"
        elif v.get("cwes"):
            classes = ", ".join(str(c) for c in list(v["cwes"])[:2])
            detail = f"{classes} · {description}"
        text = f"{title} {description}"
        countries = detect_countries(text)
        tags = analyse_badges(text, countries)
        score, _ = compute_criticality(text)
        score += 5  # toute entrée du KEV est, par définition, exploitée dans la nature
        if v.get("knownRansomwareCampaignUse") == "Known":
            tags = f"🔥 {tags}".strip()
            score += 5
        if KEV_ALWAYS_CRITICAL:
            score = max(score, CRITICAL_THRESHOLD)
        articles.append(
            Article(
                source=SOURCE_KEV,
                title=title,
                link=link,
                date=date,
                category=ALERTS,
                detail=detail,
                tags=tags,
                score=score,
                severity=severity_badge(score),
                countries=countries,
                stack=detect_stack(text),
                cves=tuple(sorted(extract_cves(title) | extract_cves(description))),
                ttps=detect_ttps(text),
                actors=detect_actors(text),
            )
        )
    articles.sort(key=lambda a: (a.score, a.date), reverse=True)
    log.info("CISA KEV: %d new", len(articles))
    return _plafonner(articles, MAX_KEV, "CISA KEV"), None


def _read_metasploit_cache() -> set[str]:
    try:
        data = json.loads(Path(METASPLOIT_CACHE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    if not isinstance(data, dict):
        return set()
    cves = data.get("cves", [])
    return {str(c).upper() for c in cves} if isinstance(cves, list) else set()


def _write_metasploit_cache(cves: set[str]) -> None:
    _write_json_atomic(
        METASPLOIT_CACHE_FILE,
        {"fetched_at": datetime.now(timezone.utc).isoformat(),
         "count": len(cves), "cves": sorted(cves)},
    )


def collect_metasploit_cves(session: requests.Session):
    """Signale les CVE qui viennent de recevoir un module Metasploit.

    La liste de la source est cumulative (plus de trois mille CVE depuis 1999) : l'information
    n'est pas son contenu mais sa différence avec la veille précédente. Un module public marque
    le passage du simple PoC au stade armé, souvent avant l'inscription au KEV.
    """
    try:
        response = session.get(METASPLOIT_URL, timeout=TIMEOUT, stream=True)
        _verifier(response)
        texte = _lire_borne_ferme(response).decode("utf-8", "replace")
    except requests.RequestException as exc:
        log.warning("%s: %s", SOURCE_METASPLOIT, exc)
        return [], f"{SOURCE_METASPLOIT}: {_raison_courte(exc)}"

    actuels = {m.group(0).upper() for m in RE_CVE.finditer(texte)}
    if not actuels:
        return [], f"{SOURCE_METASPLOIT}: liste vide"

    connus = _read_metasploit_cache()
    # Premier passage : on enregistre la base sans publier trois mille lignes d'un coup.
    if not connus:
        _write_metasploit_cache(actuels)
        log.info("%s: base de %d CVE enregistrée", SOURCE_METASPLOIT, len(actuels))
        return [], None

    nouveaux = sorted(actuels - connus)
    # Union : si la source tronque sa liste un jour, on ne perd pas la mémoire des CVE connues.
    _write_metasploit_cache(connus | actuels)

    articles = []
    for cve in nouveaux[:METASPLOIT_MAX]:
        titre = f"{cve}: Metasploit module published"
        score, _ = compute_criticality(titre)
        score += 6  # module armé : même bonus qu'une exploitation constatée
        articles.append(
            Article(
                source=SOURCE_METASPLOIT,
                title=titre,
                link=f"https://nvd.nist.gov/vuln/detail/{cve}",
                date=datetime.now(timezone.utc),
                category=ALERTS,
                detail="Public exploit module added to Metasploit",
                score=score,
                severity=severity_badge(score),
                cves=(cve,),
            )
        )
    log.info("%s: %d new", SOURCE_METASPLOIT, len(articles))
    return articles, None


def fetch_mirage_stats(session: requests.Session) -> dict[str, tuple[int, int]]:
    """Tentatives observées par les pots de miel OffSeq, indexées par CVE.

    Ce n'est pas une source d'articles mais un enrichissement : le KEV dit qu'une faille est
    exploitée, ce flux dit à quel point elle est scannée. Renvoie un dictionnaire vide en cas
    d'échec, sans jamais faire tomber la collecte.
    """
    try:
        response = session.get(MIRAGE_URL, timeout=20, stream=True)
        _verifier(response)
        lignes = _lire_borne_ferme(response).decode("utf-8", "replace").splitlines()
    except (requests.RequestException, ValueError, OSError) as exc:
        log.warning("Mirage feed: %s", exc)
        return {}

    stats: dict[str, tuple[int, int]] = {}
    for ligne in lignes[1:]:
        colonnes = ligne.split(",")
        if len(colonnes) < 5:
            continue
        cve = colonnes[0].strip().upper()
        if not cve.startswith("CVE-"):
            continue
        try:
            tentatives, sources = int(colonnes[3]), int(colonnes[4])
        except ValueError:
            continue
        stats[cve] = (tentatives, sources)
    log.info("Mirage feed: %d CVE enrichies", len(stats))
    return stats


#: Plates-formes ou le premier segment du chemin designe un canal, pas un article.
_SOCIAUX = {"t.me", "github.com", "www.github.com", "x.com", "twitter.com", "bsky.app"}


def _source_key(source: str) -> str:
    """Cle stable d'une source de sighting : le canal ou le media, jamais le billet.

    Trois formes coexistent : `https://t.me/poxek/6482` (un canal), `Telegram/<id>` (un
    libelle) et l'URL d'un article. Compter l'URL entiere compterait chaque billet ; compter
    l'hote seul ecraserait tous les canaux Telegram en un. Sur une plateforme, l'hote et le
    premier segment donnent le canal (`t.me/poxek`, `github.com/<depot>`) ; ailleurs, l'hote
    suffit, puisque deux articles du meme media ne sont qu'une source. Un libelle garde sa
    valeur, sauf la date finale qu'un flux peut y coller.
    """
    source = (source or "").strip()
    source = re.sub(r"\s*[-–]\s*\(\d{4}-\d{2}-\d{2}\)\s*$", "", source)
    if "//" in source:
        morceaux = urlsplit(source)
        hote = morceaux.netloc.lower()
        chemin = morceaux.path.strip("/")
        premier = chemin.split("/")[0] if chemin else ""
        if hote == "bsky.app" and premier == "profile" and len(chemin.split("/")) > 2:
            return f"{hote}/profile/{chemin.split('/')[1]}"
        if premier.startswith("@") or hote in _SOCIAUX:
            return f"{hote}/{premier}" if premier else hote
        return hote
    return source[:60]


def _circl_sightings(session: requests.Session, type_sighting: str,
                     jours: int) -> dict[str, list]:
    """Sightings d'un type donne, par CVE : (nombre, derniere date, hotes sources)."""
    depuis = (datetime.now(timezone.utc) - timedelta(days=jours)).strftime("%Y-%m-%d")
    lignes: list = []
    for page in range(1, 4):
        try:
            response = session.get(CIRCL_URL, timeout=TIMEOUT, stream=True,
                                   params={"type": type_sighting, "date_from": depuis,
                                           "per_page": 1000, "page": page})
            _verifier(response)
            donnees = _json_borne(response)
        except Exception as exc:      # noqa: BLE001 - un enrichissement ne casse pas le run
            log.warning("CIRCL sightings (%s): %s", type_sighting, exc)
            break
        page_lignes = donnees.get("data") if isinstance(donnees, dict) else None
        if not isinstance(page_lignes, list) or not page_lignes:
            break
        lignes.extend(page_lignes)
        if len(page_lignes) < 1000:
            break

    stats: dict[str, list] = {}
    for ligne in lignes:
        if not isinstance(ligne, dict):
            continue
        cve = str(ligne.get("vulnerability") or ligne.get("vuln_id") or "").upper()
        if not cve.startswith("CVE-"):
            continue
        creation = str(ligne.get("creation_timestamp") or "")[:10]
        entree = stats.setdefault(cve, [set(), ""])
        entree[1] = max(entree[1], creation)
        source = str(ligne.get("source") or "")
        if source:
            entree[0].add(_source_key(source))
    return stats


def fetch_circl_sightings(session: requests.Session, jours: int = 7) -> dict[str, tuple[int, int, str]]:
    """Sightings d'exploitation et de PoC public recents, par CVE.

    Enrichissement, pas une source : le KEV dit qu'une faille est exploitee, ce flux dit
    combien de fois, quand, par combien de sources (Shadowserver, CIRCL KEV, rapports
    sociaux), et si un PoC public existe. Lecture publique, sans jeton. Un type en echec
    rend un dictionnaire vide pour lui, sans toucher a l'autre.
    """
    exploites = _circl_sightings(session, "exploited", jours)
    pocs = _circl_sightings(session, "published-proof-of-concept", jours)
    resultat: dict[str, tuple[int, int, str]] = {}
    for cve in set(exploites) | set(pocs):
        hotes, jour = exploites.get(cve, [set(), ""])
        hotes_poc, jour_poc = pocs.get(cve, [set(), ""])
        resultat[cve] = (len(hotes), len(hotes_poc), max(jour, jour_poc))
    return resultat


def enrich_with_circl(groups: dict[str, list[Article]],
                      stats: dict[str, tuple[int, int, str]]) -> int:
    """Ajoute les sightings CIRCL (exploitations et PoC publics) au detail des articles.

    Aucune ligne n'est ajoutee : seule la ligne de detail existante gagne le contexte.
    """
    if not stats:
        return 0
    enrichis = 0
    for articles in groups.values():
        for article in articles:
            for cve in article.cves:
                info = stats.get(cve.upper())
                if not info:
                    continue
                nb_expl, nb_poc, dernier = info
                morceaux = []
                if nb_expl:
                    morceaux.append(f"CIRCL : {nb_expl} source(s) d'exploitation")
                if nb_poc:
                    morceaux.append(f"PoC public : {nb_poc} source(s)")
                if not morceaux:
                    continue
                texte = f"{cve} : " + " · ".join(morceaux)
                if dernier:
                    texte += f", derniere observation le {dernier}"
                article.detail = f"{article.detail} · {texte}" if article.detail else texte
                enrichis += 1
                break
    if enrichis:
        log.info("CIRCL sightings: %d article(s) enrichi(s)", enrichis)
    return enrichis


def enrich_with_mirage(groups: dict[str, list[Article]],
                       stats: dict[str, tuple[int, int]]) -> int:
    """Ajoute la télémétrie OffSeq au détail des articles citant une CVE concernée.

    Retourne le nombre d'articles enrichis. Aucune ligne n'est ajoutée au rapport : seule la
    ligne de détail existante gagne le contexte.
    """
    if not stats:
        return 0
    enrichis = 0
    for articles in groups.values():
        for article in articles:
            for cve in article.cves:
                info = stats.get(cve.upper())
                if not info:
                    continue
                tentatives, sources = info
                texte = f"{tentatives:,} attempts · {sources} sources (OffSeq honeypots)"
                article.detail = f"{article.detail} · {texte}" if article.detail else texte
                enrichis += 1
                break
    if enrichis:
        log.info("Mirage feed: %d article(s) enrichi(s)", enrichis)
    return enrichis


def _github_advisories(session: requests.Session, url: str, parametres: dict,
                       entetes: dict) -> list:
    """Une page de l'API Advisory ; leve si le format n'est pas celui attendu."""
    r = session.get(url, params=parametres, timeout=TIMEOUT, headers=entetes, stream=True)
    _verifier(r)
    data = _json_borne(r)
    if not isinstance(data, list):
        raise ValueError("unexpected format")
    return data


def _github_jours(since: datetime) -> list[str]:
    """Les jours UTC de la fenetre, du plus ancien au plus recent."""
    jour = since.astimezone(timezone.utc).date()
    fin = datetime.now(timezone.utc).date()
    jours: list[str] = []
    while jour <= fin:
        jours.append(jour.isoformat())
        jour += timedelta(days=1)
    return jours


def collect_github_advisories(session: requests.Session, since: datetime):
    """GitHub Advisory Database (API) : complète les flux RSS pour l'open source."""
    url = "https://api.github.com/advisories"
    # Sans jeton, l'API plafonne a 60 requetes par heure et par IP — or les runners GitHub Actions
    # partagent leurs plages d'adresses : la source disparaissait alors dans le bandeau d'erreurs.
    entetes = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        entetes["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    # Une seule page de 100 ne couvrait que les avis les plus recents : le 30 octobre,
    # CVE-2026-93680 (publiee la veille a 18:31) etait derriere la page. La pagination par
    # jour, bornee par MAX_GITHUB_COLLECT, couvre toute la fenetre.
    data: list = []
    erreurs: list[str] = []
    echecs_suite = 0
    limite_atteinte = False
    # Sans jeton, l'API anonyme plafonne a 60 requetes/heure : une seule page par jour, plus
    # une requete dediee aux critiques — sur une journee a 500 avis, ce sont eux qui comptent.
    pages_max = GITHUB_PAGES_PER_DAY if GITHUB_TOKEN else 1
    filtres: list[dict] = []
    for jour in _github_jours(since):
        filtres.append({"published": jour})
        if not GITHUB_TOKEN:
            filtres.append({"published": jour, "severity": "critical"})
    for filtre in filtres:
        for page in range(1, pages_max + 1):
            parametres = {"per_page": 100, "page": page, **filtre}
            try:
                lot = _github_advisories(session, url, parametres, entetes)
            except (requests.RequestException, ValueError) as exc:
                erreurs.append(f"{filtre['published']} page {page} : {_raison_courte(exc)}")
                texte_exc = str(exc)
                if "403" in texte_exc or "429" in texte_exc:
                    # Limite atteinte : insister ne ferait qu'empirer le quota.
                    limite_atteinte = True
                    break
                echecs_suite += 1
                if echecs_suite >= 3:
                    break
                continue
            echecs_suite = 0
            if not lot:
                break
            data.extend(lot)
            if len(lot) < 100 or len(data) >= MAX_GITHUB_COLLECT:
                break
        if limite_atteinte or len(data) >= MAX_GITHUB_COLLECT:
            break
    if not data and erreurs:
        log.warning("GitHub Advisory: %s", erreurs[0])
        return [], f"GitHub Advisory: {erreurs[0]}"
    if erreurs:
        log.info("GitHub Advisory: %d page(s) en echec", len(erreurs))
    articles = []
    vus: set[str] = set()
    for adv in data:
        if not isinstance(adv, dict):
            continue
        try:
            date = datetime.fromisoformat(str(adv.get("published_at", "")).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            continue
        if date < since:
            continue
        link = adv.get("html_url") or ""
        if not link.startswith("https://"):
            continue
        if link in vus:
            continue                    # la requete malware peut recouper la liste generale
        vus.add(link)
        cve = adv.get("cve_id") or ""
        ghsa = adv.get("ghsa_id") or ""
        identifier = cve or ghsa or "GHSA"
        summary = adv.get("summary") or "GitHub advisory"
        title = f"{identifier}: {summary}"[:300]
        cvss = _valeur_cvss(adv.get("cvss"))
        severity = (adv.get("severity") or "").lower()
        score = 4
        if severity == "critical":
            score += 5
        elif severity == "high":
            score += 3
        elif severity == "moderate":
            score += 1
        if isinstance(cvss, (int, float)) and cvss >= 9:
            score += 2
        score += SOURCE_WEIGHTS.get(SOURCE_GITHUB, 0)
        cves = extract_cves(summary)
        if cve:
            cves.add(str(cve).upper())
        text = f"{title} {summary}"
        countries = detect_countries(text)
        articles.append(
            Article(
                source=SOURCE_GITHUB,
                title=title,
                link=link,
                date=date,
                category=ALERTS,
                detail=summary[:800],
                tags=analyse_badges(text, countries),
                score=score,
                severity=severity_badge(score),
                countries=countries,
                stack=detect_stack(text),
                cves=tuple(sorted(cves)),
                ttps=detect_ttps(text),
                actors=detect_actors(text),
                cvss=cvss,
            )
        )
    # Les critiques d'abord : le plafond de conservation ne doit pas noyer une CVE 9.8.
    articles.sort(key=lambda a: (a.severity == "🔴", a.score, a.date), reverse=True)
    log.info("GitHub Advisory: %d new", len(articles))
    gardees = _plafonner(articles, MAX_GITHUB_ADVISORIES, "GitHub Advisory")
    if erreurs:
        # Une page perdue est une couverture partielle : le bandeau doit le dire, pas un log INFO.
        log.warning("GitHub Advisory: %d page(s) en echec", len(erreurs))
        return gardees, f"GitHub Advisory: {len(erreurs)} page(s) en echec"
    return gardees, None


def top_vendors(vulns: list[dict], today: str, days: int = VENDORS_DAYS,
                n: int = VENDORS_N) -> list[dict]:
    """Fournisseurs avec le plus de failles ajoutées au KEV sur `days` jours.

    Compare au classement des `days` précédents : ▲ (monte), ▼ (descend), = (stable), 🆕 (absent avant).
    Attention : ce sont des vulnérabilités EXPLOITÉES (entrées KEV), pas un nombre d'attaques."""
    now = datetime.fromisoformat(today).date()
    end = now.isoformat()
    start = (now - timedelta(days=days)).isoformat()
    start_previous = (now - timedelta(days=2 * days)).isoformat()

    names: dict[str, str] = {}          # clé insensible à la casse -> graphie d'affichage
    current: Counter = Counter()
    previous: Counter = Counter()
    for v in vulns:
        if not isinstance(v, dict):
            continue
        d = str(v.get("dateAdded", ""))
        name = str(v.get("vendorProject", "")).strip() or "?"
        key = name.casefold()
        if start <= d <= end:
            current[key] += 1
        elif start_previous <= d < start:
            previous[key] += 1
        else:
            continue
        names.setdefault(key, name)

    def rank(counter: Counter) -> list[str]:
        return [k for k, _ in sorted(counter.items(), key=lambda kv: (-kv[1], names[kv[0]].casefold()))]

    previous_rank = {k: i for i, k in enumerate(rank(previous), 1)}
    result = []
    for position, key in enumerate(rank(current)[:n], 1):
        if key not in previous_rank:
            arrow = "🆕"
        elif previous_rank[key] > position:
            arrow = "▲"
        elif previous_rank[key] < position:
            arrow = "▼"
        else:
            arrow = "="
        result.append({"vendor": names[key], "count": current[key],
                       "previous": previous.get(key, 0), "arrow": arrow})
    return result


# --- Enrichissement : EPSS (FIRST) et CVSS (NVD) -----------------------------
_EPSS_CACHE: dict[str, float] | None = None


def _load_epss_bulk(session: requests.Session) -> dict[str, float]:
    """Télécharge le CSV quotidien EPSS (une requête, tous les scores)."""
    try:
        r = session.get(EPSS_CSV_URL, timeout=60, stream=True)
        _verifier(r)
        donnees = decompresser_borne(_lire_borne_ferme(r), plafond=TAILLE_MAX_EPSS)
        with io.TextIOWrapper(io.BytesIO(donnees), encoding="utf-8-sig",
                              newline="") as stream:
            rows = (line for line in stream if not line.startswith("#"))
            result: dict[str, float] = {}
            for row in csv.DictReader(rows):
                try:
                    result[str(row["cve"]).upper()] = float(row["epss"])
                except (KeyError, TypeError, ValueError):
                    continue
            return result
    except (requests.RequestException, OSError, ValueError, KeyError) as exc:
        log.warning("EPSS (CSV) unavailable: %s", exc)
        return {}


def fetch_epss(session: requests.Session, cves: list[str]) -> dict[str, float]:
    """EPSS = probabilité (0 à 1) qu'une CVE soit exploitée dans les 30 prochains jours.

    Utilise le CSV quotidien (usage recommandé pour du bulk), avec repli sur l'API CVE par CVE.
    """
    global _EPSS_CACHE
    if _EPSS_CACHE is None:
        _EPSS_CACHE = _load_epss_bulk(session)
    if _EPSS_CACHE:
        result = {c: _EPSS_CACHE[c] for c in cves if c in _EPSS_CACHE}
        log.info("EPSS: %d/%d CVE filled (CSV)", len(result), len(cves))
        return result

    result = {}
    for i in range(0, len(cves), 50):
        batch = cves[i:i + 50]
        try:
            r = session.get(f"{EPSS_URL}?cve={','.join(batch)}", timeout=20, stream=True)
            _verifier(r)
            for row in _json_borne(r).get("data", []):
                try:
                    result[str(row["cve"]).upper()] = float(row["epss"])
                except (KeyError, TypeError, ValueError):
                    continue
        except (requests.RequestException, ValueError, AttributeError) as exc:
            log.warning("EPSS (API) unavailable: %s", exc)
            break
    log.info("EPSS: %d/%d CVE filled (API)", len(result), len(cves))
    return result


def extract_cvss(cve_json: dict) -> float | None:
    metrics = cve_json.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            score = (m.get("cvssData") or {}).get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def extract_product(cve_json: dict) -> str | None:
    """Éditeur et produit visés, lus dans le premier CPE du NVD.

    Un titre Sploitus dit « CVE-2023-25157 exploit » et rien d'autre ; la réponse NVD contient
    déjà « cpe:2.3:a:apache:ofbiz:… », donc l'information ne coûte aucune requête de plus.
    """
    for configuration in cve_json.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                morceaux = str(match.get("criteria") or "").split(":")
                if len(morceaux) > 4:
                    editeur, produit = morceaux[3], morceaux[4]
                    if editeur not in ("", "*", "-") and produit not in ("", "*", "-"):
                        return f"{editeur} {produit}".replace("_", " ").strip()
    return None


def fetch_cvss(session: requests.Session, cve: str) -> tuple[float | None, bool, str | None]:
    """Retourne (score, limite_de_debit_atteinte, produit_ou_None)."""
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    try:
        r = session.get(NVD_URL, params={"cveId": cve}, headers=headers, timeout=20,
                        stream=True, allow_redirects=not headers)
    except requests.RequestException as exc:
        log.warning("NVD %s: %s", cve, exc)
        return None, False, None
    if headers and 300 <= r.status_code < 400:
        r.close()
        log.warning("NVD: redirection refusee pour %s (cle API non transmise)", cve)
        return None, False, None
    if r.status_code == 403:
        # Lire un debut de corps avant `close()` : apres fermeture, `r.text` vaut '' et le
        # motif NVD disparait (constat 1.8.25) ; le lire entier chargeait une reponse
        # hostile (constat 1.8.26).
        motif = _debut_borne(r)
        log.warning("NVD 403 for %s: missing/invalid API key or access denied (%s)",
                    cve, motif)
        return None, True, None
    if r.status_code == 429:
        r.close()
        log.warning("NVD: rate limit reached, stopping CVSS lookups for this run")
        return None, True, None
    if r.status_code != 200:
        r.close()
        return None, False, None
    try:
        vulns = json.loads(_lire_borne_ferme(r)).get("vulnerabilities", [])
    except (ValueError, AttributeError):
        return None, False, None
    if not vulns:
        return None, False, None  # CVE trop récente, pas encore analysée par le NVD
    cve_json = vulns[0].get("cve", {})
    return extract_cvss(cve_json), False, extract_product(cve_json)


def enrich(session: requests.Session, groups: dict[str, list[Article]],
           cvss_cache: dict[str, float],
           product_cache: dict[str, str] | None = None) -> dict[str, dict]:
    """Ajoute EPSS/CVSS/produit aux articles qui citent des CVE, puis recalcule score et pastille."""
    articles = [a for v in groups.values() for a in v if a.cves]
    if not articles:
        return {}
    all_cves = sorted({c for a in articles for c in a.cves})
    epss = fetch_epss(session, all_cves)
    produits = dict(product_cache or {})

    # CVSS : CVE des articles les plus dangereux d'abord, en respectant la limite de débit du NVD
    order: list[str] = []
    for a in sorted(articles, key=lambda x: x.score, reverse=True):
        for c in a.cves:
            if c not in order:
                order.append(c)
    cvss = {c: cvss_cache[c] for c in all_cves if c in cvss_cache}
    to_fetch = [c for c in order if c not in cvss][:MAX_CVSS]
    pause = 0.7 if NVD_API_KEY else 6.5
    for i, c in enumerate(to_fetch):
        if _budget_epuise():
            log.warning("CVSS: budget epuise, %d CVE non interrogees", len(to_fetch) - i)
            break
        if i:
            time.sleep(pause)
        score, rate_limited, produit = fetch_cvss(session, c)
        if score is not None:
            cvss[c] = score
        if produit:
            produits[c] = produit
        if rate_limited:
            break
    log.info("CVSS: %d/%d CVE filled (cache included)", len(cvss), len(all_cves))

    for a in articles:
        e_values = [epss[c] for c in a.cves if c in epss]
        c_values = [cvss[c] for c in a.cves if c in cvss]
        a.epss = max(e_values) if e_values else None
        a.cvss = max(c_values) if c_values else None
        a.product = next((produits[c] for c in a.cves if c in produits), None)
        a.score += enrichment_bonus(a.epss, a.cvss)
        if a.source == SOURCE_KEV and KEV_ALWAYS_CRITICAL:
            a.score = max(a.score, CRITICAL_THRESHOLD)
        a.severity = severity_badge(a.score)
    for items in groups.values():
        items.sort(key=lambda a: (a.score, a.date), reverse=True)
    return {c: {"epss": epss.get(c), "cvss": cvss.get(c), "produit": produits.get(c)}
            for c in all_cves}


# --- Rendu -------------------------------------------------------------------
def compute_totals(groups: dict[str, list[Article]]) -> dict:
    articles = [a for v in groups.values() for a in v]
    cves = {c for a in articles for c in a.cves}
    ttp_top = Counter(c for a in articles for c in a.ttps).most_common(5)
    actor_top = Counter(c for a in articles for c in a.actors).most_common(5)
    by_country = Counter(c for a in articles for c in a.countries)
    return {
        "total": len(articles),
        "critical": sum(1 for a in articles if a.severity == "🔴"),
        "important": sum(1 for a in articles if a.severity == "🟠"),
        "cves": len(cves),
        "cves_ransomware": len({c for a in articles if "🔥" in a.tags for c in a.cves}),
        "attacks": sum(1 for a in articles if a.source == SOURCE_RANSOMWARE_LIVE),
        "campaigns": sum(1 for a in articles if "⚡" in a.tags),
        # Orca est un jeu de donnees externe, pas un des 199 flux/API du bandeau.
        "active_sources": len([s for s in groups if s != SOURCE_ORCA]),
        "total_sources": len(RSS_SOURCES) + EXTRA_SOURCES,
        "by_country": by_country,
        "countries": len(by_country),
        "ttp_top": ttp_top,
        "actor_top": actor_top,
    }


def top_priorities(groups: dict[str, list[Article]], n: int = TOP_N,
                   max_kev: int = TOP_MAX_KEV) -> list[Article]:
    """Importants/critiques uniquement, triés par score ; les entrées KEV sont plafonnées."""
    every = [a for v in groups.values() for a in v if a.score >= IMPORTANT_THRESHOLD]
    every.sort(key=lambda a: (a.score, a.date), reverse=True)
    chosen: list[Article] = []
    kev_count = 0
    for a in every:
        if a.source == SOURCE_KEV:
            if kev_count >= max_kev:
                continue
            kev_count += 1
        chosen.append(a)
        if len(chosen) >= n:
            break
    return chosen


def limit_for_email(groups: dict[str, list[Article]],
                    max_total: int | None = None) -> dict[str, list[Article]]:
    """Réduit le nombre d'articles affichés pour rester sous la limite de Gmail.

    Distribution circulaire (rang 0 de chaque source, puis rang 1...) : on garde
    les meilleurs scores de chaque source plutôt que de vider les dernières catégories.
    """
    if max_total is None:
        max_total = MAX_EMAIL_ARTICLES
    total = sum(len(v) for v in groups.values())
    if total <= max_total:
        # On filtre aussi ici : un groupe vide ferait planter le rendu (articles[0]).
        return {source: articles for source, articles in groups.items() if articles}
    result: dict[str, list[Article]] = {source: [] for source in groups}
    position = 0
    remaining = max_total
    while remaining > 0:
        added = False
        for source, articles in groups.items():
            if position < len(articles) and remaining > 0:
                result[source].append(articles[position])
                remaining -= 1
                added = True
        if not added:
            break
        position += 1
    log.info("E-mail: %d/%d items displayed (cap %d)", max_total - remaining, total, max_total)
    return {source: articles for source, articles in result.items() if articles}


def country_sections(groups: dict[str, list[Article]],
                     per_country: int = MAX_ARTICLES_PER_COUNTRY,
                     max_total: int = MAX_COUNTRY_ARTICLES) -> list[tuple[str, list[Article]]]:
    """Articles rattachés à chaque pays de l'empreinte IBM, le plus fourni d'abord.

    Un article peut apparaître dans plusieurs pays : la liste par pays ne garde que le titre,
    le détail complet restant dans les rubriques par source.
    """
    ranked = sorted((a for v in groups.values() for a in v),
                    key=lambda a: (a.score, a.date), reverse=True)
    buckets: dict[str, list[Article]] = {}
    budget = max_total
    for a in ranked:
        if budget <= 0:
            break
        for code in a.countries:
            if code not in COUNTRIES:
                continue
            bucket = buckets.setdefault(code, [])
            if len(bucket) < per_country:
                bucket.append(a)
                budget -= 1
    return sorted(buckets.items(), key=lambda kv: (-len(kv[1]), COUNTRIES[kv[0]]["name"]))


def _stack_watch_item(a: Article) -> bool:
    """La rubrique stack ne garde que les articles porteurs d'un signal sécurité.

    Sans ce filtre, « Microsoft 365 » ramènerait toutes les annonces produit ; un article y entre
    donc seulement s'il cite une CVE, une technique/campagne/ransomware, ou si son titre parle
    vraiment de sécurité.
    """
    return bool(a.cves) or any(m in a.tags for m in ("💥", "⚡", "🔥")) or is_relevant(a.title)


def stack_sections(groups: dict[str, list[Article]],
                   per_product: int = MAX_STACK_PER_PRODUCT,
                   max_total: int = MAX_STACK_ARTICLES) -> list[tuple[str, list[Article]]]:
    """Articles rattachés à chaque produit de ta stack, dans l'ordre Box, Slack, Teams, Outlook."""
    ranked = sorted((a for v in groups.values() for a in v),
                    key=lambda a: (a.score, a.date), reverse=True)
    buckets: dict[str, list[Article]] = {}
    budget = max_total
    for a in ranked:
        if budget <= 0:
            break
        if not _stack_watch_item(a):
            continue
        for name in a.stack:
            bucket = buckets.setdefault(name, [])
            if len(bucket) < per_product:
                bucket.append(a)
                budget -= 1
    order = list(STACK_PRODUCTS)
    return sorted(buckets.items(), key=lambda kv: order.index(kv[0]) if kv[0] in order else 99)


def _format_epss(epss: float | None) -> str:
    if epss is None:
        return "EPSS n/a"
    return "EPSS <1 %" if epss < 0.01 else f"EPSS {epss * 100:.0f} %"


def _reminder_line(r: dict) -> str:
    parts = [f"seen for {r['days']} d", _format_epss(r["epss"]), "still in KEV"]
    if r["ransomware"]:
        parts.append("🔥 ransomware")
    return " · ".join(parts)


def _vendor_line(f: dict) -> str:
    return f"{f['vendor']} ({f['count']}) {f['arrow']}"


def _badges(a: Article) -> str:
    return " ".join(x for x in (a.severity, a.tags) if x)


def _metrics(a: Article) -> str:
    parts = []
    # Le produit visé d'abord : « apache ofbiz » vaut mieux qu'un simple numéro de CVE.
    if a.product:
        parts.append(a.product)
    if a.epss is not None:
        parts.append("EPSS <1 %" if a.epss < 0.01 else f"EPSS {a.epss * 100:.0f} %")
    if a.cvss is not None:
        parts.append(f"CVSS {a.cvss:.1f}")
    # Couverture inhabituelle : plusieurs rédactions en parlent, ce qui explique un score haut
    # même sur une faille ancienne.
    if a.corroborated >= CORROBORATION_MIN:
        parts.append(f"{a.corroborated} sources")
    return " · ".join(parts)


def _qualifiers(a: Article) -> str:
    parts = []
    if a.ttps:
        parts.append("TTP " + ", ".join(a.ttps))
    if a.actors:
        parts.append("Actor " + ", ".join(a.actors))
    return " · ".join(parts)


def _country_links_html(info: dict) -> str:
    return " · ".join(
        f'<a href="{html.escape(url, quote=True)}" target="_blank" rel="noopener noreferrer">'
        f"{html.escape(label)}</a>"
        for label, url in info["links"]
    )


def _country_links_text(info: dict) -> str:
    return " · ".join(f"{label} ({url})" for label, url in info["links"])


def _cve_links_html(cve: str) -> str:
    c = html.escape(cve, quote=True)
    num = html.escape(cve.replace("CVE-", ""), quote=True)
    return (
        f'<a href="https://nvd.nist.gov/vuln/detail/{c}" target="_blank" rel="noopener noreferrer">NVD</a> · '
        f'<a href="https://www.exploit-db.com/search?cve={num}" target="_blank" rel="noopener noreferrer">Exploit-DB</a> · '
        f'<a href="https://github.com/advisories?query={c}" target="_blank" rel="noopener noreferrer">GitHub</a>'
    )


def _cve_links_text(cve: str) -> str:
    num = cve.replace("CVE-", "")
    return (
        f"NVD: https://nvd.nist.gov/vuln/detail/{cve} · "
        f"Exploit-DB: https://www.exploit-db.com/search?cve={num} · "
        f"GitHub: https://github.com/advisories?query={cve}"
    )


def silent_sources(conn: sqlite3.Connection | None, today: datetime,
                   days: int | None = None, exclure: set[str] | None = None
                   ) -> list[tuple[str, int, int]]:
    """Sources en retard sur leur cadence : (nom, age, cadence attendue).

    Un flux peut repondre parfaitement et ne plus rien contenir : un PSIRT qui change d'URL, un
    blog qui s'arrete. Le bandeau d'erreurs ne les voit pas, puisque techniquement tout va bien.

    Le seuil n'est plus unique : chaque source a la cadence de sa categorie (`cadence_source`).
    Un mensuel signale a quinze jours apprenait a ignorer le bandeau. `days` force le meme seuil
    pour toutes les sources (mesure, tests).

    Seules les sources ayant au moins un article en base sont examinees : une source ajoutee
    recemment serait signalee a tort. `exclure` ecarte celles qui ont justement publie ou
    echoue pendant ce run — la base n'est ecrite qu'apres le rendu, donc sans cela une source
    qui vient de livrer cinq articles serait annoncee muette.
    """
    if conn is None:
        return []
    # La date du dernier article *publie* par le flux quand elle est connue ; la table des
    # articles sert de repli, pour les sources jamais revues depuis la migration.
    rows: list[tuple[str, str]] = []
    try:
        rows = list(conn.execute(
            "SELECT nom, dernier_article FROM sources WHERE dernier_article IS NOT NULL"))
    except sqlite3.Error:
        rows = []
    try:
        connues_en_base = {str(nom) for nom, _ in rows}
        for source, dernier in conn.execute(
                "SELECT source, MAX(vu_le) FROM articles GROUP BY source"):
            if str(source) not in connues_en_base:
                rows.append((str(source), str(dernier)))
    except sqlite3.Error:
        if not rows:
            return []
    # Une source retirée du code garde ses articles en base : sans ce filtre, elle resterait
    # signalée « muette » des mois après sa suppression.
    sources_actives = [s for s in RSS_SOURCES if not s.get("disabled")]
    connues = {s["name"] for s in sources_actives}
    # La cadence vient de la categorie ; `days` la force pour toutes (mesure, tests).
    seuils = {s["name"]: (days if days is not None else cadence_source(s))
              for s in sources_actives}
    exclues = exclure or set()
    muettes = []
    for source, dernier in rows:
        if not source or source not in connues or source in exclues:
            continue
        # Ce que le flux vient de publier prime sur ce que la base contenait : au premier run
        # apres un changement de mesure, la base parle encore de l'ancienne methode.
        dernier = SOURCE_FRAICHEUR.get(str(source)) or dernier
        if not dernier:
            continue
        try:
            age = (today.date() - datetime.fromisoformat(str(dernier)[:10]).date()).days
        except (TypeError, ValueError):
            continue
        seuil = seuils.get(str(source), days if days is not None else CADENCE_PAR_DEFAUT)
        if age >= seuil:
            muettes.append((str(source), age, seuil))
    return sorted(muettes, key=lambda kv: -kv[1])


def inject_section_articles(groups: dict[str, list[Article]],
                            displayed: dict[str, list[Article]],
                            per_country: int = 4, per_product: int = 4,
                            budget: int = 24) -> dict[str, list[Article]]:
    """Compromis entre rubriques riches et liens valides.

    Les sections pays et stack renvoient vers l'entree complete, situee dans la liste ci-dessous.
    Pour qu'un article cite ne mene jamais dans le vide, on le fait remonter dans la liste
    affichee — mais avec un budget borne, sinon on contournerait le plafond general.

    Seules les sources deja presentes dans la liste sont enrichies : ajouter une source inedite
    casserait l'ordre des rubriques.
    """
    affiches = {a.link for items in displayed.values() for a in items}
    ranked = sorted((a for v in groups.values() for a in v),
                    key=lambda a: (a.score, a.date), reverse=True)

    candidats: list[Article] = []
    par_pays: dict[str, int] = {}
    par_produit: dict[str, int] = {}
    for a in ranked:
        utile = False
        for code in a.countries:
            if code in COUNTRIES and par_pays.get(code, 0) < per_country:
                par_pays[code] = par_pays.get(code, 0) + 1
                utile = True
        for produit in a.stack:
            if par_produit.get(produit, 0) < per_product:
                par_produit[produit] = par_produit.get(produit, 0) + 1
                utile = True
        if utile and a.link not in affiches and a.source in displayed:
            candidats.append(a)
            affiches.add(a.link)

    for a in candidats[:budget]:
        displayed[a.source].append(a)
    return displayed


def liens_affiches(groups: dict[str, list[Article]], email_limit: int) -> set[str]:
    """Les liens réellement présents dans le rapport envoyé.

    La liste plafonnée ne suffit pas : les rubriques pays et produits réinjectent jusqu'à 24
    articles (`inject_section_articles`), et la section « priorités du jour » en affiche
    d'autres. Les compter comme affichés évite qu'ils reviennent le lendemain comme « cachés »
    par le plafond (B-21).
    """
    affiches = {source: list(items)
                for source, items in limit_for_email(groups, email_limit).items()}
    inject_section_articles(groups, affiches)
    # A15-M4 : les rendus calculent `top_priorities(displayed)` sur les articles retenus,
    # pas sur `groups` entier. Un article coupe par le plafond mais retenu ici etait marque
    # vu sans avoir ete envoye : il ne revenait plus.
    return {a.link for items in affiches.values() for a in items}


def _etiquette_langue(titre: str) -> str:
    """« [fr] » après un titre étranger : le lecteur sait pourquoi il ne le comprend pas."""
    langue = detecter_langue(titre)
    # Ni l'anglais ni le francais ne sont etiquetes : le programme est ecrit dans ces deux
    # langues, et un « [fr] » sur une source francaise serait du bruit pour son lecteur.
    if not langue or langue in ("en", "fr"):
        return ""
    return f' <small style="color:#888">[{langue}]</small>'


def _lien_html(url: str, texte: str) -> str:
    """Un lien seulement s'il mène quelque part de sûr.

    Un flux peut annoncer `javascript:` ou `data:` : le rendu de l'alerte filtrait déjà les
    schémas, le rapport quotidien non. Le rapport s'ouvre dans un navigateur (bouton « Ouvrir
    le dernier rapport ») : un lien de ce genre y exécutait du script dans l'origine du fichier.
    """
    url = str(url or "")
    if url.startswith(("http://", "https://")):
        return (f'<a href="{html.escape(url, quote=True)}" target="_blank" '
                f'rel="noopener noreferrer">{html.escape(str(texte))}</a>')
    return html.escape(str(texte))


def render_html(groups: dict[str, list[Article]], errors: list[str],
                stats: dict | None = None,
                reminders: list[dict] | None = None, vendors: list[dict] | None = None,
                *, max_articles: int | None = None,
                silent: list[tuple[str, int]] | None = None,
                fresh: set[str] | None = None,
                source_states: list[dict] | None = None,
                moved_states: list[dict] | None = None) -> str:
    e = html.escape
    c = compute_totals(groups)
    displayed = limit_for_email(groups, max_articles)
    # Compromis : les rubriques pays et stack font remonter jusqu'a quatre articles chacune, dans
    # la limite d'un budget de 24, pour ne jamais citer un lien absent de la liste affichee.
    displayed = inject_section_articles(groups, displayed)
    shown = sum(len(v) for v in displayed.values())
    parts = [
        '<html lang="en"><head><meta charset="utf-8">'
        + '<meta name="viewport" content="width=device-width, initial-scale=1">'
        + '<title>Cyber security watch</title></head>'
        + '<body style="font-family:Arial,sans-serif;color:#333;line-height:1.5;max-width:900px;margin:auto">',
        '<h1 style="color:#d9534f;border-bottom:2px solid #d9534f">🛡️ Cyber security &amp; OSINT watch</h1>',
        '<div style="background:#f8f9fa;padding:10px;border-radius:5px;border:1px solid #ddd">'
        f"<b>📊 Dashboard</b><br>{c['total']} item(s) · {WINDOW_HOURS} h window · "
        f"{c['active_sources']}/{c['total_sources']} sources active · {c['cves']} distinct CVE(s)<br>"
        f"🔴 Critical: {c['critical']} · 🟠 Important: {c['important']}<br>"
        # Chaque mesure reste d'un bloc, et le séparateur est insécable : sans cela, la
        # dernière ligne du tableau commençait par un « · » orphelin sur écran étroit.
        f'<span style="white-space:nowrap">🔥 CVE exploited by ransomware: '
        f"{c['cves_ransomware']}</span>&nbsp;· "
        f'<span style="white-space:nowrap">🏴‍☠️ Cyberattacks recorded (Ransomware.live): '
        f"{c['attacks']}</span>&nbsp;· "
        f'<span style="white-space:nowrap">⚡ Items reporting a campaign: '
        f"{c['campaigns']}</span>&nbsp;· "
        f'<span style="white-space:nowrap">🌍 IBM countries flagged: '
        f"{c['countries']}/{len(COUNTRIES)}</span></div>",
    ]
    if c["ttp_top"] or c["actor_top"]:
        details = []
        if c["ttp_top"]:
            details.append("TTP: " + ", ".join(f"{tid} ({n})" for tid, n in c["ttp_top"]))
        if c["actor_top"]:
            details.append("Actors: " + ", ".join(f"{name} ({n})" for name, n in c["actor_top"]))
        parts.append('<p style="font-size:12px;color:#555">' + e(" · ".join(details)) + "</p>")
    if shown < c["total"]:
        parts.append(
            '<p style="background:#eef4ff;padding:8px;border-radius:4px;font-size:12px">'
            f"✂️ {c['total']} items collected, {shown} displayed: "
            "the lowest-priority entries are hidden to avoid e-mail truncation."
            "</p>"
        )
    if errors:
        parts.append(
            '<p style="background:#fff3cd;padding:8px;border-radius:4px">⚠️ Sources in error: '
            + e(" ; ".join(errors))
            + "</p>"
        )
    if silent:
        parts.append(
            '<p style="background:#fff3cd;padding:8px;border-radius:4px">🔇 Silent sources '
            '(feed still answering, beyond its expected cadence): '
            + e(", ".join(f"{nom} ({age} d, cadence {cadence})"
                          for nom, age, cadence in silent[:10]))
            + "</p>"
        )
    if source_states:
        # État durable : ces sources échouent run après run, ce n'est plus un incident isolé.
        morceaux = []
        for s in source_states[:10]:
            libelle = e(source_label(s))
            # Le bot n'a pas su retrouver l'adresse : on donne la recherche à faire à la main.
            if s.get("statut") == "dead" and not s.get("candidat"):
                lien = e(feed_search_url(s.get("nom", "")), quote=True)
                morceaux.append(f'{libelle} <a href="{lien}" target="_blank" '
                                f'rel="noopener noreferrer">search</a>')
            else:
                morceaux.append(libelle)
        parts.append(
            '<p style="background:#f8d7da;padding:8px;border-radius:4px">🚫 Broken sources '
            '(consecutive failures, not a one-off): '
            + ", ".join(morceaux)
            + "</p>"
        )
    if moved_states:
        # Ces flux répondent parfaitement, mais depuis une autre adresse : rien de cassé.
        parts.append(
            '<p style="background:#fff3cd;padding:8px;border-radius:4px">↪ Moved feeds '
            '(still answering, from a new address): '
            + e(", ".join(source_label(s) for s in moved_states[:10]))
            + "</p>"
        )

    parts.append('<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:24px">🚨 Top priorities today</h2>')
    # Les trois sections ci-dessous ne doivent citer que des articles reellement affiches plus bas :
    # elles renvoient vers leur entree complete, qui n'existerait pas si le plafond l'avait coupee.
    top = top_priorities(displayed)
    # Les entrées déjà citées en tête ne sont plus détaillées dans leur rubrique : le lecteur
    # les a lues trois lignes plus haut, et la répétition coûtait une dizaine de lignes.
    top_links = {a.link for a in top}
    if top:
        parts.append("<ul>")
        for a in top:
            m = _metrics(a)
            metr = f' <small style="color:#666">[{e(m)}]</small>' if m else ""
            qual = _qualifiers(a)
            qual_html = f'<br><small>{e(qual)}</small>' if qual else ""
            cve_html = f'<br><small>{_cve_links_html(a.cves[0])}</small>' if a.cves else ""
            # La description d'une urgence vit ici, une seule fois : sa rubrique se contente
            # désormais d'un renvoi « listed above ».
            resume = a.detail if a.detail and a.detail.strip() != a.title.strip() else ""
            detail_html = (f'<br><small>{e(resume)}</small>'
                           if resume and a.score >= CRITICAL_THRESHOLD else "")
            parts.append(
                f'<li style="margin-bottom:6px"><b>{e(_badges(a))}</b> '
                f'{_lien_html(a.link, a.title)}{_etiquette_langue(a.title)}{metr} '
                f'<small>({e(a.source)})</small>{qual_html}{detail_html}{cve_html}</li>'
            )
        parts.append("</ul>")
    else:
        parts.append("<p>✅ Nothing critical or important today.</p>")

    if reminders:
        parts.append(
            '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:24px">'
            "🔁 Still relevant</h2><ul>"
        )
        for r in reminders:
            cve = e(r["cve"])
            parts.append(
                f'<li style="margin-bottom:6px"><b>{cve}</b> · {e(_reminder_line(r))}'
                f'<br><small>{_cve_links_html(r["cve"])}</small></li>'
            )
        parts.append("</ul>")

    last_category = None
    for source, articles in displayed.items():
        if articles[0].category != last_category:
            last_category = articles[0].category
            parts.append(
                '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">'
                f"{e(last_category)}</h2>"
            )
        total_source = len(groups[source])
        label = (f"{source} ({len(articles)}/{total_source})"
                 if len(articles) < total_source else f"{source} ({len(articles)})")
        href = ORCA_REPOSITORY if source == SOURCE_ORCA else SOURCE_LINKS.get(source)
        if href:
            parts.append(
                '<h3 style="color:#0275d8;margin-bottom:4px">'
                f'<a href="{e(href, quote=True)}" style="color:#0275d8;text-decoration:none" '
                f'target="_blank" rel="noopener noreferrer">{e(label)}</a></h3><ul>'
            )
        else:
            parts.append(f'<h3 style="color:#0275d8">{e(label)}</h3><ul>')
        for a in articles:
            if a.link in top_links:
                parts.append(
                    f'<li style="margin-bottom:4px;color:#888">↑ '
                    f'{_lien_html(a.link, a.title)} <small>(listed above)</small></li>')
                continue
            badges = _badges(a)
            tag = f"<b>{e(badges)}</b> " if badges else ""
            m = _metrics(a)
            metr = f' <small style="color:#666">[{e(m)}]</small>' if m else ""
            # Le détail ne s'imprime que s'il apprend quelque chose — il répète souvent le titre
            # mot pour mot — et seulement pour une urgence : les entrées 🟠 gardent leur titre
            # seul, sinon dix paragraphes noient les cinq qui comptent.
            resume = a.detail if a.detail and a.detail.strip() != a.title.strip() else ""
            detail = (f"<br><small>{e(resume)}</small>"
                      if resume and (a.orca or a.score >= CRITICAL_THRESHOLD) else "")
            qual = _qualifiers(a)
            qual_html = f"<br><small>{e(qual)}</small>" if qual else ""
            also = ("<br><small>Also covered by: " + ", ".join(
                f'{_lien_html(link, src)}'
                for src, link in a.also_covered) + "</small>") if a.also_covered else ""
            if a.orca:
                infos = a.orca
                preuve = (f"Orca AI Incident Archive ({ORCA_LICENSE}) · {infos['kind']} · "
                          f"confidence {infos['confidence']} · version {infos['version']} · "
                          f"commit {infos['commit'][:12]}")
                sources = " · ".join(_lien_html(src["url"], src["label"] or src["url"])
                                     for src in infos.get("sources", []))
                detail += f"<br><small>{e(preuve)} · Sources: {sources}</small>"
            parts.append(
                f'<li style="margin-bottom:10px">{tag}'
                f'{"🆕 " if a.link in (fresh or ()) else ""}'
                f'{_lien_html(a.link, a.title)}{_etiquette_langue(a.title)}{metr}{detail}{qual_html}{also}</li>'
            )
        parts.append("</ul>")

    stack_blocks = stack_sections(displayed)
    parts.append(
        '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">'
        f"🧰 Your stack ({e(' · '.join(STACK_PRODUCTS))})</h2>"
    )
    if stack_blocks:
        for name, items in stack_blocks:
            parts.append(f'<h3 style="color:#0275d8">{e(name)} ({len(items)})</h3><ul>')
            for a in items:
                parts.append(
                    f'<li style="margin-bottom:4px">{e(_badges(a))} '
                    f'{_lien_html(a.link, a.title)} <small>({e(a.source)})</small></li>'
                )
            parts.append("</ul>")
    else:
        parts.append(
            '<p style="font-size:12px;color:#777">No security item about your stack in this '
            "window.</p>"
        )

    blocks = country_sections(displayed)
    parts.append(
        '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">'
        "🌍 European focus (IBM footprint)</h2>"
    )
    if blocks:
        total_country_items = sum(len(v) for _, v in blocks)
        parts.append(
            '<p style="font-size:11px;color:#888">'
            f"{total_country_items} item(s) across {len(blocks)} of {len(COUNTRIES)} countries where IBM "
            "operates an entity or an office. The full entry is listed in the sections above.</p>"
        )
        # Les pays et leurs compteurs restent visibles — c'est ce qui donne la carte du jour —
        # mais les titres ne sont plus recopiés : ils viennent tous des rubriques ci-dessus.
        resume = " · ".join(
            f"{COUNTRIES[code]['flag']} {e(COUNTRIES[code]['name'])} ({len(items)})"
            for code, items in blocks)
        parts.append(f'<p style="font-size:13px">{resume}</p>')
        exemples = [a for _, items in blocks for a in items][:3]
        if exemples:
            parts.append('<ul style="font-size:12px;color:#555">')
            for a in exemples:
                parts.append(
                    f"<li>{_lien_html(a.link, a.title)} <small>({e(a.source)})</small></li>")
            parts.append("</ul>")
    else:
        parts.append(
            '<p style="font-size:12px;color:#777">No item mentioned an IBM country in this window.</p>'
        )
    if LANGUES_ECARTEES:
        detail = ", ".join(f"{nom} ({n})" for nom, n in LANGUES_ECARTEES.items())
        parts.append(
            '<p style="font-size:11px;color:#888">🌐 Titles in a script we cannot read were '
            f"dropped: {e(detail)}</p>"
        )
    if SHOW_COUNTRY_LINKS:
        # Vingt-huit lignes identiques chaque matin ne disaient rien de la journée : la liste
        # complète vit dans SOURCES.md, où elle est tenue à jour.
        parts.append(
            '<p style="font-size:12px;color:#555;margin:18px 0 4px">'
            "🏛️ National CERT &amp; trusted sources: "
            f'<a href="{SOURCES_URL}" target="_blank" rel="noopener noreferrer">SOURCES.md</a>'
            "</p>"
        )

    if vendors:
        items = " · ".join(e(_vendor_line(f)) for f in vendors)
        parts.append(
            '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">'
            f"🏢 Exploited by vendor ({VENDORS_DAYS} d, KEV — not attack counts)</h2>"
            f'<p style="font-size:13px">{items}</p>'
        )
    if stats:
        parts.append(
            '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">📈 Trend</h2>'
            f'<p style="font-size:13px">Previous 7 days: {e(trend_line(stats))}</p>'
        f'<p style="font-size:12px;color:#666">{e(sources_line(stats))}</p>'
        )
    parts.append(
        '<div style="margin-top:26px;padding:12px;background:#f8f9fa;'
        'border-top:3px solid #d9534f;text-align:center">'
        '<p style="margin:0;font-size:15px;color:#333">Generated automatically by SecDailyBrief</p>'
        # La légende et la liste des sources vivaient en tête, identiques chaque matin, sur une
        # trentaine de lignes. Elles tiennent désormais en un lien, au pied.
        '<p style="margin:6px 0 0;font-size:11px;color:#888">'
        "🔴 critical · 🟠 important · 🎯 stack or product · 💥 exploitation technique · "
        "TTP = MITRE ATT&amp;CK · EPSS = exploitation probability · CVSS = severity. "
        f'Every source, and why some were refused: '
        f'<a href="{SOURCES_URL}" target="_blank" rel="noopener noreferrer">SOURCES.md</a>'
        "</p></div></body></html>"
        )
    return "\n".join(parts)


def render_text(groups: dict[str, list[Article]], errors: list[str],
                stats: dict | None = None,
                reminders: list[dict] | None = None, vendors: list[dict] | None = None,
                *, max_articles: int | None = None,
                silent: list[tuple[str, int]] | None = None,
                fresh: set[str] | None = None,
                source_states: list[dict] | None = None,
                moved_states: list[dict] | None = None) -> str:
    c = compute_totals(groups)
    displayed = limit_for_email(groups, max_articles)
    # Compromis : les rubriques pays et stack font remonter jusqu'a quatre articles chacune, dans
    # la limite d'un budget de 24, pour ne jamais citer un lien absent de la liste affichee.
    displayed = inject_section_articles(groups, displayed)
    shown = sum(len(v) for v in displayed.values())
    lines = [
        f"{c['total']} item(s) over {WINDOW_HOURS} h · "
        f"{c['active_sources']}/{c['total_sources']} sources active · "
        f"{c['cves']} CVE · critical: {c['critical']} · "
        f"important: {c['important']} · CVE ransomware: {c['cves_ransomware']} · "
        f"cyberattacks recorded: {c['attacks']} · "
        f"IBM countries flagged: {c['countries']}/{len(COUNTRIES)}"
    ]
    if c["ttp_top"] or c["actor_top"]:
        details = []
        if c["ttp_top"]:
            details.append("TTP: " + ", ".join(f"{tid} ({n})" for tid, n in c["ttp_top"]))
        if c["actor_top"]:
            details.append("Actors: " + ", ".join(f"{name} ({n})" for name, n in c["actor_top"]))
        lines.append(" · ".join(details))
    if shown < c["total"]:
        lines.append(f"({c['total']} items collected, {shown} displayed: "
                     "the lowest-priority ones are hidden to avoid truncation.)")
    if errors:
        lines.append("Sources in error: " + " ; ".join(errors))
    if silent:
        lines.append("Silent sources (feed still answering, beyond its expected cadence): "
                     + ", ".join(f"{nom} ({age} d, cadence {cadence})"
                                 for nom, age, cadence in silent[:10]))
    if source_states:
        morceaux = []
        for s in source_states[:10]:
            libelle = source_label(s)
            if s.get("statut") == "dead" and not s.get("candidat"):
                libelle += f" [search: {feed_search_url(s.get('nom', ''))}]"
            morceaux.append(libelle)
        lines.append("Broken sources (consecutive failures, not a one-off): "
                     + ", ".join(morceaux))
    if moved_states:
        lines.append("Moved feeds (still answering, from a new address): "
                     + ", ".join(source_label(s) for s in moved_states[:10]))
    top = top_priorities(displayed)
    if top:
        lines.append("\n##### TOP PRIORITIES TODAY #####")
        for a in top:
            m = _metrics(a)
            qual = _qualifiers(a)
            extra = f" [{qual}]" if qual else ""
            cve_extra = f"\n  {_cve_links_text(a.cves[0])}" if a.cves else ""
            lines.append(
                f"- {_badges(a)} {a.title}{f' [{m}]' if m else ''}{extra}\n  {a.link}{cve_extra}"
            )
    if reminders:
        lines.append("\n##### STILL RELEVANT #####")
        for r in reminders:
            lines.append(f"- {r['cve']} · {_reminder_line(r)}\n  {_cve_links_text(r['cve'])}")
    last_category = None
    for source, articles in displayed.items():
        if articles[0].category != last_category:
            last_category = articles[0].category
            lines.append(f"\n##### {last_category.upper()} #####")
        total_source = len(groups[source])
        label = (f"{source} ({len(articles)}/{total_source})"
                 if len(articles) < total_source else f"{source} ({len(articles)})")
        lines.append(f"\n== {label} ==")
        for a in articles:
            badges, m = _badges(a), _metrics(a)
            qual = _qualifiers(a)
            lines.append(
                f"- {badges + ' ' if badges else ''}{'🆕 ' if a.link in (fresh or ()) else ''}{a.title}{f' [{m}]' if m else ''}"
                f"{f' [{qual}]' if qual else ''}\n  {a.link}"
                + (f"\n  Also covered by: {', '.join(f'{src} ({link})' for src, link in a.also_covered)}"
                   if a.also_covered else "")
            )
            if a.orca:
                infos = a.orca
                lines.append(f"  {a.detail}")
                lines.append(
                    f"  Source: Orca AI Incident Archive ({ORCA_LICENSE}) · {infos['kind']} · "
                    f"confidence {infos['confidence']} · version {infos['version']} · "
                    f"commit {infos['commit'][:12]}")
                for src in infos.get("sources", []):
                    # Le libelle peut deja finir par une ellipse : pas de deux-points orphelin.
                    # L'URL passe sur sa propre ligne, ce qui reste lisible dans le PDF.
                    lines.append(f"  - {src['label'] or 'Source'}")
                    lines.append(f"    {src['url']}")

    stack_blocks = stack_sections(displayed)
    lines.append("\n##### YOUR STACK (" + " · ".join(STACK_PRODUCTS).upper() + ") #####")
    if stack_blocks:
        for name, items in stack_blocks:
            lines.append(f"\n-- {name} ({len(items)}) --")
            for a in items:
                lines.append(f"- {_badges(a)} {a.title} ({a.source})\n  {a.link}")
    else:
        lines.append("No security item about your stack in this window.")

    blocks = country_sections(displayed)
    lines.append("\n##### EUROPEAN FOCUS (IBM FOOTPRINT) #####")
    if blocks:
        for code, items in blocks:
            info = COUNTRIES[code]
            lines.append(f"\n-- {info['flag']} {info['name']} ({len(items)}) --")
            for a in items:
                lines.append(f"- {_badges(a)} {a.title} ({a.source})\n  {a.link}")
    else:
        lines.append("No item mentioned an IBM country in this window.")
    if SHOW_COUNTRY_LINKS:
        lines.append("\n##### NATIONAL CERT & TRUSTED SOURCES #####")
        for _code, info in COUNTRIES.items():
            lines.append(f"{info['flag']} {info['name']} — {_country_links_text(info)}")

    if vendors:
        lines.append(f"\n##### EXPLOITED BY VENDOR ({VENDORS_DAYS} D, KEV — NOT ATTACK COUNTS) #####")
        lines.append(" · ".join(_vendor_line(f) for f in vendors))
    if stats:
        lines.append("\n##### TREND (previous 7 days) #####\n" + trend_line(stats)
                     + "\n" + sources_line(stats))
    lines.append("\n" + "-" * 58)
    lines.append("Generated automatically by SecDailyBrief")
    return "\n".join(lines)


# --- Envoi -------------------------------------------------------------------
def validate_config(smtp_requis: bool = True) -> tuple[str, str, str] | None:
    """Verifie la configuration d'envoi ; sans SMTP demande, rend None sans rien exiger.

    Le mode alerte doit pouvoir livrer par webhook seul : exiger le mot de passe SMTP alors
    que le courriel est decoche faisait echouer `main_alert` avant toute collecte.
    """
    if not smtp_requis:
        return None
    # `_secret` : les valeurs peuvent avoir ete retirees de l'environnement par le lanceur.
    missing = [cle for cle in ("EMAIL_USER", "EMAIL_PASSWORD", "RECIPIENT_EMAIL")
               if not _secret(cle)]
    if missing:
        raise SystemExit(f"Missing environment variable(s): {', '.join(missing)}")
    sender = _secret("EMAIL_USER").strip()
    recipient = _secret("RECIPIENT_EMAIL").strip()
    for value in (sender, recipient):
        if "\r" in value or "\n" in value:
            raise SystemExit("Invalid e-mail address: line breaks are forbidden")
    return sender, _secret("EMAIL_PASSWORD"), recipient


def _mime_part(body: str, subtype: str) -> MIMEText:
    """Partie MIME du message.

    En 8bit les octets UTF-8 partent tels quels ; en base64 (défaut de Python) ils sont réencodés
    et le message final pèse ~40 % de plus. Gmail accepte les deux (8BITMIME).
    """
    if EMAIL_ENCODING == "base64":
        return MIMEText(body, subtype, "utf-8")
    charset = Charset("utf-8")
    charset.body_encoding = None   # None = pas d'encodage -> Content-Transfer-Encoding: 8bit
    return MIMEText(body, subtype, charset)


def build_message(sender: str, recipient: str, subject: str,
                  html_body: str, text_body: str) -> MIMEMultipart:
    """Construit le message complet (séparé de l'envoi pour pouvoir le mesurer)."""
    msg = MIMEMultipart("alternative")
    msg["Subject"], msg["From"], msg["To"] = subject, sender, recipient
    msg["Date"] = formatdate(localtime=True)
    # Pas de domaine invente : `noursecbot.local` est un domaine mDNS qui n'existe pas, et
    # certains filtres le penalisent. Sans argument, `make_msgid` prend le nom de la machine.
    msg["Message-ID"] = make_msgid()
    msg.attach(_mime_part(text_body, "plain"))
    msg.attach(_mime_part(html_body, "html"))  # le HTML en dernier = version préférée
    return msg


class LivraisonIncertaine(RuntimeError):
    """Le serveur a peut-etre accepte le message : reessayer aveuglement peut dupliquer."""


def send_email(config: tuple[str, str, str], subject: str, html_body: str, text_body: str,
               *, copie: str | None = None) -> None:
    sender, password, recipient = config
    msg = build_message(sender, recipient, subject, html_body, text_body)

    if SMTP_SECURITY not in ("ssl", "starttls"):
        log.warning("SMTP_SECURITY=%r unknown: using SSL", SMTP_SECURITY)

    context = ssl.create_default_context()
    last_error: Exception | None = None
    for attempt in range(1, 4):
        serveur = None
        try:
            # Phase 1 : connexion et authentification. Un echec ici est certain : rien n'est parti.
            if SMTP_SECURITY == "starttls":
                serveur = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30)
                serveur.starttls(context=context)
            else:
                serveur = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30, context=context)
            serveur.login(sender, password)
        except smtplib.SMTPAuthenticationError:
            log.error("SMTP authentication refused: check EMAIL_USER / EMAIL_PASSWORD "
                      "(Gmail app password)")
            raise
        except (smtplib.SMTPException, OSError) as exc:
            last_error = exc
            log.warning("E-mail delivery: attempt %d/3 failed (%s)", attempt, exc)
            if serveur is not None:
                with contextlib.suppress(Exception):
                    serveur.close()
            if attempt < 3:
                time.sleep(5 * attempt)
            continue
        # Phase 2 : le corps. Un refus explicite n'a rien livre ; une coupure apres DATA est
        # incertaine : le serveur a pu accepter le message avant que la confirmation n'arrive.
        corps_en_cours = False
        try:
            code, reponse = serveur.mail(sender)
            if code != 250:
                raise smtplib.SMTPSenderRefused(code, reponse, sender)
            code, reponse = serveur.rcpt(recipient)
            if code not in (250, 251):
                raise smtplib.SMTPRecipientsRefused({recipient: (code, reponse)})
            corps_en_cours = True
            code, reponse = serveur.data(msg.as_bytes(policy=email_policy.SMTP))
            if code != 250:
                raise smtplib.SMTPDataError(code, reponse)
        except (smtplib.SMTPDataError, smtplib.SMTPRecipientsRefused,
                smtplib.SMTPSenderRefused) as exc:
            last_error = exc
            log.warning("E-mail delivery: attempt %d/3 failed (%s)", attempt, exc)
            if attempt < 3:
                time.sleep(5 * attempt)
            continue
        except (smtplib.SMTPException, OSError) as exc:
            if corps_en_cours:
                raise LivraisonIncertaine(f"livraison incertaine ({type(exc).__name__})") from exc
            last_error = exc
            log.warning("E-mail delivery: attempt %d/3 failed (%s)", attempt, exc)
            if attempt < 3:
                time.sleep(5 * attempt)
            continue
        finally:
            with contextlib.suppress(Exception):
                serveur.close()
        with contextlib.suppress(Exception):
            serveur.quit()
        log.info("E-mail sent successfully.")
        if copie:
            # H-2 : la copie de ce qui vient de partir, pour que « Ouvrir le rapport »
            # ouvre quelque chose. Un echec d'ecriture est deja avale par l'aide.
            ecrire_copie_rapport(html_body, text_body, nom=copie)
        return
    if last_error is not None:
        raise last_error

def ecrire_copie_rapport(html_report: str, text_report: str,
                         dossier: str | Path = ".", nom: str = "rapport") -> list[Path]:
    """Écrit une copie du rapport envoyé : `rapport.html` et `rapport.txt`.

    L'application offrait « Ouvrir le rapport » alors qu'aucun rapport envoyé n'était gardé :
    le bouton ouvrait l'aperçu du jour, ou rien du tout. Une copie du dernier envoi reste dans
    le dossier de travail (celui où tourne le moteur). Un échec d'écriture est journalisé et ne
    remet pas en cause l'envoi, qui a déjà eu lieu.
    """
    ecrits: list[Path] = []
    dossier = Path(dossier)
    for extension, corps in ((".html", html_report), (".txt", text_report)):
        chemin = dossier / f"{nom}{extension}"
        try:
            _write_text_atomic(chemin, corps)
        except OSError as exc:
            log.warning("Copie du rapport non ecrite (%s) : %s", chemin, exc)
            continue
        ecrits.append(chemin)
    return ecrits


def _write_text_atomic(chemin: Path, contenu: str) -> None:
    """Ecrit un texte par un provisoire unique puis `os.replace`.

    `Path.write_text` suit un lien symbolique et tronque sa cible : un `rapport.html`
    remplace par un lien ecrivait hors du dossier de travail. Le renommage remplace le
    lien lui-meme, jamais ce qu'il designe.
    """
    provisoire = ""
    try:
        fd, provisoire = tempfile.mkstemp(prefix=chemin.name + ".", suffix=".tmp",
                                          dir=chemin.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as flux:
            flux.write(contenu)
            flux.flush()
            os.fsync(flux.fileno())
        # Sous Windows, un lecteur qui tient encore la destination (Bloc-notes, indexeur,
        # antivirus) fait echouer os.replace avec PermissionError. Quelques reprises breves
        # suffisent quand le verrou est passager ; l'ancien fichier reste intact sinon.
        for tentative in range(5):
            try:
                os.replace(provisoire, chemin)
                break
            except PermissionError:
                if tentative == 4:
                    raise
                time.sleep(0.05)
    except BaseException:
        if provisoire:
            with contextlib.suppress(OSError):
                os.unlink(provisoire)
        raise


# --- Programme principal -----------------------------------------------------
def group_articles(results) -> tuple[dict[str, list[Article]], list[str]]:
    """Déduplique (liens et CVE) et regroupe par source. Retourne (groupes, liens_à_mémoriser).

    Un article dont TOUTES les CVE ont déjà été montrées n'est pas affiché de nouveau : sa source est
    ajoutée à « Also covered by » sur les articles conservés qui portent ces CVE. Son lien est quand
    même mémorisé (sinon il reviendrait demain), car l'information a bien été livrée.
    """
    groups: dict[str, list[Article]] = {}
    new_links: list[str] = []
    seen_links: set[str] = set()
    cve_to_article: dict[str, Article] = {}

    for articles, _ in results:
        unique = []
        for a in articles:
            if a.link in seen_links:  # même lien publié par deux sources
                continue
            seen_links.add(a.link)
            new_links.append(a.link)
            cves = set(a.cves)
            if cves and cves.issubset(cve_to_article):
                # Un article peut couvrir les CVE de plusieurs articles conserves : il doit
                # annoter chacun d'eux, pas seulement celui de la premiere CVE triee.
                cibles = {id(cve_to_article[c]): cve_to_article[c] for c in cves}
                for target in cibles.values():
                    if a.source != target.source and all(
                            s != a.source for s, _ in target.also_covered):
                        target.also_covered.append((a.source, a.link))
                    if "⚡" in a.tags and "⚡" not in target.tags:
                        # l'article fusionné signalait une campagne active : l'article
                        # conservé en hérite
                        target.tags = f"{target.tags} ⚡".strip()
                        target.score += 3
                        target.severity = severity_badge(target.score)
                continue
            for c in cves:
                cve_to_article.setdefault(c, a)
            unique.append(a)
        if unique:
            groups[unique[0].source] = unique
    return groups, new_links


def _orca_texte(valeur, limite: int = 1500) -> str:
    """Texte d'une fiche Orca, ramene sur une ligne, sans balises Markdown, et borne."""
    texte = re.sub(r"\*\*(.+?)\*\*", r"\1", str(valeur or ""))
    texte = re.sub(r"`([^`]+)`", r"\1", texte)
    texte = re.sub(r"\s+", " ", texte).strip()
    if len(texte) <= limite:
        return texte
    coupe = texte[:limite - 1].rstrip()
    if " " in coupe:
        coupe = coupe.rsplit(" ", 1)[0].rstrip()
    return coupe + "…"


def _orca_article(record, commit: str, version: str):
    """Convertit une fiche publique Orca en Article, ou None si elle n'est pas retenue.

    On ne reprend ni son score editorial ni ses liens comme liens d'article : la fiche
    renvoie vers sa page au commit gele, et ses sources restent dans `a.orca`.
    """
    if not isinstance(record, dict):
        return None
    if (record.get("kind") not in ("incident", "vulnerability")
            or record.get("confidence") not in ("A", "B")
            or record.get("disputed") is not False
            or record.get("ai_involvement") != "confirmed"):
        return None
    identifiant = record.get("id")
    chemin = record.get("path")
    if not isinstance(identifiant, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}-[a-z0-9][a-z0-9-]*", identifiant):
        return None
    if not isinstance(chemin, str) or not re.fullmatch(
            r"incidents/[0-9]{4}-[0-9]{2}/[a-z0-9][a-z0-9-]*\.md", chemin):
        return None
    try:
        date = datetime.strptime(str(record.get("date", "")), "%Y-%m-%d").replace(
            tzinfo=timezone.utc)
    except ValueError:
        return None
    if not isinstance(record.get("title"), str) or not isinstance(record.get("summary"), str):
        return None
    titre = _orca_texte(record.get("title"), 300)
    resume = _orca_texte(record.get("summary"), 1500)
    if not titre or not resume:
        return None
    sources = []
    brutes_sources = record.get("sources")
    if not isinstance(brutes_sources, list):
        return None
    for source in brutes_sources:
        if not isinstance(source, dict):
            continue
        url = source.get("url")
        if isinstance(url, str) and url.startswith(("https://", "http://")):
            sources.append({"label": _orca_texte(source.get("label"), 80),
                            "url": url[:1000]})
    if not sources:
        return None
    gravite = record.get("severity")
    gravite = gravite if gravite in ("critical", "high", "medium", "low", "info") else "info"
    real_harm = record.get("real_harm")
    real_harm = real_harm if isinstance(real_harm, bool) else None
    bruts_types = record.get("type")
    types = (tuple(str(t)[:30] for t in bruts_types[:8] if isinstance(t, str))
             if isinstance(bruts_types, list) else ())
    ancre = quote(chemin, safe="/.-_")
    url_fiche = f"{ORCA_REPOSITORY}/blob/{commit}/{ancre}"
    article = Article(
        source=SOURCE_ORCA, title=titre, link=url_fiche, date=date,
        category=AI_AGENTS, detail=resume, cves=tuple(sorted(extract_cves(
            f"{titre} {resume}"))), orca={
                "id": identifiant, "kind": record["kind"], "severity": gravite,
                "confidence": record["confidence"], "real_harm": real_harm,
                "types": types, "sources": sources, "version": version,
                "commit": commit, "license": ORCA_LICENSE,
            })
    article.orca["hash"] = _orca_hash(record)
    return article


def _orca_hash(record) -> str:
    """Empreinte stable d'une fiche : une correction change l'empreinte sans changer l'id."""
    canonique = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonique.encode("utf-8")).hexdigest()


def load_orca_state() -> dict:
    """Etat durable Orca ; un fichier absent ou abime est simplement un premier passage."""
    try:
        data = json.loads(Path(ORCA_STATE_FILE).read_text(encoding="utf-8"))
        vus = data.get("vus") if isinstance(data, dict) else None
        return dict(vus) if isinstance(vus, dict) else {}
    except (OSError, ValueError):
        return {}


def save_orca_state(vus: dict) -> None:
    """Ecrit apres livraison seulement : un echec d'envoi ne doit pas perdre les fiches."""
    _write_json_atomic(ORCA_STATE_FILE, {"schema": 1, "vus": dict(vus)})


def collecter_orca(session) -> tuple[list, dict | None, str | None]:
    """Lit l'instantané Orca au SHA courant et rend les fiches nouvelles a montrer.

    Le SHA est resolu puis l'URL brute est demandee a ce SHA precis. L'etat est
    volontairement separé de `seen.json` : ces fiches ne vont jamais au mode alerte.
    Le fichier d'etat n'est ecrit que par l'appelant, apres livraison reussie.
    """
    anciens = load_orca_state()
    entetes = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        entetes["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    try:
        reponse = session.get(ORCA_API, headers=entetes, timeout=TIMEOUT, stream=True)
        _verifier(reponse)
        commit = str(_json_borne(reponse).get("sha") or "")
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            return [], None, "Orca: commit main illisible"
        reponse = session.get(ORCA_RAW.format(commit=commit), headers=entetes,
                              timeout=TIMEOUT, stream=True)
        _verifier(reponse)
        donnees = _json_borne(reponse)
    except Exception as exc:  # noqa: BLE001 - frontiere : une source externe ne tue pas le run
        return [], None, f"Orca: {type(exc).__name__}: {exc}"[:200]
    if not isinstance(donnees, dict) or not isinstance(donnees.get("incidents"), list):
        return [], None, "Orca: format inattendu"
    if len(donnees["incidents"]) > ORCA_MAX_RECORDS:
        return [], None, "Orca: nombre de fiches au-dela du plafond"
    version = _orca_texte(donnees.get("version"), 40)
    if not version:
        return [], None, "Orca: version absente"
    fiches = []
    vus = {}
    for record in donnees["incidents"]:
        try:
            article = _orca_article(record, commit, version)
        except (TypeError, ValueError, KeyError, OverflowError) as exc:
            log.warning("Orca: fiche ignoree (%s)", type(exc).__name__)
            continue
        if article is not None:
            fiches.append(article)
            vus[article.orca["id"]] = article.orca["hash"]
    initial = not anciens
    if initial:
        limite = datetime.now(timezone.utc).date() - timedelta(days=ORCA_INITIAL_DAYS)
        selection = [a for a in fiches if a.date.date() >= limite]
    else:
        selection = [a for a in fiches
                     if anciens.get(a.orca["id"]) != a.orca["hash"]]
    selection.sort(key=lambda a: a.date, reverse=True)
    selection = selection[:ORCA_MAX_ARTICLES]
    return selection, {"vus": vus, "anciens": anciens, "initial": initial,
                       "version": version, "commit": commit}, None


def apply_corroboration(groups: dict[str, list[Article]],
                        cve_sources: dict[str, set[str]]) -> int:
    """Arbitre entre l'âge d'une faille et sa couverture du jour.

    Trois sources indépendantes qui reparlent de la même CVE le même jour signalent une
    exploitation active, même si la faille date de quatre ans. Inversement, un PoC isolé pour
    une faille ancienne n'a pas l'urgence d'une KEV du jour : il plafonne à orange.

    Retourne le nombre d'articles dont le score a changé.
    """
    plafonnees = {s["name"] for s in RSS_SOURCES if s.get("age_cap")}
    modifiees = 0
    for articles in groups.values():
        for a in articles:
            # Le nombre retenu est celui de la CVE la mieux couverte. Additionner les sources
            # de deux CVE differentes fabriquait une corroboration qui n'existait sur aucune
            # d'elles : CVE 1 couverte par {A, B} et CVE 2 par {A, C} donnait trois sources.
            a.corroborated = max(
                (len(cve_sources.get(c, set())) for c in a.cves), default=0)
            a.corroborated_forts = max(
                (sum(1 for nom in cve_sources.get(c, ())
                     if SOURCE_WEIGHTS.get(nom, 0) >= POIDS_SOURCE_FORTE)
                 for c in a.cves), default=0)
            avant = a.score
            if a.corroborated_forts >= CORROBORATION_MIN:
                a.score += CORROBORATION_BONUS
            elif a.corroborated_forts >= 2:
                a.score += CORROBORATION_BONUS_DEUX
            elif a.source in plafonnees:
                annee = _oldest_cve_year(a.cves)
                if annee and datetime.now(timezone.utc).year - annee >= 2:
                    a.score = min(a.score, CRITICAL_THRESHOLD - 1)
            if a.score != avant:
                a.severity = severity_badge(a.score)
                modifiees += 1
    for items in groups.values():
        items.sort(key=lambda a: (a.score, a.date), reverse=True)
    return modifiees


def _url_vulnrichment(cve: str) -> str | None:
    """Adresse du fichier CISA Vulnrichment d'une CVE.

    L'arborescence du dépôt range les CVE par année puis par millier (« 2026/26xxx/ »), si
    bien que l'adresse se déduit de l'identifiant : aucun index à interroger.
    """
    morceaux = cve.strip().upper().split("-")
    if (len(morceaux) != 3 or morceaux[0] != "CVE"
            or not morceaux[1].isdigit() or not morceaux[2].isdigit()):
        return None
    annee, numero = morceaux[1], morceaux[2]
    dossier = (numero[:-3] or "0") + "xxx"
    return (f"https://raw.githubusercontent.com/cisagov/vulnrichment/develop/"
            f"{annee}/{dossier}/CVE-{annee}-{numero}.json")


def _ssvc_du_document(donnees) -> dict[str, str] | None:
    """Options SSVC d'un enregistrement CVE 5.x, ou None si le CISA ne s'est pas prononcé."""
    conteneurs = donnees.get("containers") if isinstance(donnees, dict) else None
    for conteneur in (conteneurs or {}).get("adp") or []:
        if not isinstance(conteneur, dict):
            continue
        if "Vulnrichment" not in str(conteneur.get("title") or ""):
            continue
        for metrique in conteneur.get("metrics") or []:
            autre = (metrique or {}).get("other") or {}
            if str(autre.get("type")) != "ssvc":
                continue
            options: dict[str, str] = {}
            for option in (autre.get("content") or {}).get("options") or []:
                if isinstance(option, dict):
                    options.update({str(k): str(v) for k, v in option.items()})
            if options:
                return options
    return None


def _lire_cache_ssvc() -> dict[str, dict[str, str]]:
    try:
        data = json.loads(Path(SSVC_CACHE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): v for k, v in data.items() if isinstance(v, dict)}


def enrichir_ssvc(session: requests.Session, groups: dict[str, list[Article]],
                  maximum: int = SSVC_MAX_CVE) -> int:
    """Applique les décisions SSVC du CISA aux articles qui portent une CVE.

    Le moteur devine l'exploitation par les mots (« exploitation active », « dans la nature ») :
    une formulation inhabituelle lui échappe. Le SSVC est une décision du CISA — Exploitation
    (none/poc/active), Automatable, Technical Impact — lue dans CISA Vulnrichment (CC0).

    Chaque CVE coûte une requête d'environ 5 Ko : on ne traite que les articles de tête, et le
    résultat est mis en cache. Un échec reste muet, c'est un enrichissement, pas une source.
    """
    articles = [a for items in groups.values() for a in items if a.cves]
    if not articles:
        return 0
    articles.sort(key=lambda a: a.score, reverse=True)

    cache = _lire_cache_ssvc()
    demandees: list[str] = []
    for article in articles:
        for cve in article.cves:
            if cve not in cache and cve not in demandees:
                demandees.append(cve)
                if len(demandees) >= maximum:
                    break
        if len(demandees) >= maximum:
            break

    nouvelles = 0
    ajouts = 0
    for index, cve in enumerate(demandees):
        if _budget_epuise():
            log.warning("SSVC: budget epuise, %d CVE non interrogees", len(demandees) - index)
            break
        url = _url_vulnrichment(cve)
        if not url:
            continue
        try:
            reponse = session.get(url, timeout=TIMEOUT, stream=True)
            if reponse.status_code == 404:
                reponse.close()
                cache[cve] = {}          # le CISA ne s'est pas prononcé : inutile d'insister
                ajouts += 1
                continue
            _verifier(reponse)
            options = _ssvc_du_document(_json_borne(reponse))
        except (requests.RequestException, ValueError, AttributeError) as exc:
            log.debug("SSVC %s : %s", cve, exc)
            continue
        if options:
            cache[cve] = options
            nouvelles += 1
            ajouts += 1
    if ajouts:
        _write_json_atomic(SSVC_CACHE_FILE, cache)

    modifiees = 0
    for article in articles:
        options = next((cache[c] for c in article.cves if cache.get(c)), None)
        if not options:
            continue
        bonus = 0
        badges: list[str] = []
        exploitation = str(options.get("Exploitation") or "").lower()
        if exploitation == "active":
            bonus += 5
            badges.append("⚔️ SSVC:active")
        elif exploitation == "poc":
            bonus += 2
            badges.append("🧪 SSVC:poc")
        if str(options.get("Automatable") or "").lower() == "yes":
            bonus += 1
            badges.append("🤖 SSVC:automatable")
        if str(options.get("Technical Impact") or "").lower() == "total":
            bonus += 1
        if not bonus:
            continue
        article.score += bonus
        article.severity = severity_badge(article.score)
        if badges:
            article.tags = f"{' '.join(badges)} {article.tags}".strip()
        modifiees += 1
    if modifiees:
        log.info("SSVC : %d article(s) enrichi(s), %d CVE lues", modifiees, nouvelles)
    return modifiees


def build_subject(now: datetime, totals: dict) -> str:
    """Sujet du rapport : identité, date, puis les chiffres qui disent s'il faut ouvrir.

    La date garde le format jour/mois/année : c'est le choix du propriétaire du dépôt, et
    il est centralisé ici pour qu'un seul endroit gouverne le jour où il change d'avis.
    """
    sujet = f"🛡️ Cyber security watch — {now:%d/%m/%Y}"
    if totals.get("critical"):
        sujet += f" · 🔴 {totals['critical']} critical"
    if totals.get("campaigns"):
        sujet += f" · ⚡ {totals['campaigns']} campaign(s)"
    return sujet


def degradation_reason(errors: list[str], total_sources: int | None = None) -> str | None:
    """Pourquoi la veille est dégradée, ou None si elle est saine.

    Sert deux fois, et c'est le point : avant l'envoi, pour ne pas expédier un rapport vide,
    et après, pour que le run apparaisse en rouge. Les deux jugent sur les mêmes critères.
    `total_sources` vaut le total du rapport quotidien par défaut ; le mode alerte passe le
    sien (les flux d'alerte et les collecteurs), qui n'est pas le même.
    """
    if total_sources is None:
        total_sources = len(RSS_SOURCES) + EXTRA_SOURCES
    if total_sources - len(errors) <= 0:
        return "No reachable source"
    if len(errors) > total_sources * 0.3:
        return f"{len(errors)}/{total_sources} sources in error: degraded watch"
    if any(err.startswith("CISA KEV") for err in errors):
        return "CISA KEV unavailable: degraded watch"
    return None


@contextlib.contextmanager
def _preview_state():
    """Travaille sur une copie jetable de l'état : un aperçu ne consomme rien.

    Les fichiers d'état sont relatifs au répertoire courant : on copie ceux qui existent,
    on se place dans le dossier temporaire, puis on revient. seen.json, stats.db et les
    caches ne sont donc jamais touchés — sinon l'aperçu du matin amputerait le rapport du
    lendemain en marquant les liens comme déjà vus.
    """
    ancien = os.getcwd()
    with tempfile.TemporaryDirectory(prefix="veille-apercu-") as tmp:
        for nom in (SEEN_FILE, DB_FILE, KEV_CACHE_FILE, METASPLOIT_CACHE_FILE,
                    SSVC_CACHE_FILE, ALERT_FILE):
            source = Path(nom)
            if source.exists():
                shutil.copy2(source, Path(tmp) / source.name)
        try:
            os.chdir(tmp)
            yield
        finally:
            os.chdir(ancien)


class EtatVerrouille(RuntimeError):
    """Un autre moteur tient deja le verrou d'etat."""


@contextlib.contextmanager
def verrou_etat(nom: str = ".moteur.verrou"):
    """Exclusion mono-instance autour de la lecture-fusion-ecriture des etats.

    L'application a son propre verrou, mais le mode cache `--moteur` et un lancement direct ne
    passent pas par lui : deux collectes pouvaient partir du meme `seen.json` perime et se
    remplacer. Ce verrou couvre le run entier, pas seulement `os.replace`.
    """
    fichier = None
    try:
        fichier = open(nom, "a+b", opener=lambda chemin, drapeaux: os.open(
            chemin, drapeaux | getattr(os, "O_NOFOLLOW", 0), 0o600))
        # Windows refuse de verrouiller un octet qui n'existe pas : le verrou a besoin d'un
        # fichier non vide, meme d'un seul octet.
        fichier.seek(0, os.SEEK_END)
        if fichier.tell() == 0:
            fichier.write(b"\0")
            fichier.flush()
    except OSError as exc:
        log.warning("Verrou d'etat indisponible (%s) : le run continue", exc)
        # `open` a pu reussir et `seek`/`write` echouer : le descripteur doit etre ferme ici,
        # sinon il reste ouvert jusqu'au ramassage (CodeQL py/file-not-closed).
        if fichier is not None:
            with contextlib.suppress(OSError):
                fichier.close()
        yield
        return
    try:
        if os.name == "nt":
            import msvcrt

            try:
                fichier.seek(0)
                msvcrt.locking(fichier.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise EtatVerrouille(str(exc)) from exc
        else:
            import fcntl

            try:
                fcntl.flock(fichier.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise EtatVerrouille(str(exc)) from exc
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                if os.name == "nt":
                    import msvcrt

                    fichier.seek(0)
                    msvcrt.locking(fichier.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fichier.fileno(), fcntl.LOCK_UN)
    finally:
        fichier.close()


#: Les onze collecteurs d'API, dans l'ordre du rapport. Une seule liste pour les deux chemins :
#: `main()` et `main_alert()` portaient chacun les memes onze blocs `try/except` copies, et
#: oublier un bloc dans l'un des deux transformait une panne de collecteur en arret du run
#: (audit du 12 decembre, S-17). Les lambdas absorbent les signatures reelles : certains
#: collecteurs ne prennent pas `since`, d'autres pas `seen`.
COLLECTEURS = (
    (SOURCE_KEV, lambda session, since, seen: collect_cisa_kev(session, seen)),
    (SOURCE_GITHUB, lambda session, since, seen: collect_github_advisories(session, since)),
    (SOURCE_RANSOMWARE_API,
     lambda session, since, seen: collect_ransomware_victims(session, since)),
    (SOURCE_HIBP, lambda session, since, seen: collect_hibp(session, since)),
    (SOURCE_EUVD, lambda session, since, seen: collect_euvd(session, since)),
    (SOURCE_VULNCHECK, lambda session, since, seen: collect_vulncheck_kev(session, since)),
    (SOURCE_REDHAT, lambda session, since, seen: collect_redhat(session, since)),
    (SOURCE_SIEMENS, lambda session, since, seen: collect_siemens(session, since)),
    (SOURCE_NVD, lambda session, since, seen: collect_nvd_vendors(session, since)),
    (SOURCE_METASPLOIT, lambda session, since, seen: collect_metasploit_cves(session)),
    (SOURCE_GCP, lambda session, since, seen: collect_gcp(session, since)),
)


def collecter_apis(session: requests.Session, since: datetime,
                    seen: set[str]) -> list[tuple[list[Article], str | None]]:
    """Resultats des onze collecteurs : une panne n'arrete jamais le run.

    Frontiere de fiabilite unique : chaque collecteur est appele sous le meme `except`, et le
    nom qui part au journal et dans le bandeau est celui de la table.
    """
    resultats: list[tuple[list[Article], str | None]] = []
    for nom, fonction in COLLECTEURS:
        try:
            resultats.append(fonction(session, since, seen))
        except Exception as exc:  # noqa: BLE001 - aucune source ne fait tomber le run
            log.exception("%s: unexpected failure", nom)
            resultats.append(([], f"{nom}: unexpected error ({type(exc).__name__})"))
    return resultats


def _rapport_email_trop_lourd(html_size: int, text_size: int, *,
                              plafond: int | None = None) -> bool:
    """Vrai si le rapport dépasse le plafond d'octets actif ; zéro le désactive."""
    budget = MAX_EMAIL_BYTES if plafond is None else plafond
    return budget > 0 and html_size + text_size > budget


def _rendre_rapport_borne(groups: dict[str, list[Article]], errors,
                          stats=None, reminders=None, vendors=None, *,
                          max_articles: int | None = None, silent=None,
                          fresh=None, source_states=None, moved_states=None,
                          plafond: int | None = None
                          ) -> tuple[str, str, int, int, int]:
    """Rend les deux corps du rapport en réduisant le nombre d'articles sous le plafond.

    Le plafond porte sur la somme des octets UTF-8 des corps HTML et texte, avant
    l'encodage MIME. Il s'arrête au plancher de 40 articles ; si le rapport reste plus
    gros, l'appelant refuse l'envoi (voir `_main_sous_verrou`).
    """
    limite = MAX_EMAIL_ARTICLES if max_articles is None else max_articles
    budget = MAX_EMAIL_BYTES if plafond is None else plafond
    options = {"silent": silent, "fresh": fresh, "source_states": source_states,
               "moved_states": moved_states}

    def rendre(nombre: int) -> tuple[str, str, int, int]:
        html_report = render_html(groups, errors, stats, reminders, vendors,
                                  max_articles=nombre, **options)
        text_report = render_text(groups, errors, stats, reminders, vendors,
                                  max_articles=nombre, **options)
        return (html_report, text_report, len(html_report.encode("utf-8")),
                len(text_report.encode("utf-8")))

    html_report, text_report, html_size, text_size = rendre(limite)
    # Réduire par paliers de 10 % évite qu'un jour chargé fasse chuter le rapport à 40 articles.
    while budget > 0 and html_size + text_size > budget and limite > 40:
        limite = max(40, limite - max(1, limite // 10))
        log.warning("Report of %d KB: reducing to %d items",
                    (html_size + text_size) // 1000, limite)
        html_report, text_report, html_size, text_size = rendre(limite)
    log.info("Report size: %.1f KB HTML + %.1f KB text (%d items max)",
             html_size / 1024, text_size / 1024, limite)
    if budget > 0 and html_size + text_size > budget:
        log.warning("Report of %d KB: Gmail truncation risk",
                    (html_size + text_size) // 1000)
    return html_report, text_report, limite, html_size, text_size


def main() -> int:
    try:
        with verrou_etat():
            return _main_sous_verrou()
    except EtatVerrouille:
        log.warning("Un autre moteur tient l'etat : ce passage ne fait rien")
        return 0


def _main_sous_verrou() -> int:
    charger_perimetre()
    config = None if PREVIEW else validate_config()  # l'aperçu n'envoie rien : pas de SMTP requis
    now = datetime.now(TZ)
    today = now.date().isoformat()
    previous = load_seen_links()
    seen = set(previous)
    since = datetime.now(timezone.utc) - timedelta(hours=WINDOW_HOURS)
    session = create_session()
    demarrer_budget()
    conn = open_db()

    # Garde de redondance : si le rapport du jour est déjà parti (créneaux précédents), on s'arrête
    # ici, avant toute collecte. FORCE_VEILLE=1 permet de passer outre (test ou envoi manuel voulu).
    # Deux mémoires du même fait : la base et le marqueur. Le rapport est déjà parti si l'une des
    # deux dit le jour — lire la seule base quand elle répond rouvrait la garde d'une base en
    # lecture seule qui portait la date d'hier, et celle d'un marqueur écrit un jour sans base dès
    # que la base revenait avec un historique.
    deja_parti = (meta_get(conn, META_DERNIERE_VEILLE) == today
                  or marqueur_lu() == today)
    if not FORCE_VEILLE and deja_parti:
        log.info("Daily report already sent on %s: nothing to do.", today)
        if conn is not None:
            conn.close()  # sortie anticipée : la connexion ne passe pas par le finally
        return 0

    try:
        results = collecter_apis(session, since, seen)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results += list(pool.map(
                lambda s: collect_source(s, since, seen),
                [s for s in RSS_SOURCES if not s.get("disabled")]))
        orca_articles, orca_etat, orca_erreur = collecter_orca(session)
        if orca_erreur:
            errors_orca = [orca_erreur]
        else:
            errors_orca = []

        results = dedupe_ransomware(results)
        errors = [err for _, err in results if err]
        errors += errors_orca
        groups, new_links = group_articles(results)
        # Télémétrie des pots de miel : enrichit le détail des CVE déjà présentes, sans ligne de plus.
        enrich_with_mirage(groups, fetch_mirage_stats(session))
        enrich_with_circl(groups, fetch_circl_sightings(session))
        # Le rapport glissant repete un article deux jours : ce marqueur distingue les nouveautes.
        deja_vus = set(previous)
        fresh = {lien for lien in new_links if lien not in deja_vus}
        sync_kev(conn, KEV_VULNS)

        # Enrichissements optionnels : une panne ne doit jamais empêcher l'envoi du rapport
        infos: dict[str, dict] = {}
        try:
            infos = enrich(session, groups, load_cvss_cache(conn), load_products(conn))
        except Exception as exc:  # noqa: BLE001
            log.warning("EPSS/CVSS enrichment skipped: %s", exc)
        # Couverture croisée calculée sur les résultats bruts : un article replié par la
        # déduplication compte quand même comme une source ayant parlé de la CVE.
        cve_sources: dict[str, set[str]] = {}
        for articles_bruts, _ in results:
            for a_brut in articles_bruts:
                for c_brut in a_brut.cves:
                    cve_sources.setdefault(c_brut, set()).add(a_brut.source)
        apply_corroboration(groups, cve_sources)
        try:
            enrichir_ssvc(session, groups)
        except Exception as exc:  # noqa: BLE001 - enrichissement : jamais bloquant
            log.warning("SSVC : enrichissement ignore (%s)", exc)
        if orca_articles:
            groups[SOURCE_ORCA] = orca_articles
            new_links.extend(a.link for a in orca_articles)
        groups = dict(sorted(groups.items(), key=lambda kv: CATEGORY_ORDER.index(kv[1][0].category)))

        reminders: list[dict] = []
        vendors: list[dict] = []
        try:
            already_shown = {c for items in groups.values() for a in items for c in a.cves}
            reminders = kev_reminders(conn, session, today, already_shown)
            vendors = top_vendors(KEV_VULNS, today)
        except Exception as exc:  # noqa: BLE001
            log.warning("Reminders / vendor ranking skipped: %s", exc)

        stats = weekly_stats(conn, today)

        # Journal des scores : sert à ajuster les pondérations au fil des jours
        for items in groups.values():
            for a in items:
                if a.score > 0:
                    m = _metrics(a)
                    log.info("  score %2d %-2s [%s] %s%s", a.score, a.severity, a.source,
                             a.title[:90], f" ({m})" if m else "")

        if not groups and not errors and not PREVIEW:
            # Même un jour calme doit écrire l'état des sources : sans cela, un jour sans
            # nouvel article n'avançait aucun compteur, et une source silencieuse restait
            # indiscernable d'une source morte (B-20).
            record_source_results(conn, SOURCE_RESULTS)
            log.info("Nothing new: no e-mail sent.")
            return 0

        totals = compute_totals(groups)
        subject = build_subject(now, totals)

        email_limit = MAX_EMAIL_ARTICLES
        # Un flux peut repondre et ne plus rien publier : invisible dans le bandeau d'erreurs.
        # On ecarte celles qui viennent de livrer ou d'echouer : la base n'est ecrite qu'apres.
        actives_ou_en_erreur = {nom for nom, (ok, erreur, nb) in SOURCE_RESULTS.items()
                               if erreur or nb}
        silent = silent_sources(conn, now, exclure=actives_ou_en_erreur)
        if silent:
            log.info("Silent sources: %s", ", ".join(f"{n} ({a}d/{c})" for n, a, c in silent[:6]))
        # État durable des sources : on écrit d'abord, puis on lit pour le bandeau.
        record_source_results(conn, SOURCE_RESULTS)
        if prune_orphan_sources(conn):
            log.info("Sources retirées du code : lignes d'état supprimées")
        etats_sources = source_statuses(conn, now)
        # Une source morte a peut-être seulement déménagé : on cherche son adresse actuelle,
        # au plus deux par run pour ne pas transformer le rapport en robot d'exploration.
        for etat in [e for e in etats_sources if e["statut"] == "dead" and not e["candidat"]][:2]:
            trouve = discover_feed(session, etat["url"])
            if not trouve:
                continue
            etat["candidat"] = trouve
            if conn is not None:
                try:
                    conn.execute("UPDATE sources SET candidat = ? WHERE nom = ?",
                                 (trouve, etat["nom"]))
                    conn.commit()
                except sqlite3.Error as exc:
                    log.warning("Could not store feed candidate: %s", exc)
            log.info("%s : nouvelle adresse trouvée %s", etat["nom"], trouve)
        # Un flux déplacé n'est pas cassé : il répond, simplement ailleurs. Deux lignes distinctes,
        # sinon un simple changement d'adresse passe pour une panne.
        mouvements = [e for e in etats_sources if e["statut"] == "moved"]
        en_panne = [e for e in etats_sources if e["statut"] in ("dead", "blocked")]
        if en_panne:
            log.info("Sources en panne : %s", ", ".join(
                f"{e['nom']} ({e['statut']}, {e['echecs']})" for e in en_panne[:6]))
        if mouvements:
            log.info("Flux déplacés : %s", ", ".join(
                f"{e['nom']} → {e['candidat'] or e['erreur']}" for e in mouvements[:6]))
        (html_report, text_report, email_limit, html_size,
         text_size) = _rendre_rapport_borne(
             groups, errors, stats, reminders, vendors, max_articles=email_limit,
             silent=silent, fresh=fresh, source_states=en_panne, moved_states=mouvements)

        # Un rapport dégradé n'est pas un rapport : on ne l'envoie pas, et on n'inscrit pas
        # la journée comme faite. Le créneau suivant réessaiera le même jour.
        reason = degradation_reason(errors)
        if reason and not SEND_IF_DEGRADED and not PREVIEW:
            log.error("%s — no e-mail sent, the day stays open for a later run.", reason)
            return 1

        if PREVIEW:
            for extension, corps in ((".html", html_report), (".txt", text_report)):
                _write_text_atomic(Path(PREVIEW_OUT + extension), corps)
            log.info("Preview: %s.html and %s.txt written, nothing sent, state untouched",
                     PREVIEW_OUT, PREVIEW_OUT)
            return 0

        if _rapport_email_trop_lourd(html_size, text_size):
            log.error("Report of %d KB still above MAX_EMAIL_BYTES=%d after reducing to %d "
                      "items — no e-mail sent, the day stays open for a later run.",
                      (html_size + text_size) // 1000, MAX_EMAIL_BYTES, email_limit)
            return 1

        incertain = False
        try:
            send_email(config, subject, html_report, text_report, copie="rapport")
        except LivraisonIncertaine as exc:
            incertain = True
            # Le serveur a peut-etre accepte le message : renvoyer demain risquerait
            # un doublon. On marque la journee comme faite, et on le dit.
            log.error("E-mail : %s ; le rapport ne sera pas renvoye automatiquement", exc)
        _marquer_journee(conn, today)   # la base, et le marqueur qui la double

        # On ne mémorise qu'APRÈS un envoi réussi : si l'envoi échoue, rien n'est perdu.
        all_links = {a.link for items in groups.values() for a in items}
        shown_links = liens_affiches(groups, email_limit)
        hidden = all_links - shown_links  # coupés par le plafond : ils pourront revenir
        save_seen_links(previous, [link for link in new_links if link not in hidden])
        store_stats(conn, groups, infos, today)
        if orca_etat is not None:
            if orca_etat.get("initial"):
                vus = orca_etat["vus"]
            else:
                vus = dict(orca_etat["anciens"])
                for a in groups.get(SOURCE_ORCA, []):
                    if a.link in shown_links:
                        vus[a.orca["id"]] = a.orca["hash"]
            save_orca_state(vus)

        # Code de sortie non nul si la veille est trop dégradée : le run apparaît en rouge.
        reason = degradation_reason(errors)
        if reason:
            log.error("%s", reason)
            return 1
        if incertain:
            # La journee est marquee pour ne pas dupliquer, mais le run reste rouge : le rapport
            # n'est pas confirme, et le journal le dit.
            return 1
        return 0
    finally:
        if conn is not None:
            conn.close()


# --- Mode alerte : e-mail immédiat pour une faille ou une attaque majeure ---
# Le rapport quotidien reste le seul e-mail « normal ». Ce mode (MODE_ALERTE=1 ou --alerte), lancé
# toutes les quelques heures par un second workflow, n'écrit que s'il trouve un article dont le
# score atteint ALERT_THRESHOLD et qui n'a pas déjà été signalé. Il utilise son propre fichier d'état
# (liens + CVE déjà signalés) : IGNORE_SEEN et seen.json ne le concernent pas.
ALERT_FILE = "alertes_envoyees.json"
ALERT_MAX_KEYS = 1500
ALERT_THRESHOLD = _env_int("ALERT_THRESHOLD", 14, 1, "SEUIL_ALERTE")
# Seuil abaissé pour ta stack : une faille sur Box, Slack, Teams ou Outlook est signalée plus tôt.
ALERT_STACK_THRESHOLD = _env_int("ALERT_STACK_THRESHOLD", 5, 1)
ALERT_WINDOW_HOURS = _env_int("ALERT_WINDOW_HOURS", 8, 1, "ALERTE_FENETRE_HEURES")
ALERT_MAX = _env_int("ALERT_MAX", 5, 1, "ALERTE_MAX")   # alertes par e-mail ; le reste part au passage suivant
# Canaux de livraison. Le courriel reste actif par défaut ; les webhooks sont une liste JSON
# ([{"type": "slack", "url": …}]) fournie par l'application. Sans aucun canal actif, le
# courriel reprend la main : mieux vaut un envoi de trop qu'une alerte perdue.
ALERT_MAIL = _env_bool("ALERT_MAIL", True)
ALERT_MODE = "--alerte" in sys.argv[1:] or _env_bool("MODE_ALERTE", False)


def _cibles_webhooks() -> list[dict]:
    """Canaux de discussion configurés, relus à chaque appel (le lanceur les remet hors env)."""
    brut = _secret("WEBHOOKS").strip()
    if not brut:
        return []
    try:
        cibles = json.loads(brut)
    except ValueError:
        log.warning("WEBHOOKS illisible : aucun canal de discussion utilise")
        return []
    return [c for c in cibles if isinstance(c, dict)] if isinstance(cibles, list) else []


def message_alerte(articles: list[Article], reste: int = 0) -> str:
    """Version chat d'une alerte : titre court, une ligne par faille, le lien en dessous."""
    horodatage = datetime.now().astimezone().strftime("%d/%m %H:%M")
    # Le cadratin est remplace par un point median, et la date ajoutee : dans un salon, trois
    # jours plus tard, rien ne disait quand l'alerte etait partie.
    lignes = [f"SecDailyBrief · {len(articles)} alerte(s) · {horodatage}"]
    for article in articles:
        lignes.append(f"- {article.title} (score {article.score}, {article.source})")
        if article.link:
            lignes.append(f"  {article.link}")
    if reste > 0:
        lignes.append(f"… et {reste} autre(s) au prochain passage.")
    return "\n".join(lignes)


# Un hote est un nom DNS (labels alphanumeriques, tirets a l'interieur, point final tolere) ou
# un litteral IPv6. Un espace, un label vide, un `_` ou un `%` n'en sont pas : `requests`
# echouerait, le repli courriel serait saute, et l'alerte ne serait livree par personne.
HOTE_DNS = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?")


def _hote_valide(hote: str) -> bool:
    """Vrai pour un nom DNS ou un litteral IPv6, faux pour tout le reste.

    Un nom DNS fait au plus 253 octets hors point final ; cinq labels de 63 en font 319 et ne
    sont pas un hote. Un litteral IPv6 est borne par `ipaddress`.
    """
    if not hote:
        return False
    if "%" in hote:                       # zone ID IPv6 (`fe80::1%eth0`) : pas un hote de webhook
        return False
    if ":" in hote:                       # IPv6 : urlsplit a retire les crochets
        try:
            ipaddress.ip_address(hote)
        except ValueError:
            return False
        return True
    if len(hote.rstrip(".")) > 253:
        return False
    return HOTE_DNS.fullmatch(hote) is not None


def _resoudre_adresses(hote: str) -> set[str]:
    """Adresses IP du nom, ou ensemble vide si la resolution echoue."""
    try:
        infos = socket.getaddrinfo(hote, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return set()
    adresses: set[str] = set()
    for info in infos:
        adresse = str(info[4][0]).split("%", 1)[0]
        adresses.add(adresse)
    return adresses


def _ip_litterale(hote: str):
    """Adresse IP d'un litteral, y compris `2130706433`, `127.1` ou `0x7f000001`."""
    try:
        return ipaddress.ip_address(hote)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(hote))
    except OSError:
        return None


class AdresseRefusee(ValueError):
    """Une adresse ou une redirection vers un hote non public a ete refusee."""


_IPV6_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_IPV6_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV6_COMPATIBLE = ipaddress.IPv6Network("::/96")
_EPINGLES_DNS = threading.local()


def _ip_publique(adresse) -> bool:
    """Vrai si l'adresse est publique, y compris apres un prefixe IPv6 de transition.

    Python 3.11/3.12 declarait globales des adresses NAT64 qui portent une IPv4 privee
    (64:ff9b::169.254.169.254) ou des IPv4-compatibles ::/96. On regarde l'IPv4 portee.
    """
    if isinstance(adresse, ipaddress.IPv6Address):
        if adresse.ipv4_mapped is not None:
            return _ip_publique(adresse.ipv4_mapped)
        if adresse.sixtofour is not None:
            return _ip_publique(adresse.sixtofour)
        if adresse.teredo is not None:
            return all(_ip_publique(membre) for membre in adresse.teredo)
        if adresse in _IPV6_NAT64:
            return _ip_publique(ipaddress.IPv4Address(int(adresse) & 0xFFFFFFFF))
        if adresse in _IPV6_NAT64_LOCAL or adresse in _IPV6_COMPATIBLE:
            return False
    return adresse.is_global and not adresse.is_multicast


def _proxy_actif(session, url: str) -> bool:
    """Vrai si requests choisirait un proxy (session ou environnement) pour cette URL."""
    try:
        from requests.utils import get_environ_proxies, select_proxy
    except ImportError:
        # Stubs hors ligne de _check_veille.py : pas de couche proxy a interroger.
        return False

    proxies: dict = {}
    if getattr(session, "trust_env", False):
        proxies.update(get_environ_proxies(url))
    proxies.update(getattr(session, "proxies", None) or {})
    return bool(select_proxy(url, proxies))


def _adresses_publiques(hote: str, *, proxy_autorise: bool = False
                        ) -> tuple[bool, tuple[str, ...]]:
    """(hote public, adresses validees). Vide est permis derriere un proxy actif."""
    hote = hote.rstrip(".").lower()
    if not hote or hote in ("localhost", "localhost.localdomain") or hote.endswith(
            (".local", ".localhost", ".internal")):
        return False, ()
    if not _hote_valide(hote):
        return False, ()
    adresse = _ip_litterale(hote)
    if adresse is not None:
        if not _ip_publique(adresse):
            return False, ()
        return True, (str(adresse),)
    adresses = _resoudre_adresses(hote)
    if not adresses:
        return (True, ()) if proxy_autorise else (False, ())
    for texte in adresses:
        try:
            if not _ip_publique(ipaddress.ip_address(texte)):
                return False, ()
        except ValueError:
            return False, ()
    return True, tuple(sorted(adresses))


def _hote_public(hote: str, *, proxy_autorise: bool = False) -> bool:
    """Vrai si l'hote est public, apres resolution de toutes ses adresses."""
    return _adresses_publiques(hote, proxy_autorise=proxy_autorise)[0]


def _url_publique(cible: str, *, proxy_autorise: bool = False) -> bool:
    """Vrai si l'URL vise un hote public, verifie par resolution DNS."""
    try:
        morceaux = urlsplit(cible)
    except ValueError:
        return False
    if morceaux.scheme not in ("http", "https"):
        return False
    return _hote_public(morceaux.hostname or "", proxy_autorise=proxy_autorise)


def _installer_epingle_dns() -> None:
    """Enveloppe urllib3.create_connection pour utiliser l'IP deja validee du fil."""
    from urllib3.util import connection as _connexion

    if getattr(_connexion.create_connection, "_sdb_epingle", False):
        return
    original = _connexion.create_connection

    def avec_epingle(address, *args, **kwargs):
        epingle = getattr(_EPINGLES_DNS, "courant", None)
        if epingle is not None:
            hote, adresses = epingle
            if str(address[0]).rstrip(".").lower() == hote and adresses:
                derniere = None
                for adresse in adresses:
                    try:
                        return original((adresse, address[1]), *args, **kwargs)
                    except OSError as exc:
                        derniere = exc
                if derniere is not None:
                    raise derniere
        return original(address, *args, **kwargs)

    avec_epingle._sdb_epingle = True
    _connexion.create_connection = avec_epingle


@contextlib.contextmanager
def _epingle_dns(hote: str, adresses: tuple[str, ...]):
    precedent = getattr(_EPINGLES_DNS, "courant", None)
    _EPINGLES_DNS.courant = (hote.rstrip(".").lower(), adresses)
    try:
        yield
    finally:
        if precedent is None:
            with contextlib.suppress(AttributeError):
                del _EPINGLES_DNS.courant
        else:
            _EPINGLES_DNS.courant = precedent


MAX_REDIRECTIONS = 30   # valeur par defaut de requests, conservee pour les flux legitimes


def _doit_retirer_auth(ancienne: str, nouvelle: str) -> bool:
    """Meme regle que `requests.Session.should_strip_auth` : hote, schema ou port."""
    try:
        a, b = urlsplit(ancienne), urlsplit(nouvelle)
        if (a.hostname or "").lower() != (b.hostname or "").lower():
            return True
        if a.scheme == "http" and b.scheme == "https":
            return False
        if a.scheme != b.scheme:
            return True
        port_a = a.port if a.port is not None else (443 if a.scheme == "https" else 80)
        port_b = b.port if b.port is not None else (443 if b.scheme == "https" else 80)
        return port_a != port_b
    except ValueError:
        return True


def _get_publique(session, url: str, *, https_seulement: bool = False, **options):
    """GET qui ne suit une redirection que si sa cible reste publique.

    La resolution validee est epinglee dans urllib3 pour que la connexion ne refasse pas
    une seconde resolution DNS (rebinding). Derriere un proxy, le nom est resolu par lui.
    """
    cible = url
    options_courantes = dict(options)
    for _ in range(MAX_REDIRECTIONS + 1):
        try:
            morceaux = urlsplit(cible)
        except ValueError as exc:
            raise AdresseRefusee(f"URL invalide : {cible}") from exc
        if https_seulement and morceaux.scheme.lower() != "https":
            raise AdresseRefusee(f"https requis : {cible}")
        proxy = _proxy_actif(session, cible)
        publique, adresses = _adresses_publiques(
            morceaux.hostname or "", proxy_autorise=bool(proxy))
        if not publique:
            raise AdresseRefusee(f"hote non public : {cible}")
        epingle = contextlib.nullcontext()
        if not proxy and adresses and isinstance(session, requests.Session):
            _installer_epingle_dns()
            epingle = _epingle_dns(morceaux.hostname or "", adresses)
        with epingle:
            reponse = session.get(cible, allow_redirects=False, **options_courantes)
        code = int(getattr(reponse, "status_code", 0) or 0)
        if code not in (301, 302, 303, 307, 308):
            return reponse
        location = (getattr(reponse, "headers", None) or {}).get("Location")
        if not location:
            return reponse
        fermer = getattr(reponse, "close", None)
        if callable(fermer):
            with contextlib.suppress(OSError):
                fermer()
        suivante = urljoin(cible, str(location))
        if _doit_retirer_auth(cible, suivante):
            entetes = options_courantes.get("headers")
            if entetes:
                options_courantes["headers"] = {
                    cle: valeur for cle, valeur in entetes.items()
                    if cle.lower() not in ("authorization", "proxy-authorization", "cookie")}
        cible = suivante
    raise AdresseRefusee("trop de redirections")


def _cible_utilisable(cible: dict) -> bool:
    """Le canal sera-t-il tente ? La meme regle des deux cotes.

    `main_alert` s'en sert pour decider du repli courriel : une liste de webhooks non vide ne
    prouve rien, un webhook sans URL, sans hote ou avec un schema exotique n'est pas un canal.
    Sans ce partage, le repli se decidait sur une liste que l'envoi ignorait.
    """
    genre = str(cible.get("type") or "").lower()
    if genre in ("slack", "discord"):
        try:
            morceaux = urlsplit(str(cible.get("url") or "").strip())
            port = morceaux.port     # ValueError si le port n'est pas numerique ou hors bornes
        except ValueError:
            return False
        hote = morceaux.hostname or ""
        # `netloc` ne suffit pas : `http://:8080` a un netloc et pas d'hote, `http://ho st:8080`
        # a un hote qui n'en est pas un. Le port vide (`http://host:`) n'est pas un port.
        if morceaux.netloc.endswith(":"):
            return False
        # HTTPS par defaut : l'URL d'un webhook est le secret, et le texte des alertes la suit.
        # Un serveur auto-heberge en http garde une porte explicite (WEBHOOKS_HTTP=1).
        schema_ok = morceaux.scheme == "https" or (
            morceaux.scheme == "http" and os.environ.get("WEBHOOKS_HTTP", "").strip() == "1")
        return (schema_ok
                and _hote_valide(hote)
                and (port is None or 0 < port < 65536))
    if genre == "telegram":
        return bool(str(cible.get("token") or "").strip()
                    and str(cible.get("chat") or "").strip())
    return False


#: Balises de diffusion Slack qu'un titre de flux pourrait faire declencher.
_MENTIONS_SLACK = re.compile(r"<![^>]*>|<@[^>]*>", re.IGNORECASE)


def _sans_mentions_slack(texte: str) -> str:
    """Neutralise les balises de diffusion Slack d'un texte venu d'un flux.

    `<text>` est la syntaxe de lien de Slack : un titre qui contient `<!channel>` enverrait
    une notification a tout le salon. On rend les chevrons litteraux (`&lt;` s'affiche `<`).
    """
    return _MENTIONS_SLACK.sub(
        lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), texte)


#: Codes qui meritent une seconde tentative : limite de debit et pannes passageres.
_CODES_REESSAYABLES = frozenset({429, 500, 502, 503, 504})
#: Trois essais, et une attente bornee : un run d'alerte ne doit pas depenser son budget ici.
_ESSAIS_WEBHOOK = 3
_ATTENTE_WEBHOOK_MAX = 10.0


def _attente_webhook(reponse, tentative: int) -> float:
    """Delai avant l'essai suivant : `Retry-After` s'il est court, sinon backoff 2, 4 s."""
    entetes = getattr(reponse, "headers", None) or {}
    valeur = str(entetes.get("Retry-After") or "").strip()
    if valeur:
        try:
            return min(_ATTENTE_WEBHOOK_MAX, max(0.0, float(valeur)))
        except ValueError:
            pass                      # une date HTTP n'est pas un nombre de secondes
    return float(2 ** tentative)


def _poster_webhook(url: str, charge: dict) -> tuple[int, str]:
    """POST avec reessais bornes ; (code HTTP, raison). Code 0 : aucun essai n'a abouti.

    Un 429 ou un 5xx est rejoue — c'est la limite de debit de Slack ou Telegram, ou une panne
    passagere — un 404, un 401 ou une redirection ne l'est pas. La redirection n'est jamais
    suivie : `requests` rejouerait le corps vers l'hote que le repondeur designe, et l'URL d'un
    webhook est le secret.
    """
    derniere = ""
    for tentative in range(1, _ESSAIS_WEBHOOK + 1):
        reponse = None
        try:
            # `stream=True` : seul le statut nous interesse. Sans lui, `requests` lit le
            # corps entier avant de rendre la main, et un point de terminaison hostile
            # pouvait gonfler la memoire du moteur (M-102, audit du 13 decembre 2026).
            reponse = requests.post(url, json=charge, timeout=15, allow_redirects=False,
                                    stream=True)
        except requests.RequestException as exc:
            derniere = _raison_courte(exc)
        else:
            code = int(reponse.status_code)
            reponse.close()
            if code not in _CODES_REESSAYABLES:
                return code, ""
            derniere = f"HTTP {code}"
        if tentative < _ESSAIS_WEBHOOK:
            time.sleep(_attente_webhook(reponse, tentative))
    return 0, derniere


def poster_alertes(texte: str) -> int:
    """Publie l'alerte sur les canaux de discussion configurés ; renvoie le nombre de succès.

    Un webhook est un secret : l'URL suffit à publier. Un échec est journalisé et n'empêche
    pas les autres canaux. C'est un second canal : il double l'e-mail quand celui-ci part, et
    le remplace quand celui-ci échoue — jamais l'inverse : un webhook qui échoue n'a pas de
    repli courriel, l'alerte reste non mémorisée et repart au créneau suivant (limite S-13).
    """
    cibles = _cibles_webhooks()
    if not cibles:
        return 0
    publies = 0
    for position, cible in enumerate(cibles, 1):
        genre = str(cible.get("type") or "").lower()
        if not _cible_utilisable(cible):
            # `genre` vient de la configuration : ne jamais le journaliser tel quel, un
            # `type` mal rempli peut contenir l'URL du webhook, donc son secret (C-101).
            log.warning("Canal %d incomplet ou inutilisable : ignore", position)
            continue
        if genre == "slack":
            nom = "Slack"
            url = str(cible["url"])
            charge = {"text": _sans_mentions_slack(texte)}
        elif genre == "discord":
            nom = "Discord"
            url = str(cible["url"])
            charge = {"content": texte[:1900], "allowed_mentions": {"parse": []}}
        else:                   # telegram : token et chat garantis par _cible_utilisable
            nom = "Telegram"
            url = f"https://api.telegram.org/bot{cible['token']}/sendMessage"
            charge = {"chat_id": str(cible["chat"]), "text": texte[:4000]}
        code, raison = _poster_webhook(url, charge)
        if 200 <= code < 300:
            publies += 1
            log.info("Alerte publiee sur %s", nom)
        elif code:
            # Un 404, un 500 ou un webhook revoque produisait la meme ligne qu'un succes :
            # « Alerte publiee » alors que rien n'etait parti. Pour un canal d'alerte, c'est
            # le pire des messages.
            log.warning("Alerte %s refusee : HTTP %s", nom, code)
        else:
            log.warning("Alerte %s : %s", nom, raison or "aucun essai n'a abouti")
    return publies


def load_alert_state() -> tuple[list[str], bool]:
    """(cles deja signalees dans l'ordre, fichier lisible ?).

    Un fichier absent est un premier lancement : on amorce sans envoyer de rafale. Un fichier
    present mais illisible (tronque, JSON invalide) n'est pas un premier lancement : le prendre
    pour tel marquerait les alertes du moment comme envoyees sans qu'aucune ne parte. On le
    declare lisible pour reemettre, et on le dit.
    """
    chemin = Path(ALERT_FILE)
    if not chemin.exists():
        return [], False
    try:
        data = json.loads(chemin.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.error("Etat d'alerte illisible (%s) : rien ne sera marque sans envoi", exc)
        return [], True
    if not isinstance(data, list):
        log.error("Etat d'alerte de forme inattendue : rien ne sera marque sans envoi")
        return [], True
    return [str(x) for x in data], True


def _alert_keys(a: Article) -> list[str]:
    return [a.link] + [link for _, link in a.also_covered] + [f"cve:{c}" for c in a.cves]


def save_alert_state(previous: list[str], articles: list[Article]) -> None:
    known = set(previous)
    keys = list(previous)
    for a in articles:
        for key in _alert_keys(a):
            if key not in known:
                known.add(key)
                keys.append(key)
    _write_json_atomic(ALERT_FILE, keys[-ALERT_MAX_KEYS:])


def already_alerted(a: Article, known: set[str]) -> bool:
    if a.link in known:
        return True
    return bool(a.cves) and all(f"cve:{c}" in known for c in a.cves)


def _alert_floor(a: Article) -> int:
    """Seuil d'alerte applicable à un article : plus bas s'il concerne ta stack."""
    return ALERT_STACK_THRESHOLD if a.stack else ALERT_THRESHOLD


def preselect(groups: dict[str, list[Article]], known: set[str]) -> dict[str, list[Article]]:
    """Garde les articles qui pourraient atteindre le seuil une fois EPSS/CVSS ajoutés
    (évite des appels NVD inutiles à chaque passage)."""
    margin = enrichment_bonus(1.0, 10.0)
    kept: dict[str, list[Article]] = {}
    for source, items in groups.items():
        selected = [a for a in items
                    if a.score + margin >= _alert_floor(a) and not already_alerted(a, known)]
        if selected:
            kept[source] = selected
    return kept


def choose_alerts(groups: dict[str, list[Article]], known: set[str]) -> list[Article]:
    """Articles majeurs (score >= seuil) pas encore signalés, du plus grave au moins grave."""
    selected = [a for items in groups.values() for a in items
                if a.score >= _alert_floor(a) and not already_alerted(a, known)]
    selected.sort(key=lambda a: (a.score, a.date), reverse=True)
    return selected


def render_alert(articles: list[Article], remaining: int) -> tuple[str, str, str]:
    """(sujet, html, texte) de l'e-mail d'alerte."""
    def clean(txt: str) -> str:
        return " ".join(str(txt).split())  # pas de retour à la ligne dans un en-tête ou une ligne

    subject = f"🚨 Cyber alert: {clean(articles[0].title)[:110]}"
    if len(articles) > 1:
        subject += f" (+{len(articles) - 1})"
    blocks_html, blocks_text = [], []
    for a in articles:
        badges, metrics = _badges(a), _metrics(a)
        when = a.date.astimezone(TZ).strftime("%d/%m %H:%M")
        stack_label = "Stack: " + ", ".join(a.stack) if a.stack else ""
        details = " · ".join(x for x in (a.source, when, metrics, stack_label) if x)
        excerpt = clean(a.detail)[:400]
        link_ok = a.link.startswith(("http://", "https://"))
        title_html = html.escape(clean(a.title))
        if link_ok:
            title_html = (f'<a href="{html.escape(a.link, quote=True)}" target="_blank" '
                          f'rel="noopener noreferrer">{title_html}</a>')
        also_html = ", ".join(
            f'<a href="{html.escape(link, quote=True)}" target="_blank" rel="noopener noreferrer">'
            f"{html.escape(src)}</a>"
            for src, link in a.also_covered if link.startswith(("http://", "https://")))
        blocks_html.append(
            '<div style="margin:0 0 16px;padding:12px;border-left:4px solid #c0392b;background:#fdf2f0">'
            f'<div style="font-size:16px;font-weight:bold">{html.escape(badges)} {title_html}</div>'
            f'<div style="font-size:12px;color:#555;margin-top:4px">{html.escape(details)}</div>'
            + (f'<div style="margin-top:6px;font-size:13px">{html.escape(excerpt)}</div>' if excerpt else "")
            + (f'<div style="margin-top:6px;font-size:12px">Also covered by: {also_html}</div>'
               if also_html else "")
            + "</div>")
        blocks_text.append(
            f"{badges} {clean(a.title)}\n  {details}\n  {a.link}"
            + (f"\n  {excerpt}" if excerpt else "")
            + (f"\n  Also covered by: {', '.join(f'{src} ({link})' for src, link in a.also_covered)}"
               if a.also_covered else ""))
    # Le seuil affiché doit refléter celui qui a réellement déclenché l'alerte.
    seuil = f"score ≥ {ALERT_THRESHOLD}"
    if any(a.stack for a in articles):
        seuil += f", or ≥ {ALERT_STACK_THRESHOLD} for your stack"
    footer = f"Immediate alert ({seuil}). The full report comes with the daily watch."
    if remaining:
        footer += f" {remaining} more alert(s) will follow in a later e-mail."
    signature = (
        '<div style="margin-top:20px;padding:10px;background:#f8f9fa;'
        'border-top:3px solid #d9534f;text-align:center">'
        '<p style="margin:0;font-size:14px;color:#333">Generated automatically by '
        '<b style="color:#d9534f;font-size:17px">SecDailyBrief</b></p></div>'
    )
    html_body = (
        '<div style="font-family:Arial,Helvetica,sans-serif;max-width:680px;margin:auto">'
        '<h2 style="color:#c0392b;margin:0 0 12px">🚨 Cyber security alert</h2>'
        + "".join(blocks_html)
        + f'<p style="font-size:12px;color:#777">{html.escape(footer)}</p>'
        + signature + "</div>")
    text_body = ("CYBER SECURITY ALERT\n\n" + "\n\n".join(blocks_text)
                 + f"\n\n{footer}\n\n" + "-" * 58 + "\nGenerated automatically by SecDailyBrief\n")
    return subject, html_body, text_body


def main_alert() -> int:
    try:
        with verrou_etat():
            return _main_alert_sous_verrou()
    except EtatVerrouille:
        log.warning("Un autre moteur tient l'etat : cette alerte ne fait rien")
        return 0


def _main_alert_sous_verrou() -> int:
    charger_perimetre()
    canaux = _cibles_webhooks()
    utilisables = [cible for cible in canaux if _cible_utilisable(cible)]
    besoin_smtp = ALERT_MAIL or not utilisables
    config = validate_config(smtp_requis=besoin_smtp)
    previous, existed = load_alert_state()
    known = set(previous)
    since = datetime.now(timezone.utc) - timedelta(hours=ALERT_WINDOW_HOURS)
    session = create_session()
    demarrer_budget()
    sources = sources_alerte()
    results = collecter_apis(session, since, set())
    with ThreadPoolExecutor(max_workers=8) as pool:
        results += list(pool.map(lambda s: collect_source(s, since, set()), sources))

    results = dedupe_ransomware(results)
    errors = [err for _, err in results if err]
    groups, _ = group_articles(results)
    enrich_with_mirage(groups, fetch_mirage_stats(session))
    enrich_with_circl(groups, fetch_circl_sightings(session))
    # L'alerte tourne aussi toutes les trois heures : ses passages alimentent l'état des sources,
    # ce qui rend le compteur d'échecs consécutifs bien plus réactif que le seul run quotidien.
    _conn_etat = open_db()
    record_source_results(_conn_etat, SOURCE_RESULTS)
    if _conn_etat is not None:
        _conn_etat.close()
    # Le rapport quotidien enregistre ; ici on ne fait que lire le cache CVSS.
    candidates = preselect(groups, known)
    if candidates:
        conn = open_db()
        try:
            enrich(session, candidates, load_cvss_cache(conn), load_products(conn))
        except Exception as exc:  # noqa: BLE001 - sans EPSS/CVSS on garde le score de base
            log.warning("EPSS/CVSS enrichment skipped: %s", exc)
        finally:
            if conn is not None:
                conn.close()

    majors = choose_alerts(candidates, known)
    log.info("Alert: %d candidate(s) examined, %d major(s) not yet reported (threshold %d)",
             sum(len(x) for x in candidates.values()), len(majors), ALERT_THRESHOLD)
    for a in majors:
        log.info("  major %2d [%s] %s", a.score, a.source, a.title[:90])
    if not existed:
        save_alert_state(previous, majors)
        log.info("Bootstrap: %d element(s) remembered without sending", len(majors))
        return 0
    if not majors:
        # L'alerte n'interroge que `sources_alerte()` et les collecteurs, pas les 188 flux.
        # Elle applique le même critère de dégradation que le rapport, avec son propre total :
        # un collecteur non configuré (VulnCheck sans jeton) ne fabrique pas une erreur, mais
        # toutes les sources réellement interrogées peuvent quand même avoir échoué.
        raison = degradation_reason(errors, total_sources=len(sources) + EXTRA_SOURCES)
        if raison:
            log.error("%s ; aucune alerte envoyée, le passage reste ouvert.", raison)
            return 1
        return 0
    to_send = majors[:ALERT_MAX]
    reste = len(majors) - len(to_send)
    # Un courriel, et/ou des canaux de discussion. Si l'utilisateur a décoché le courriel
    # sans configurer de webhook, on garde le courriel : une alerte perdue serait pire.
    if not ALERT_MAIL and not utilisables:
        log.warning("Aucun canal actif : le courriel est utilise par defaut")
    courriel_envoye = False
    if besoin_smtp:
        assert config is not None
        subject, html_body, text_body = render_alert(to_send, reste)
        try:
            send_email(config, subject, html_body, text_body)
            courriel_envoye = True
        except LivraisonIncertaine as exc:
            log.error("Alerte : %s ; le courriel n'est pas confirme", exc)
        except (OSError, smtplib.SMTPException) as exc:
            if not utilisables:
                raise
            # Un SMTP casse ne doit pas empecher le webhook de livrer ; un bug de programmation,
            # lui, doit remonter : ce n'est pas une panne de livraison.
            log.error("Alerte : echec du courriel (%s), canaux de discussion tentes", exc)
    publies = 0
    if canaux:
        publies = poster_alertes(message_alerte(to_send, reste))
    if not courriel_envoye and publies == 0:
        # Aucun canal n'a livre : memoriser l'alerte la perdrait pour de bon. Code 1 pour que
        # l'echec se voie, sans ecrire l'etat.
        log.error("Alerte non livree : aucun canal n'a repondu, etat non memorise")
        return 1
    # L'alerte est livree par au moins un canal : l'etat peut etre memorise.
    save_alert_state(previous, to_send)
    return 0


if __name__ == "__main__":
    if "--check-feeds" in sys.argv:
        sys.exit(check_feeds())
    if "--check-links" in sys.argv or "--check-country-links" in sys.argv:
        sys.exit(check_country_links())
    if PREVIEW:
        # La copie jetable doit exister avant l'ouverture de la base : main() la lit d'entrée.
        with _preview_state():
            sys.exit(main())
    sys.exit(main_alert() if ALERT_MODE else main())
