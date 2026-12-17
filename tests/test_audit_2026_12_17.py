"""Sonde de l'audit du 17 décembre 2026 : plafond de taille du courriel."""
from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import veille

ROOT = Path(__file__).resolve().parents[1]


def _article(i: int):
    return veille.Article(
        source="X",
        title=f"CVE-2026-{i:04d}: " + ("a long vulnerability title " * 8),
        link=f"https://example.com/advisory/{i}/" + ("a" * 140),
        date=datetime(2026, 12, 17, tzinfo=UTC),
    )


def test_le_plafond_email_par_defaut_est_fini_et_le_workflow_le_garde():
    assert veille.MAX_EMAIL_BYTES > 0
    workflow = (ROOT / ".github/workflows/main.yml").read_text(encoding="utf-8")
    trouve = re.search(r"^\s*MAX_EMAIL_BYTES:\s*\"(\d+)\"", workflow, re.MULTILINE)
    assert trouve is not None
    assert int(trouve.group(1)) == veille.MAX_EMAIL_BYTES


def test_le_rapport_est_reduit_sous_le_plafond_octets():
    groupes = {"X": [_article(i) for i in range(600)]}
    html, texte, limite, taille_html, taille_texte = veille._rendre_rapport_borne(
        groupes, [], max_articles=600, plafond=120_000)

    assert limite < 600
    assert taille_html == len(html.encode("utf-8"))
    assert taille_texte == len(texte.encode("utf-8"))
    assert taille_html + taille_texte <= 120_000


def test_un_rapport_encore_trop_lourd_est_refuse():
    assert veille._rapport_email_trop_lourd(119_999, 1, plafond=120_000) is False
    assert veille._rapport_email_trop_lourd(120_001, 1, plafond=120_000) is True
    assert veille._rapport_email_trop_lourd(10**9, 10**9, plafond=0) is False


def test_les_workflows_ne_donnent_pas_ecriture_par_defaut():
    """C-3 : lecture au niveau workflow, écriture limitée au seul job qui pousse l'état."""
    for nom in ("main.yml", "alerte.yml"):
        texte = (ROOT / ".github/workflows" / nom).read_text(encoding="utf-8")
        entete, _jobs = texte.split("\njobs:", 1)
        assert re.search(r"(?m)^permissions:\n  contents: read\s*$", entete)
        assert "contents: write" not in entete
        assert len(re.findall(r"(?m)^      contents: write\b", _jobs)) == 1
