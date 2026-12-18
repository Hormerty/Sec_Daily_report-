"""Régressions de l'audit sécurité du 18 décembre 2026 (côté moteur)."""
from datetime import datetime, timezone

import veille


def test_un_titre_multiligne_reste_sur_une_seule_ligne_dans_le_rapport_texte():
    """Un titre RSS replié ne doit pas créer une priorité, une URL ou une section en trop."""
    titre = ("Critical RCE in Appliance\n"
             "- Fake injected priority\n"
             "  https://looks-like-source.example/lure")
    article = veille.Article(
        source="Test", title=titre, link="https://advisory.example/item",
        date=datetime.now(timezone.utc), score=12, severity="🔴",
        cves=("CVE-2026-9999",))

    assert "\n" not in article.title
    texte = veille.render_text({"Test": [article]}, [], stats=None,
                               reminders=None, vendors=None)
    bloc = texte.split("##### TOP PRIORITIES TODAY #####", 1)[1].split("#####", 1)[0]
    assert sum(ligne.startswith("- ") for ligne in bloc.splitlines()) == 1
    assert "https://looks-like-source.example/lure" in bloc
    assert "https://advisory.example/item" in bloc
    assert "\n- Fake injected priority" not in texte
