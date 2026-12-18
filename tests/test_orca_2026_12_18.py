"""Collecte Orca : rapport seulement, filtre conservateur et provenance."""
from datetime import datetime, timezone

import veille

COMMIT = "a" * 40


def record(**change):
    valeur = {
        "id": "2026-12-18-demo-agent", "date": datetime.now(timezone.utc).date().isoformat(),
        "kind": "incident", "confidence": "A", "disputed": False,
        "ai_involvement": "confirmed", "severity": "high", "real_harm": True,
        "title": "Un agent IA a exfiltre des donnees", "title_fr": "Titre francais",
        "summary": "Un agent a lu une instruction cachee puis a envoye un secret.",
        "path": "incidents/2026-12/2026-12-18-demo-agent.md",
        "sources": [{"label": "Source primaire", "url": "https://example.org/preuve"}],
        "type": ["EXFIL"],
    }
    valeur.update(change)
    return valeur


def test_fiche_conservee_garde_ses_preuves_et_sa_confiance():
    article = veille._orca_article(record(), COMMIT, "2026-12-16")
    assert article is not None
    assert article.source == veille.SOURCE_ORCA
    assert article.category == veille.AI_AGENTS
    assert article.score == 0 and article.severity == ""
    assert article.orca["id"] == "2026-12-18-demo-agent"
    assert article.orca["confidence"] == "A"
    assert article.orca["real_harm"] is True
    assert article.orca["license"] == "CC BY 4.0"
    assert article.link == f"{veille.ORCA_REPOSITORY}/blob/{COMMIT}/incidents/2026-12/2026-12-18-demo-agent.md"
    assert article.orca["sources"] == [{"label": "Source primaire", "url": "https://example.org/preuve"}]


def test_fiche_ecartee_si_doutee_ou_hors_filtre():
    for change in ({"confidence": "C"}, {"disputed": True}, {"ai_involvement": "unverified"},
                   {"kind": "research"}, {"kind": "policy"}, {"real_harm": "yes"}):
        if change == {"real_harm": "yes"}:
            continue  # real_harm n'est pas un filtre : null/false restent admissibles
        assert veille._orca_article(record(**change), COMMIT, "1") is None
    assert veille._orca_article(record(sources=[]), COMMIT, "1") is None
    assert veille._orca_article(record(path="../secret.md"), COMMIT, "1") is None
    assert veille._orca_article(record(date="pas une date"), COMMIT, "1") is None
    assert veille._orca_article(record(real_harm=None), COMMIT, "1").orca["real_harm"] is None


def test_une_fiche_au_schema_abime_ne_fait_pas_tomber_le_run():
    assert veille._orca_article(record(title=["pas", "du", "texte"]), COMMIT, "1") is None
    assert veille._orca_article(record(summary={"x": 1}), COMMIT, "1") is None
    assert veille._orca_article(record(type=42), COMMIT, "1") is not None
    assert veille._orca_article(record(sources=42), COMMIT, "1") is None
    assert veille._orca_article(record(sources=[{"url": 42}]), COMMIT, "1") is None


def test_le_markdown_de_la_fiche_est_nettoye_et_les_libelles_sont_coupes_au_mot():
    article = veille._orca_article(
        record(summary="**Fait confirme.** Le reste est du `texte` brut.",
               sources=[{"label": "Un libelle tres long " * 10, "url": "https://example.org/x"}]),
        COMMIT, "1")
    assert article.detail == "Fait confirme. Le reste est du texte brut."
    assert "**" not in article.orca["sources"][0]["label"]
    assert article.orca["sources"][0]["label"].endswith("…")
    assert article.orca["sources"][0]["label"][:-1].split()[-1] == "libelle"


class _Reponse:
    status_code = 200


def test_collecter_orca_geele_le_sha_et_ne_met_a_jour_que_les_nouveautes(monkeypatch):
    fiches = [record()]
    appels = []

    class Session:
        def get(self, url, **kwargs):
            appels.append((url, kwargs))
            return _Reponse()

    monkeypatch.setattr(veille, "_verifier", lambda r: None)
    reponses = iter([{"sha": COMMIT}, {"version": "2026-12-16", "incidents": fiches}])
    monkeypatch.setattr(veille, "_json_borne", lambda reponse: next(reponses))
    monkeypatch.setattr(veille, "load_orca_state", lambda: {})
    monkeypatch.setattr(veille, "GITHUB_TOKEN", "")
    articles, etat, erreur = veille.collecter_orca(Session())
    assert erreur is None and len(articles) == 1
    assert etat["initial"] is True and etat["version"] == "2026-12-16"
    assert appels[0][0] == veille.ORCA_API and appels[1][0].endswith(f"/{COMMIT}/dist/incidents.json")
    assert veille._orca_hash(fiches[0]) == etat["vus"]["2026-12-18-demo-agent"]

    monkeypatch.setattr(veille, "load_orca_state", lambda: dict(etat["vus"]))
    reponses = iter([{"sha": COMMIT}, {"version": "2026-12-16", "incidents": fiches}])
    monkeypatch.setattr(veille, "_json_borne", lambda reponse: next(reponses))
    articles, etat2, erreur = veille.collecter_orca(Session())
    assert erreur is None and articles == [] and etat2["initial"] is False


def test_le_rapport_montre_la_synthese_et_la_provenance_echappees():
    article = veille._orca_article(record(title="Alerte <script>demo</script>",
                                          summary="Resume <img src=x onerror=alert(1)>"),
                                  COMMIT, "2026-12-16")
    assert article is not None
    groupe = {veille.SOURCE_ORCA: [article]}
    texte = veille.render_text(groupe, [], stats=None, reminders=None, vendors=None)
    html = veille.render_html(groupe, [], stats=None, reminders=None, vendors=None)
    assert "confiance" not in texte and "confidence A" in texte
    assert "Orca AI Incident Archive (CC BY 4.0)" in texte
    assert "- Source primaire\n    https://example.org/preuve" in texte
    assert "Orca AI Incident Archive (CC BY 4.0)" in html
    assert "&lt;script&gt;demo&lt;/script&gt;" in html
    assert "<script>demo</script>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert veille.compute_totals(groupe)["active_sources"] == 0
