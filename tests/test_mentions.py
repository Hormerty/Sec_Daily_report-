"""Audit externe : un titre de flux ne doit pas declencher de mention dans un canal."""
from __future__ import annotations

import veille


class Reponse:
    def __init__(self):
        self.status_code = 200

    def raise_for_status(self):
        pass

    def close(self):
        pass


def test_un_titre_ne_declenche_pas_de_mention(monkeypatch):
    captures = []

    def faux_post(url, **options):
        captures.append((url, options.get("json")))
        return Reponse()

    monkeypatch.setattr(veille.requests, "post", faux_post)
    monkeypatch.setattr(veille, "_cible_utilisable", lambda cible: True)
    monkeypatch.setattr(veille, "_cibles_webhooks", lambda: [
        {"type": "slack", "url": "https://hooks.slack.com/services/T000/B000/XXXX"},
        {"type": "discord", "url": "https://discord.com/api/webhooks/1234567890/abcdef"},
    ])

    veille.poster_alertes("Titre <!channel> <!here> @everyone <!subteam^S123> "
                         "<!channel|all> <!here|ici> <@U123>")

    slack = next(charge for url, charge in captures if "slack" in url)
    discord = next(charge for url, charge in captures if "discord" in url)
    # Slack : les chevrons sont rendus litteraux, aucune balise de diffusion ne subsiste.
    assert "<!channel>" not in slack["text"]
    assert "<!here>" not in slack["text"]
    assert "<!subteam^S123>" not in slack["text"]
    assert "<!channel|all>" not in slack["text"]
    assert "<!here|ici>" not in slack["text"]
    assert "<@U123>" not in slack["text"]
    assert "&lt;!channel&gt;" in slack["text"]
    # Discord : les mentions sont desactivees dans la charge elle-meme.
    assert discord["allowed_mentions"] == {"parse": []}
    assert "@everyone" in discord["content"]


def test_le_texte_ordinaire_reste_intact(monkeypatch):
    monkeypatch.setattr(veille, "_cible_utilisable", lambda cible: True)
    monkeypatch.setattr(veille, "_cibles_webhooks", lambda: [
        {"type": "slack", "url": "https://hooks.slack.com/services/T000/B000/XXXX"},
    ])
    monkeypatch.setattr(veille.requests, "post", lambda url, **o: Reponse())

    assert veille._sans_mentions_slack("Un titre normal (CVE-2026-1)") == \
        "Un titre normal (CVE-2026-1)"


def test_un_webhook_http_est_refuse_par_defaut(monkeypatch):
    """Audit externe 2 : le moteur applique la meme regle que l'interface."""
    monkeypatch.delenv("WEBHOOKS_HTTP", raising=False)

    assert not veille._cible_utilisable(
        {"type": "slack", "url": "http://mattermost.interne/hooks/abc"})
    assert veille._cible_utilisable(
        {"type": "slack", "url": "https://hooks.slack.com/services/T000/B000/XXXX"})


def test_un_webhook_http_passe_avec_l_exception(monkeypatch):
    monkeypatch.setenv("WEBHOOKS_HTTP", "1")

    assert veille._cible_utilisable(
        {"type": "discord", "url": "http://mattermost.interne/hooks/abc"})


def test_poster_alertes_ignore_un_webhook_http_sans_exception(monkeypatch):
    appels = []
    monkeypatch.delenv("WEBHOOKS_HTTP", raising=False)
    monkeypatch.setattr(veille.requests, "post", lambda url, **o: appels.append(url))
    monkeypatch.setattr(veille, "_cibles_webhooks", lambda: [
        {"type": "slack", "url": "http://mattermost.interne/hooks/abc"}])

    assert veille.poster_alertes("alerte") == 0
    assert appels == []
