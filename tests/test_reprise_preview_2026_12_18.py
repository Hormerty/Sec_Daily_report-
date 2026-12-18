"""Régressions du refus d'écrasement de preview.txt et des sources suspendues."""
import sqlite3
from datetime import datetime, timezone

import pytest

import veille


def test_un_fichier_preview_momentanement_ouvert_est_remplace_apres_reprise(tmp_path, monkeypatch):
    chemin = tmp_path / "preview.txt"
    chemin.write_text("ancien", encoding="utf-8")
    vrai_remplacer = veille.os.replace
    appels = []

    def parfois_occupe(source, cible):
        appels.append(cible)
        if len(appels) < 3:
            raise PermissionError(13, "Accès refusé", str(cible))
        vrai_remplacer(source, cible)

    monkeypatch.setattr(veille.os, "replace", parfois_occupe)
    monkeypatch.setattr(veille.time, "sleep", lambda _: None)

    veille._write_text_atomic(chemin, "nouveau")

    assert len(appels) == 3
    assert chemin.read_text(encoding="utf-8") == "nouveau"
    assert list(tmp_path.glob("*.tmp")) == []


def test_un_verrou_durable_n_ecrase_pas_l_ancien_et_ne_laisse_pas_de_provisoire(tmp_path, monkeypatch):
    chemin = tmp_path / "preview.txt"
    chemin.write_text("ancien", encoding="utf-8")

    def toujours_occupe(source, cible):
        raise PermissionError(13, "Accès refusé", str(cible))

    monkeypatch.setattr(veille.os, "replace", toujours_occupe)
    monkeypatch.setattr(veille.time, "sleep", lambda _: None)

    with pytest.raises(PermissionError):
        veille._write_text_atomic(chemin, "nouveau")

    assert chemin.read_text(encoding="utf-8") == "ancien"
    assert list(tmp_path.glob("*.tmp")) == []


def test_une_source_desactivee_n_apparait_plus_dans_les_sources_en_panne():
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE sources (nom TEXT, url TEXT, dernier_ok TEXT, dernier_article TEXT,"
        " erreurs_consecutives INTEGER, type_erreur TEXT, derniere_erreur TEXT,"
        " total_articles INTEGER, candidat TEXT)")
    conn.execute("CREATE TABLE articles (source TEXT, vu_le TEXT)")
    conn.execute("INSERT INTO sources VALUES (?,?,?,?,?,?,?,?,?)",
                 ("CERT Santé (FR)", "https://example.invalid/feed", None, None, 5,
                  "autre", "unreadable feed", 0, None))
    conn.execute("INSERT INTO sources VALUES (?,?,?,?,?,?,?,?,?)",
                 ("Source saine", "https://example.org/feed", "2026-12-18", "2026-12-18", 0,
                  None, None, 1, None))

    etats = veille.source_statuses(conn, datetime.now(timezone.utc))

    assert [etat["nom"] for etat in etats] == ["Source saine"]
