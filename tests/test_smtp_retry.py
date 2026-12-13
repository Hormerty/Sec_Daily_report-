"""Audit externe 5 : distinguer un echec certain d'une livraison incertaine."""
from __future__ import annotations

import smtplib

import pytest

import veille

CONFIG = ("bot@example.com", "secret", "dest@example.com")


def _installer(monkeypatch, usine):
    monkeypatch.setattr(veille.smtplib, "SMTP_SSL", usine)


def test_une_coupure_apres_data_n_est_pas_reessayee(monkeypatch):
    compteur = {"envois": 0}

    class Serveur:
        def login(self, *arguments):
            pass

        def send_message(self, message):
            compteur["envois"] += 1
            raise smtplib.SMTPServerDisconnected("coupure apres DATA")

        def quit(self):
            pass

        def close(self):
            pass

    _installer(monkeypatch, lambda *a, **k: Serveur())

    with pytest.raises(veille.LivraisonIncertaine):
        veille.send_email(CONFIG, "sujet", "<p>corps</p>", "corps")

    assert compteur["envois"] == 1, "un resultat incertain ne se rejoue pas a l'aveugle"


def test_un_echec_de_connexion_est_reessaye(monkeypatch):
    constructions = {"n": 0}

    def usine(*arguments, **options):
        constructions["n"] += 1

        class Serveur:
            def login(self, *a):
                raise ConnectionRefusedError("serveur absent")

            def close(self):
                pass

        return Serveur()

    _installer(monkeypatch, usine)
    monkeypatch.setattr(veille.time, "sleep", lambda *_: None)

    with pytest.raises(ConnectionRefusedError):
        veille.send_email(CONFIG, "sujet", "<p>corps</p>", "corps")

    assert constructions["n"] == 3, "trois essais quand rien n'est parti"


def test_un_refus_apres_data_est_reessaye(monkeypatch):
    compteur = {"envois": 0}

    class Serveur:
        def login(self, *arguments):
            pass

        def send_message(self, message):
            compteur["envois"] += 1
            raise smtplib.SMTPDataError(550, b"rejected")

        def quit(self):
            pass

        def close(self):
            pass

    _installer(monkeypatch, lambda *a, **k: Serveur())
    monkeypatch.setattr(veille.time, "sleep", lambda *_: None)

    with pytest.raises(smtplib.SMTPDataError):
        veille.send_email(CONFIG, "sujet", "<p>corps</p>", "corps")

    assert compteur["envois"] == 3, "un refus explicite n'a rien livre : on peut reessayer"
