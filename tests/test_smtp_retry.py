"""Audit externe 5 : distinguer un echec certain d'une livraison incertaine."""
from __future__ import annotations

import smtplib

import pytest

import veille

CONFIG = ("bot@example.com", "secret", "dest@example.com")


class Serveur:
    """SMTP minimal : mail/rcpt/data, avec une panne programmable."""

    def __init__(self, panne_rcpt=None, panne_data=None, refus_data=None):
        self.panne_rcpt = panne_rcpt
        self.panne_data = panne_data
        self.refus_data = refus_data
        self.envois = 0

    def login(self, *arguments):
        pass

    def mail(self, sender):
        return 250, b"OK"

    def rcpt(self, recipient):
        if self.panne_rcpt:
            raise self.panne_rcpt
        return 250, b"OK"

    def data(self, contenu):
        if self.panne_data:
            raise self.panne_data
        self.envois += 1
        if self.refus_data:
            return self.refus_data, b"rejected"
        return 250, b"OK"

    def quit(self):
        pass

    def close(self):
        pass


def test_une_coupure_pendant_data_n_est_pas_reessayee(monkeypatch):
    serveurs = []

    def usine(*a, **k):
        serveur = Serveur(panne_data=smtplib.SMTPServerDisconnected("coupure pendant DATA"))
        serveurs.append(serveur)
        return serveur

    monkeypatch.setattr(veille.smtplib, "SMTP_SSL", usine)

    with pytest.raises(veille.LivraisonIncertaine):
        veille.send_email(CONFIG, "sujet", "<p>corps</p>", "corps")

    assert len(serveurs) == 1, "un resultat incertain ne se rejoue pas a l'aveugle"


def test_une_coupure_avant_data_est_reessayee(monkeypatch):
    serveurs = []

    def usine(*a, **k):
        serveur = Serveur(panne_rcpt=smtplib.SMTPServerDisconnected("coupure avant DATA"))
        serveurs.append(serveur)
        return serveur

    monkeypatch.setattr(veille.smtplib, "SMTP_SSL", usine)
    monkeypatch.setattr(veille.time, "sleep", lambda *_: None)

    with pytest.raises(smtplib.SMTPServerDisconnected):
        veille.send_email(CONFIG, "sujet", "<p>corps</p>", "corps")

    assert len(serveurs) == 3, "rien n'est parti : trois essais"


def test_un_refus_apres_data_est_reessaye(monkeypatch):
    serveurs = []

    def usine(*a, **k):
        serveur = Serveur(refus_data=550)
        serveurs.append(serveur)
        return serveur

    monkeypatch.setattr(veille.smtplib, "SMTP_SSL", usine)
    monkeypatch.setattr(veille.time, "sleep", lambda *_: None)

    with pytest.raises(smtplib.SMTPDataError):
        veille.send_email(CONFIG, "sujet", "<p>corps</p>", "corps")

    assert len(serveurs) == 3, "un refus explicite n'a rien livre : on peut reessayer"
