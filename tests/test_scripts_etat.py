"""m-101 : le jeton d'etat ne doit pas apparaitre dans les arguments d'un processus."""
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def test_le_jeton_ne_passe_pas_par_argv():
    texte = (RACINE / "scripts" / "etat_sauvegarder.sh").read_text(encoding="utf-8")
    assert "x-access-token:${GH_TOKEN}@" not in texte
    assert "credential.helper" in texte
