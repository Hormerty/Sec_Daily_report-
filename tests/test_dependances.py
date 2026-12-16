"""S-23 : les dependances du CI sont verrouillees, et les workflows le disent.

Le job qui envoie le rapport detient EMAIL_PASSWORD et GITHUB_TOKEN (`contents: write`) et parse
des flux non fiables ; il installait `requirements.txt` sans verrou des transitives ni empreintes.
Les verrous sont generes par pip-compile (`--generate-hashes`) et cites par les quatre workflows.
"""
from __future__ import annotations

import re
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
WORKFLOWS = RACINE / ".github" / "workflows"

#: Le motif d'une exigence epinglee en tete de ligne, comme pip-compile l'ecrit.
EXIGENCE = re.compile(r"^([A-Za-z0-9_.-]+==[^\s\\]+)")
EMPREINTE = re.compile(r"--hash=sha256:([0-9a-f]{64})")


def _exigences(verrou: Path) -> dict[str, list[str]]:
    """Les exigences d'un verrou et leurs empreintes : `nom==version` -> liste."""
    exigences: dict[str, list[str]] = {}
    courant = None
    for ligne in verrou.read_text(encoding="utf-8").splitlines():
        trouve = EXIGENCE.match(ligne)
        if trouve:
            courant = trouve.group(1)
            exigences[courant] = []
        elif courant:
            empreinte = EMPREINTE.search(ligne)
            if empreinte:
                exigences[courant].append(empreinte.group(1))
    return exigences


def test_les_verrous_portent_leurs_empreintes_et_leurs_pins_directs():
    runtime = _exigences(RACINE / "requirements-ci.lock")
    dev = _exigences(RACINE / "requirements-dev.lock")

    for ligne in (RACINE / "requirements.txt").read_text(encoding="utf-8").splitlines():
        ligne = ligne.strip()
        if ligne and not ligne.startswith("#"):
            assert ligne in runtime, f"{ligne} absent de requirements-ci.lock"
    directes_dev = (RACINE / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()
    for ligne in directes_dev:
        ligne = ligne.strip()
        if ligne and not ligne.startswith("#"):
            assert ligne in dev, f"{ligne} absent de requirements-dev.lock"

    # Une exigence sans empreinte rendrait `--require-hashes` inoperant pour elle.
    for nom, empreintes in {**runtime, **dev}.items():
        assert empreintes, f"{nom} sans empreinte"


def test_les_workflows_installent_par_empreintes():
    attendus = {
        "main.yml": "requirements-ci.lock",
        "alerte.yml": "requirements-ci.lock",
        "verifier.yml": "requirements-dev.lock",
        "codeql.yml": "requirements-dev.lock",
    }
    for nom, verrou in attendus.items():
        texte = (WORKFLOWS / nom).read_text(encoding="utf-8")
        assert f"--require-hashes -r {verrou}" in texte, nom
        assert "pip install -r requirements.txt" not in texte, nom
        # C-2 (audit passe 3) : une seule ligne `pip install` sans empreinte suffisait a
        # rouvrir la porte, meme si une autre ligne du meme fichier etait verrouillee.
        for ligne in texte.splitlines():
            if "pip install" in ligne:
                assert "--require-hashes" in ligne, f"{nom} : {ligne.strip()}"


def test_le_job_de_production_n_installe_pas_les_dependances_de_developpement():
    """m-4 (audit passe 3) : pas de requirements-dev dans le job qui envoie le rapport."""
    production = (WORKFLOWS / "main.yml").read_text(encoding="utf-8")
    assert "requirements-dev.lock" not in production
    assert "requirements-ci.lock" in production
    for nom in ("main.yml", "alerte.yml", "verifier.yml", "codeql.yml"):
        texte = (WORKFLOWS / nom).read_text(encoding="utf-8")
        for ligne in texte.splitlines():
            if "pip install" in ligne:
                assert "--only-binary :all:" in ligne, f"{nom} : {ligne.strip()}"


def test_codeql_utilise_le_python_epingle_du_depot():
    """C-2 : le job CodeQL n'utilise plus le Python et le pip implicitement fournis."""
    codeql = (WORKFLOWS / "codeql.yml").read_text(encoding="utf-8")
    assert "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0" in codeql
    assert 'python-version: "3.12"' in codeql
    assert "--upgrade pip" not in codeql


def test_les_commandes_pip_a_deux_points_sont_citees_dans_le_yaml():
    """Une option a deux-points non citee dans un `run:` scalaire casse le workflow."""
    for chemin in sorted(WORKFLOWS.glob("*.yml")):
        for ligne in chemin.read_text(encoding="utf-8").splitlines():
            nue = ligne.strip()
            if nue.startswith("run:") and "pip install" in nue and ":" in nue.split("pip install", 1)[1]:
                assert nue.startswith('run: "') and nue.endswith('"'), f"{chemin.name}: {nue}"
