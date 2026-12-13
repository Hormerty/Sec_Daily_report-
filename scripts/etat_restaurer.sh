#!/usr/bin/env bash
# Restaure seen.json, stats.db et kev_cache.json depuis la branche Â« data Â».
# SÃ©curitÃ© : si la branche existe mais ne peut pas Ãªtre lue, on s'arrÃªte (code 1)
# plutÃ´t que de repartir d'une base vide qui Ã©craserait l'historique Ã  la sauvegarde.
set -euo pipefail
BRANCHE="${ETAT_BRANCHE:-data}"
FICHIERS=(seen.json stats.db kev_cache.json ssvc_cache.json alertes_envoyees.json metasploit_cache.json derniere_veille.json)

set +e
git ls-remote --exit-code --heads origin "$BRANCHE" >/dev/null 2>&1
rc=$?
set -e
case "$rc" in
  0) ;;
  2)
    echo "Branche '$BRANCHE' absente : premier run, on utilise les fichiers du dÃ©pÃ´t s'il y en a."
    exit 0
    ;;
  *)
    echo "::error::Lecture de la branche '$BRANCHE' impossible (git ls-remote, code $rc) : arrÃªt pour ne pas Ã©craser l'Ã©tat."
    exit 1
    ;;
esac

git fetch --quiet --depth=1 origin "$BRANCHE"
for f in "${FICHIERS[@]}"; do
  if git cat-file -e "FETCH_HEAD:$f" 2>/dev/null; then
    git cat-file blob "FETCH_HEAD:$f" > "$f"
    echo "RestaurÃ© : $f"
  fi
done
