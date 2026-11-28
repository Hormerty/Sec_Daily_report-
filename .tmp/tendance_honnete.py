"""Une tendance honnete : mediane, amortissement, age affiche, comparaison seulement quand elle existe."""
from pathlib import Path

VEILLE = Path(r"D:\Security Code GitHub\Sec_Daily_report-\veille.py")
texte = VEILLE.read_text(encoding="utf-8")

debut = texte.index("def weekly_stats(")
fin = texte.index("def sources_line(")
ancien = texte[debut:fin]

nouveau = '''SEUIL_COMPARAISON = 21   # jours d'historique necessaires avant d'afficher un ecart
JOURS_AMORCAGE = 3       # jours ignores au demarrage : la base est vide, tout y est « nouveau »


def _mediane(valeurs: list[int]) -> float:
    """Mediane, pas moyenne : un jour a 375 articles ne doit pas piloter la tendance."""
    if not valeurs:
        return 0.0
    triees = sorted(valeurs)
    milieu = len(triees) // 2
    if len(triees) % 2:
        return float(triees[milieu])
    return (triees[milieu - 1] + triees[milieu]) / 2


def weekly_stats(conn: sqlite3.Connection | None, today: str) -> dict | None:
    """L'activite recente, et un ecart avec le mois precedent seulement s'il veut dire quelque chose.

    Trois precisions qui manquaient :

    - la periode d'amorcage est ignoree. La premiere journee d'une veille qui deduplique compte
      chaque article comme nouveau, parce que la base est vide, puis plus jamais : le 23 novembre
      a 375 articles quand les jours suivants en comptent 116 a 290 ;
    - les totaux sont remplaces par des medianes de la serie quotidienne, un pic isole ne
      deplace donc plus le chiffre ;
    - aucun ecart n'est affiche avant SEUIL_COMPARAISON jours d'historique : comparer une semaine
      a une semaine vide n'est pas une tendance.
    """
    if conn is None:
        return None
    try:
        now = datetime.fromisoformat(today).date()
        d7 = (now - timedelta(days=7)).isoformat()
        d21 = (now - timedelta(days=28)).isoformat()

        def window(start: str, end: str) -> dict:
            total, crit, imp = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(criticite='🔴'),0), COALESCE(SUM(criticite='🟠'),0) "
                "FROM articles WHERE vu_le >= ? AND vu_le < ?", (start, end)).fetchone()
            cves = conn.execute(
                "SELECT COUNT(*) FROM cves WHERE vue_le >= ? AND vue_le < ?", (start, end)).fetchone()[0]
            return {"articles": total, "critical": crit, "important": imp, "cves": cves}

        jours = conn.execute(
            "SELECT vu_le, COUNT(*), COALESCE(SUM(criticite='🔴'),0) FROM articles "
            "GROUP BY vu_le ORDER BY vu_le").fetchall()
        if len(jours) < 2:
            return None

        # La serie utile : tout sauf les premiers jours, qui ne mesurent que le remplissage.
        series = [(jour, n, rouges) for jour, n, rouges in jours][JOURS_AMORCAGE:]
        if not series:
            return None

        recents = [(jour, n, r) for jour, n, r in series if jour >= d7]
        anciens = [(jour, n, r) for jour, n, r in series if d21 <= jour < d7]
        if not recents:
            return None

        jours_actifs = len(series)
        comparable = jours_actifs >= SEUIL_COMPARAISON and len(anciens) >= 7

        total_recent = sum(n for _, n, _ in recents)
        rouges_recent = sum(r for _, _, r in recents)
        stats = {
            "current": window(d7, today),
            "jours_actifs": jours_actifs,
            "age_jours": (now - datetime.fromisoformat(str(jours[0][0])[:10]).date()).days,
            "mediane_recente": _mediane([n for _, n, _ in recents]),
            "part_rouges": (rouges_recent / total_recent) if total_recent else 0.0,
            "comparable": comparable,
            "top": conn.execute(
                "SELECT source, COUNT(*) AS n FROM articles WHERE vu_le >= ? AND vu_le < ? "
                "GROUP BY source ORDER BY n DESC, source LIMIT 3", (d7, today)).fetchall(),
            # Le volume et la valeur sont deux choses : Sploitus et BSI remplissent le rapport,
            # Zero Day Initiative, GitHub Advisory et le KEV fournissent l'essentiel des rouges.
            "cruciales": conn.execute(
                "SELECT source, COUNT(*) AS n FROM articles WHERE vu_le >= ? AND vu_le < ? "
                "AND score >= ? GROUP BY source ORDER BY n DESC, source LIMIT 3",
                (d7, today, CRITICAL_THRESHOLD)).fetchall(),
        }
        if comparable:
            total_ancien = sum(n for _, n, _ in anciens)
            rouges_ancien = sum(r for _, _, r in anciens)
            stats["mediane_ancienne"] = _mediane([n for _, n, _ in anciens])
            stats["part_rouges_ancienne"] = (rouges_ancien / total_ancien) if total_ancien else 0.0
        return stats
    except (sqlite3.Error, ValueError) as exc:
        log.warning("Statistics unavailable: %s", exc)
        return None


def trend_line(stats: dict) -> str:
    """Le niveau, et un ecart seulement s'il repose sur assez d'historique."""
    current = stats["current"]
    prefixe = (f"{current['articles']} items · 🔴 {current['critical']} · "
               f"🟠 {current['important']} · {current['cves']} new CVE")

    mediane = stats.get("mediane_recente") or 0
    if not stats.get("comparable"):
        # Un programme jeune doit dire sa jeunesse plutot que d'inventer une tendance.
        return (f"{prefixe} · {mediane:.0f} items/day (median) · "
                f"{stats['jours_actifs']} days of history, no comparison yet")

    evolution = ""
    ancienne = stats.get("mediane_ancienne") or 0
    if ancienne:
        evolution = f" ({(mediane - ancienne) / ancienne * 100:+.0f} % vs previous 3 weeks)"
    part = stats.get("part_rouges") or 0
    part_avant = stats.get("part_rouges_ancienne") or 0
    composition = f" · 🔴 {100 * part:.0f} % of items"
    if ancienne and part_avant:
        composition += f" ({100 * (part - part_avant):+.0f} points)"
    return f"{prefixe} · {mediane:.0f} items/day (median){evolution}{composition}"


'''

texte = texte[:debut] + nouveau + texte[fin:]
VEILLE.write_text(texte, encoding="utf-8")
print("tendance : mediane, amorcage ignore, comparaison conditionnelle")
