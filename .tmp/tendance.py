"""Separe le volume de la valeur dans la ligne de tendance."""
from pathlib import Path

VEILLE = Path(r"D:\Security Code GitHub\Sec_Daily_report-\veille.py")
texte = VEILLE.read_text(encoding="utf-8")

# 1. La requete d'utilite, a cote de celle du volume.
avant = '''        top = conn.execute(
            "SELECT source, COUNT(*) AS n FROM articles WHERE vu_le >= ? AND vu_le < ? "
            "GROUP BY source ORDER BY n DESC, source LIMIT 3", (d7, today)).fetchall()
        return {"current": window(d7, today), "previous": window(d14, d7), "top": top,
                "active_days": days}'''
apres = '''        top = conn.execute(
            "SELECT source, COUNT(*) AS n FROM articles WHERE vu_le >= ? AND vu_le < ? "
            "GROUP BY source ORDER BY n DESC, source LIMIT 3", (d7, today)).fetchall()
        # Le volume et la valeur sont deux choses : Sploitus et BSI remplissent le rapport,
        # Zero Day Initiative, GitHub Advisory et le KEV fournissent l'essentiel des rouges.
        # Sans cette seconde requete, la ligne mettait en avant les sources les plus bavardes.
        cruciales = conn.execute(
            "SELECT source, COUNT(*) AS n FROM articles WHERE vu_le >= ? AND vu_le < ? "
            "AND score >= ? GROUP BY source ORDER BY n DESC, source LIMIT 3",
            (d7, today, CRITICAL_THRESHOLD)).fetchall()
        return {"current": window(d7, today), "previous": window(d14, d7), "top": top,
                "cruciales": cruciales, "active_days": days}'''
assert avant in texte, "requete de volume introuvable"
texte = texte.replace(avant, apres, 1)

# 2. La ligne de tendance ne parle plus des sources.
avant2 = '''    top = ", ".join(f"{s} ({n})" for s, n in stats["top"])
    return (f"{current['articles']} items{evolution} · 🔴 {current['critical']} · "
            f"🟠 {current['important']} · {current['cves']} new CVE · "
            f"most active sources: {top}")'''
apres2 = '''    return (f"{current['articles']} items{evolution} · 🔴 {current['critical']} · "
            f"🟠 {current['important']} · {current['cves']} new CVE")


def sources_line(stats: dict) -> str:
    """Qui fournit les alertes, et qui remplit le reste : deux lignes, pas une.

    Une seule ligne « most active sources » designait Sploitus, BSI et The Register, c'est-a-dire
    les plus bavards, en laissant croire que c'etaient les plus utiles. Zero Day Initiative,
    GitHub Advisory et CISA KEV, qui portent la moitie des rouges, n'y apparaissaient jamais.
    """
    cruciales = ", ".join(f"{e(s)} ({n})" for s, n in stats.get("cruciales") or [])
    prolifiques = ", ".join(f"{e(s)} ({n})" for s, n in stats.get("top") or [])
    morceaux = []
    if cruciales:
        morceaux.append(f"Most critical sources: {cruciales}")
    if prolifiques:
        morceaux.append(f"Most prolific: {prolifiques}")
    return " · ".join(morceaux)'''
assert avant2 in texte, "corps de trend_line introuvable"
texte = texte.replace(avant2, apres2, 1)

# 3. Le rendu HTML : une seconde ligne sous la premiere.
avant3 = '''f'<p style="font-size:13px">Previous 7 days: {e(trend_line(stats))}</p>\''''
apres3 = '''f'<p style="font-size:13px">Previous 7 days: {e(trend_line(stats))}</p>'
        f'<p style="font-size:12px;color:#666">{e(sources_line(stats))}</p>\''''
assert avant3 in texte, "rendu HTML introuvable"
texte = texte.replace(avant3, apres3, 1)

# 4. Le rendu texte : deux lignes.
avant4 = '''lines.append("\\n##### TREND (previous 7 days) #####\\n" + trend_line(stats))'''
apres4 = '''lines.append("\\n##### TREND (previous 7 days) #####\\n" + trend_line(stats)
                     + "\\n" + sources_line(stats))'''
assert avant4 in texte, "rendu texte introuvable"
texte = texte.replace(avant4, apres4, 1)

VEILLE.write_text(texte, encoding="utf-8")
print("tendance : volume et valeur separes")
