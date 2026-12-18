"""CERT Santé reste catalogué mais est temporairement écarté de la collecte et des alertes."""
import veille


def test_cert_sante_desactive_et_reversible():
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "CERT Santé (FR)")
    assert source["disabled"] is True
    assert source["url"] == "https://esante.gouv.fr/rss-alertes-vulnerabilites.xml"
    assert "CERT Santé (FR)" not in {s["name"] for s in veille.ALERT_SOURCES}
    assert "CERT Santé (FR)" not in {s["name"] for s in veille.sources_alerte()}
    # Les autres collecteurs épinglés et l'Orca ne changent pas.
    assert len([s for s in veille.RSS_SOURCES if not s.get("disabled")]) == 187
