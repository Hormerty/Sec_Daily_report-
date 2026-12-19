"""La licence et les notices restent celles annoncees par le depot."""
from __future__ import annotations

from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def test_licence_apache_notice_et_contributions():
    licence = (RACINE / "LICENSE").read_text(encoding="utf-8")
    notice = (RACINE / "NOTICE").read_text(encoding="utf-8")
    contribution = (RACINE / "CONTRIBUTING.md").read_text(encoding="utf-8")
    readme = (RACINE / "README.md").read_text(encoding="utf-8")

    assert "Apache License" in licence and "Version 2.0, January 2004" in licence
    assert "SecDailyBrief watch engine" in notice
    assert "github.com/Hormerty/Sec_Daily_report-" in notice
    assert "Apache License 2.0" in contribution and "Developer Certificate of Origin" in contribution
    assert "Apache License 2.0" in readme and "NOTICE" in readme
