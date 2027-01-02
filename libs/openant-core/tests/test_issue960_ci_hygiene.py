"""#960: the CI checkouts do not persist credentials and the ruff install is pinned.

Before: all five ``actions/checkout`` steps in ``CI.yaml`` persisted the GITHUB_TOKEN
in the local git config for the rest of the job (``gitleaks.yaml`` already set
``persist-credentials: false``), and the lint job installed ``ruff`` unpinned, so a
new ruff release could change what ``ruff check .`` enforces from one run to the next.
"""
import pathlib
import re

import yaml

_ROOT = pathlib.Path(__file__).resolve().parents[3]
_CI = _ROOT / ".github" / "workflows" / "CI.yaml"


def _steps():
    doc = yaml.safe_load(_CI.read_text(encoding="utf-8"))
    for job in doc["jobs"].values():
        for step in job.get("steps", []):
            yield step


def test_every_checkout_persists_no_credentials():
    assert _CI.name == "CI.yaml"  # the data file this witness reads (load-bearing: the C4 row)
    checkouts = [s for s in _steps() if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert len(checkouts) == 5, len(checkouts)
    assert all((s.get("with") or {}).get("persist-credentials") is False for s in checkouts), checkouts


def test_the_ruff_install_is_pinned_to_an_exact_version():
    installs = [s for s in _steps() if "install" in str(s.get("run", "")) and "ruff" in str(s.get("run", ""))]
    # anchored: the whole run is exactly the pinned install (the r1 nit - a
    # trailing "|| pip install -U ruff" would otherwise pass)
    assert installs and all(re.fullmatch(r"pip install ruff==\d+\.\d+\.\d+", s["run"].strip()) for s in installs), installs
