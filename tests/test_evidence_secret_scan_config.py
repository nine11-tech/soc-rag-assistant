"""Keep two historical evidence digests scoped; all default secret rules remain active."""

import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_secret_scan_exceptions_require_both_exact_evidence_path_and_digest() -> None:
    config = tomllib.loads((ROOT / ".gitleaks.toml").read_text())
    assert config["extend"] == {"useDefault": True}
    assert "allowlists" not in config
    assert len(config["rules"]) == 1
    rule = config["rules"][0]
    assert rule["id"] == "generic-api-key"
    assert set(rule) == {"id", "allowlists"}
    assert len(rule["allowlists"]) == 2
    expected = [
        ("package-checksums.json", "./original/inference-observation.8jIknQhB/token-usage.json"),
        ("source-fingerprints.json", "src/generation/access_claims.py"),
    ]
    for exception, (filename, key) in zip(rule["allowlists"], expected, strict=True):
        path = f"reports/rundll32-generation/run-01/{filename}"
        digest = json.loads((ROOT / path).read_text())[key]
        assert re.fullmatch(r"[0-9a-f]{64}", digest)
        assert exception["condition"] == "AND" and exception["regexTarget"] == "secret"
        assert set(exception) == {"description", "condition", "regexTarget", "paths", "regexes"}
        assert exception["paths"] == ["^" + path.replace(".", "[.]") + "$"]
        assert exception["regexes"] == [f"^{digest}$"]
        assert not re.search(exception["paths"][0], "src/generation/provider.py")
        assert not re.search(exception["regexes"][0], "0" + digest[1:])
        assert not re.search(exception["regexes"][0], "api_key=" + digest)
