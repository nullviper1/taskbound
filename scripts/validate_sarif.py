"""External Draft 4 schema check with a fixed upstream revision."""

import hashlib
import json
import sys
from pathlib import Path

import jsonschema_rs


def validate(schema: Path):
    raw = schema.read_bytes()
    if (
        hashlib.sha256(raw).hexdigest()
        != "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
    ):
        raise ValueError("wrong schema checksum")
    validator = jsonschema_rs.Draft4Validator(json.loads(raw), validate_formats=True)
    report = json.loads(Path("reports/findings.sarif").read_bytes())
    validator.validate(report)
    if validator.is_valid({"runs": []}):
        raise ValueError("negative control failed")
    print("SARIF 2.1.0 verified", len(report["runs"][0]["results"]), "findings")


if __name__ == "__main__":
    validate(Path(sys.argv[1]))
