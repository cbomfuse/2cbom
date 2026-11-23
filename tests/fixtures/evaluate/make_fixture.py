"""Regenerate the fixture of ``tests/test_evaluate.py`` from a checkout of github.com/cbomfuse/baseline.

Not run by the test suite::

    python tests/fixtures/evaluate/make_fixture.py /path/to/baseline

``Mini/ground-truth.json`` is the Python case cut down to four algorithms and one key (their occurrences
only, no libraries or decoys), so the orchestrator scores it exactly as it scores the real case.
``Mini/crypto_showcase.py`` is a placeholder with the case's file name: the evaluation derives location
prefixes from the case's files and never reads the program.  The two tool CBOMs are invented:

* ``cryptoscan.cdx.json`` reports case-relative paths: SHA-256 and MD5 at their lines, and AES with no
  parameters at the AES-256-GCM constructor;
* ``cbomkit.cdx.json`` reports paths under a container mount (``/src/``), as the cbomkit-action image
  does: AES-256-GCM with its mode and key size at the same constructor, and HMAC-SHA256.

Merged, the two AES detections are one asset only if ``/src/`` is stripped first.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEEP = ("sha-256", "md5", "aes-256-gcm", "hmac-sha256", "m.gcm-key")


def ground_truth(baseline: Path) -> dict:
    gt = json.loads((baseline / "Python" / "ground-truth.json").read_text(encoding="utf-8"))
    assets = [a for a in gt["assets"] if a["id"] in KEEP]
    occ_ids = {o["id"] for a in assets for o in a["occurrences"]}
    out = {k: gt[k] for k in ("corpus", "language", "file", "generated", "conventions") if k in gt}
    out.update(assets=assets, occurrences=[o for o in gt["occurrences"] if o["id"] in occ_ids],
               libraries=[], nonAssetMentions=[], notes=[f"Cut from Python/ground-truth.json: {', '.join(KEEP)}."])
    return out


def first_line(gt: dict, asset_id: str, role: str) -> int:
    occ = {o["id"]: o for o in gt["occurrences"]}
    asset = next(a for a in gt["assets"] if a["id"] == asset_id)
    return next(occ[o["id"]]["start"]["line"] for o in asset["occurrences"] if occ[o["id"]]["role"] == role)


def algorithm(name: str, path: str, line: int, primitive: str, **props) -> dict:
    return {"type": "cryptographic-asset", "bom-ref": f"{name.lower()}-{line}", "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive, **props}},
            "evidence": {"occurrences": [{"location": path, "line": line}]}}


def cbom(tool: str, version: str, components: list) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": tool, "version": version}]}},
            "components": components}


def main(baseline: Path) -> None:
    gt = ground_truth(baseline)
    (HERE / "Mini").mkdir(exist_ok=True)
    (HERE / "Mini" / "ground-truth.json").write_text(json.dumps(gt, indent=1) + "\n", encoding="utf-8")
    (HERE / "Mini" / "crypto_showcase.py").write_text("# placeholder: only the file name matters\n", encoding="utf-8")
    sha, md5 = first_line(gt, "sha-256", "op:digest"), first_line(gt, "md5", "op:digest")
    aes, hmac = first_line(gt, "aes-256-gcm", "ctor"), first_line(gt, "hmac-sha256", "op:tag")
    scan = cbom("cryptoscan", "1.5.0", [
        algorithm("SHA-256", "crypto_showcase.py", sha, "hash"),
        algorithm("MD5", "crypto_showcase.py", md5, "hash"),
        algorithm("AES", "crypto_showcase.py", aes, "block-cipher"),
    ])
    kit = cbom("CBOMkit", "2.3.0", [
        algorithm("AES256-GCM", "/src/crypto_showcase.py", aes, "ae", mode="gcm", parameterSetIdentifier="256"),
        algorithm("HMAC-SHA256", "/src/crypto_showcase.py", hmac, "mac"),
    ])
    for name, doc in (("cryptoscan.cdx.json", scan), ("cbomkit.cdx.json", kit)):
        (HERE / name).write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
