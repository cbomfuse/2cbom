"""``twocbom evaluate``: 2CBOM merges scored against the baseline ground truth, next to the tools they merge.

The run in ``tests/fixtures/evaluate`` has one case cut from the baseline's Python ground truth and two
invented tool CBOMs (see ``make_fixture.py``).  Scoring uses the orchestrator, so those tests are skipped
when it is not installed; the rest do not need it.
"""
import json
import shutil
import sys
from pathlib import Path

import pytest

from twocbom.benchmark import load_benchmark
from twocbom.cli import main
from twocbom.evaluate import EvaluationError, case_files, evaluate_run, load_manifest, location_prefixes

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "evaluate"
TOOLS = (("cryptoscan", "1.5.0", "cryptoscan.cdx.json"), ("cbomkit", "2.3.0", "cbomkit.cdx.json"))


def make_run(root: Path) -> Path:
    """An orchestrator run directory over a one-case baseline: two tools with output, one that failed."""
    base = root / "baseline"
    shutil.copytree(FIXTURE / "Mini", base / "Mini")
    run = root / "run"
    runs = []
    for tool, version, src in TOOLS:
        out = run / "raw" / tool / "Mini" / "cbom.json"
        out.parent.mkdir(parents=True)
        shutil.copy(FIXTURE / src, out)
        runs.append({"tool": tool, "toolVersion": version, "case": "Mini", "language": "Python", "status": "ok",
                     "output": f"raw/{tool}/Mini/cbom.json"})
    runs.append({"tool": "cdxgen", "toolVersion": "13.8.0", "case": "Mini", "language": "Python", "status": "failed",
                 "notes": ["crashed"]})
    tools = {t: {"tool": t, "version": v, "spec": {"twocbom": {"aliases": [t]}, "languages": {"Python": "python"}}}
             for t, v in (("cryptoscan", "1.5.0"), ("cbomkit", "2.3.0"), ("cdxgen", "13.8.0"))}
    manifest = {
        "runId": "mini", "startedAt": "2026-11-22T00:00:00Z", "finishedAt": "2026-11-22T00:05:00Z", "config": {},
        "baseline": {"repo": "https://github.com/cbomfuse/baseline.git", "ref": "main", "commit": None,
                     "path": str(base),
                     "cases": [{"id": "Mini", "language": "Python", "dir": str(base / "Mini"),
                                "groundTruth": str(base / "Mini" / "ground-truth.json")}]},
        "tools": tools, "runs": runs,
    }
    (run / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return run


# --------------------------------------------------------------------------- #
# without the orchestrator
# --------------------------------------------------------------------------- #

def test_location_prefixes():
    files = ["main.go", "go.mod", "src/main.ts", "src/main/java/corpus/CryptoShowcase.java", "keys/a.pem"]
    reported = ["main.go",                                   # already case-relative
                "/src/main.go",                              # container mount
                "/app/src/main.ts",                          # mount + the case's own src/: only /app/ goes
                "C:\\work\\cdxgen\\Java\\src\\main\\java\\corpus\\CryptoShowcase.java",
                "/run/work/theia/Artifacts/keys/a.pem",
                "/elsewhere/unrelated.py", ""]
    assert location_prefixes(reported, files) == ["/app/", "/run/work/theia/Artifacts/", "/src/",
                                                  "C:/work/cdxgen/Java/"]
    assert location_prefixes(["main.go", "src/main.ts"], files) == []


def test_case_files_skip_build_and_vcs_directories(tmp_path):
    for rel in ("main.go", "pki/root.pem", ".git/HEAD", "node_modules/x/index.js", "bin/app"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x")
    assert case_files(tmp_path) == ["main.go", "pki/root.pem"]


def test_refuses_what_is_not_a_run(tmp_path, capsys):
    with pytest.raises(EvaluationError, match="no manifest.json"):
        load_manifest(tmp_path)
    assert main(["evaluate", str(tmp_path)]) == 2
    assert "not an orchestrator run directory" in capsys.readouterr().err
    (tmp_path / "manifest.json").write_text("{}")
    with pytest.raises(EvaluationError, match="no baseline.cases"):
        load_manifest(tmp_path)
    with pytest.raises(EvaluationError, match="unknown calibration"):
        evaluate_run(make_run(tmp_path / "r"), calibrations=["sometimes"])


def test_says_how_to_get_the_orchestrator(tmp_path, monkeypatch):
    run = make_run(tmp_path)
    monkeypatch.setitem(sys.modules, "orchestrator", None)   # makes `import orchestrator` fail
    with pytest.raises(EvaluationError, match=r"pip install -e <orch>/orchestrator"):
        evaluate_run(run)


# --------------------------------------------------------------------------- #
# with the orchestrator
# --------------------------------------------------------------------------- #

@pytest.fixture
def orchestrator():
    return pytest.importorskip("orchestrator.evaluate.ledger")


def test_merge_is_scored_next_to_the_tools(tmp_path, orchestrator):
    run = make_run(tmp_path)
    out = tmp_path / "out"
    doc = evaluate_run(run, out_dir=out)
    s = doc["summary"]
    assert s["cdxgen"] is None                       # a failed run is neither scored nor merged
    assert (s["cryptoscan"]["detected"], s["cbomkit"]["detected"]) == (3, 2)
    # together they find four of the five assets; the concatenation counts AES twice, the merge once
    assert s["concatenation"]["detected"] == s["2cbom"]["detected"] == 4
    assert (s["concatenation"]["truePositives"], s["2cbom"]["truePositives"]) == (5, 4)
    assert s["2cbom"]["completeness"] > s["concatenation"]["completeness"]
    assert s["2cbom"]["score"] > max(s[t]["score"] for t in ("concatenation", "cryptoscan", "cbomkit"))
    assert s["2cbom"]["cases"] == ["Mini"] and doc["byCase"]["Mini"]["2cbom"] == {
        k: v for k, v in s["2cbom"].items() if k != "cases"}
    assert doc["sameCases"]["cbomkit"]["2cbom"]["score"] == s["2cbom"]["score"]

    # cbomkit's /src/ prefix is stripped, so both AES detections land on one asset at one location
    case = doc["cases"][0]
    assert case["stripPrefixes"] == ["/src/"]
    assert [i["tool"] for i in case["inputs"]] == ["cryptoscan", "cbomkit"]
    merged = json.loads((out / "Mini" / "merged.2cbom.json").read_text())
    aes = next(a for a in merged["assets"] if a["id"] == "2cbom:alg:aes-256-gcm")
    assert {e["tool"] for e in aes["evidence"]} == {"cryptoscan", "cbomkit"}
    assert {(e["location"], e["line"]) for e in aes["evidence"]} == {("crypto_showcase.py", 168)}
    assert case["merges"]["none"]["assets"] == len(merged["assets"]) == 4
    assert case["merges"]["none"]["files"]["cdx"] == str(out / "Mini" / "merged.cdx.json")

    # evaluation.json has a scorecard's shape: 2CBOM's own reconcile reads it
    written = json.loads((out / "evaluation.json").read_text())
    assert written["summary"] == s and written["scoringModelVersion"] == doc["scoringModelVersion"]
    bench = load_benchmark(out / "evaluation.json")
    assert bench.reliability.knows("2cbom") and bench.reliability.knows("concatenation")
    report = (out / "report.md").read_text()
    assert "# 2CBOM against the baseline ground truth" in report
    assert "| cbomkit | Mini | 0.680 | 0.802 | 0.837 |" in report


def test_merges_are_reproducible(tmp_path, orchestrator):
    run = make_run(tmp_path)
    evaluate_run(run, out_dir=tmp_path / "a")
    evaluate_run(run, out_dir=tmp_path / "b")
    for name in ("Mini/merged.2cbom.json", "Mini/merged.cdx.json", "report.md"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes(), name


def test_held_out_calibration_learns_only_from_other_cases(tmp_path, orchestrator):
    run = make_run(tmp_path)
    out = tmp_path / "out"
    doc = evaluate_run(run, out_dir=out, calibrations=["none", "held-out"])
    assert {"2cbom", "2cbom+held-out"} <= set(doc["summary"])
    assert doc["cases"][0]["merges"]["held-out"]["benchmark"] == "mini without Mini"
    lineage = json.loads((out / "Mini" / "merged-held-out.2cbom.json").read_text())["lineage"]["benchmark"]
    assert lineage["priors"]["run"] == "mini without Mini"
    # the run has no other case, so there is nothing to learn: every tool gets the default trust
    assert {t["trust"] for t in lineage["toolProfiles"]["tools"].values()} == {50}
    assert "benchmark" not in json.loads((out / "Mini" / "merged.2cbom.json").read_text())["lineage"]


def test_case_selection_and_a_moved_baseline(tmp_path, orchestrator):
    run = make_run(tmp_path)
    with pytest.raises(EvaluationError, match="case\\(s\\) Nope not in run mini; it has Mini"):
        evaluate_run(run, cases=["Nope"])
    moved = tmp_path / "elsewhere"
    shutil.move(str(tmp_path / "baseline"), str(moved))
    with pytest.raises(EvaluationError, match="no ground truth found for any case"):
        evaluate_run(run)
    doc = evaluate_run(run, baseline=moved, cases=["Mini"])
    assert doc["baseline"]["path"] == str(moved) and doc["summary"]["2cbom"]["detected"] == 4


def test_cli_writes_next_to_the_run_by_default(tmp_path, orchestrator, capsys):
    run = make_run(tmp_path)
    assert main(["evaluate", str(run), "--calibration", "none", "--calibration", "in-sample"]) == 0
    text = capsys.readouterr().out
    assert "run mini: 1 case(s)" in text and "2cbom+in-sample" in text and "concatenation" in text
    assert (run / "twocbom" / "evaluation" / "evaluation.json").is_file()
    assert (run / "twocbom" / "evaluation" / "Mini" / "merged-in-sample.cdx.json").is_file()
