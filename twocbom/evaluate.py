"""Score 2CBOM merges against the ``cbomfuse/baseline`` ground truth, next to the generators they merge.

The orchestrator (``cbomfuse/orch``) runs CBOM generators on every case of the baseline corpus and keeps
each output under ``<run>/raw/<tool>/<case>/``.  :func:`evaluate_run` merges, case by case, the CBOMs of
every tool that produced one, projects the merge onto CycloneDX (what a consumer of 2CBOM reads) and
scores it with the orchestrator's own evaluator against the ground truth that run used.  Every tool and
the plain concatenation of the same CBOMs are re-scored the same way, so all rows of the result come
from one scorer, one scoring model and one baseline commit.

* **Ground truth.**  By default the baseline checkout the run recorded, case by case
  (``manifest.json`` -> ``baseline.cases[].groundTruth``); ``baseline=`` points at another checkout.
* **Locations.**  Tools prefix paths with their mount points or work directories.  Prefixes that turn
  reported paths into case-relative ones (``/src/main.go`` -> ``main.go``) are derived from the case's
  files and stripped, so that two tools reporting the same line agree inside the merge.
* **Calibration.**  ``none`` merges with the packaged tool profiles.  ``held-out`` settles conflicts
  with a benchmark built from the run's other cases (for a language case: the other languages), the
  fair test of calibrated fusion.  ``in-sample`` uses every case, the one being merged included.

Scoring needs the orchestrator package (``pip install -e <orch>/orchestrator``); merging does not.  The
result (``evaluation.json``) has the shape of an orchestrator scorecard with ledger, so ``twocbom
reconcile`` and ``orchestrator.reconcile.Scorecard`` read it as well.
"""
from __future__ import annotations

import dataclasses
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Iterable, Optional, Union

from . import __version__
from .benchmark import Benchmark, Reliability
from .export import to_cyclonedx
from .merge import MergeOptions, merge_files

CALIBRATIONS = ("none", "held-out", "in-sample")
FUSION_IDS = {"none": "2cbom", "held-out": "2cbom+held-out", "in-sample": "2cbom+in-sample"}
FILE_STEMS = {"none": "merged", "held-out": "merged-held-out", "in-sample": "merged-in-sample"}
CONCATENATION = "concatenation"
SUMMARY_KEYS = ("support", "detected", "recall", "precision", "completeness", "correctness", "locality", "score",
                "truePositives", "falsePositives", "lexicalFalsePositives")
# outputs a run record may have that are worth merging (failed runs can leave partial output)
_USABLE = ("ok", "empty")
_SKIP_DIRS = {".git", "node_modules", "target", "bin", "obj", "__pycache__"}


class EvaluationError(RuntimeError):
    """The run cannot be evaluated (no orchestrator installed, not a run directory, no ground truth...)."""


def _orchestrator() -> SimpleNamespace:
    """The parts of the orchestrator the evaluation uses, or a clear error when it is not installed."""
    try:
        import orchestrator
        from orchestrator.baseline import GroundTruth
        from orchestrator.config import Config
        from orchestrator.evaluate.ledger import evaluate_case
        from orchestrator.evaluate.scoring import aggregate, strengths
        from orchestrator.export.twocbom import build_tools_json
        from orchestrator.normalize import NormalizedCBOM, ToolMetadata, read_cbom, read_cbom_file
        from orchestrator.reconcile import Scorecard
    except ImportError as exc:
        raise EvaluationError(
            "twocbom evaluate scores with the orchestrator's evaluator, which is not installed "
            f"({exc}); install it from a checkout of github.com/cbomfuse/orch: "
            "pip install -e <orch>/orchestrator") from exc
    defaults = Config.defaults()
    return SimpleNamespace(
        version=orchestrator.__version__, scoring_model=orchestrator.SCORING_MODEL_VERSION,
        schema_version=orchestrator.SCORECARD_SCHEMA_VERSION, GroundTruth=GroundTruth,
        evaluate_case=evaluate_case, aggregate=aggregate, strengths=strengths, build_tools_json=build_tools_json,
        NormalizedCBOM=NormalizedCBOM, ToolMetadata=ToolMetadata, read_cbom=read_cbom,
        read_cbom_file=read_cbom_file, Scorecard=Scorecard,
        default_scoring=defaults.get("scoring") or {}, default_export=defaults.get("export", "twocbom") or {})


# --------------------------------------------------------------------------- #
# run directory
# --------------------------------------------------------------------------- #

def load_manifest(run_dir: Union[str, Path]) -> dict:
    path = Path(run_dir) / "manifest.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise EvaluationError(f"{run_dir}: no manifest.json; not an orchestrator run directory") from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvaluationError(f"{path}: cannot read ({exc})") from exc
    if not isinstance(doc, dict) or not isinstance((doc.get("baseline") or {}).get("cases"), list):
        raise EvaluationError(f"{path}: not an orchestrator run manifest (no baseline.cases)")
    return doc


def case_files(case_dir: Path) -> list:
    """The case's files as case-relative POSIX paths (build and VCS directories left out)."""
    out = []
    for root, dirs, files in os.walk(case_dir):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        rel = Path(root).relative_to(case_dir)
        out += [(rel / f).as_posix() for f in files]
    return sorted(out)


def location_prefixes(reported: Iterable[str], files: Iterable[str]) -> list:
    """Prefixes that turn tool-reported paths into case-relative ones: ``/app/src/main.ts`` with the case
    file ``src/main.ts`` gives ``/app/``.  The longest matching case file wins, so a prefix never eats
    part of the case's own directory structure."""
    rel = sorted({f.replace("\\", "/") for f in files}, key=lambda f: (-len(f), f))
    exact = set(rel)
    prefixes = set()
    for path in reported:
        p = str(path).strip().replace("\\", "/")
        if not p or p in exact:
            continue
        for f in rel:
            if p.endswith("/" + f):
                prefixes.add(p[: len(p) - len(f)])
                break
    return sorted(prefixes)


def _git_head(path: Path) -> tuple:
    def git(*args: str) -> Optional[str]:
        try:
            res = subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
        return (res.stdout.strip() or None) if res.returncode == 0 else None
    return git("rev-parse", "HEAD"), git("describe", "--always", "--dirty")


# --------------------------------------------------------------------------- #
# calibration
# --------------------------------------------------------------------------- #

def _manifest_tools(manifest: dict) -> dict:
    """Tool records as the orchestrator's scorecard holds them (spec folded into ``twocbom``)."""
    tools = {}
    for tid, t in (manifest.get("tools") or {}).items():
        t = dict(t)
        spec = t.pop("spec", None) or {}
        t["twocbom"] = spec.get("twocbom") or {}
        t["languages"] = sorted((spec.get("languages") or {}).keys())
        tools[tid] = t
    return tools


def benchmark_from_rows(orch: SimpleNamespace, manifest: dict, rows: list, scoring: dict,
                        exclude_case: Optional[str] = None) -> Benchmark:
    """A 2CBOM benchmark (tool profiles and priors) computed from the tools' ledger rows, without the rows
    of ``exclude_case`` -- the same numbers ``orchestrator run`` would export for a run without that case."""
    run_id = str(manifest.get("runId") or "run") + (f" without {exclude_case}" if exclude_case else "")
    tools = _manifest_tools(manifest)
    doc = {
        "schemaVersion": orch.schema_version, "scoringModelVersion": orch.scoring_model,
        "orchestrator": {"version": orch.version},
        "run": {"id": run_id, "startedAt": manifest.get("startedAt"), "finishedAt": manifest.get("finishedAt"),
                "config": {"scoring": scoring}},
        "baseline": {k: v for k, v in (manifest.get("baseline") or {}).items() if k != "cases"},
        "tools": tools, "scores": {},
        "ledger": [r for r in rows if r.get("tool") in tools and r.get("case") != exclude_case],
    }
    coverage: dict = {}
    for rec in manifest.get("runs") or []:
        if rec.get("case") != exclude_case:
            coverage.setdefault(rec.get("tool"), {})[rec.get("language") or rec.get("case")] = rec.get("status")
    sc = orch.Scorecard(doc)
    for tid in tools:
        overall = sc.overall(tid) or {}
        doc["scores"][tid] = {"overall": overall, "coverage": coverage.get(tid, {}),
                              "strengths": orch.strengths(overall, float(scoring.get("strength_threshold", 0.8)),
                                                          int(scoring.get("strength_min_support", 5)))}
    export = {**orch.default_export, **(((manifest.get("config") or {}).get("export") or {}).get("twocbom") or {})}
    export = {k: v for k, v in export.items()
              if k in ("trust_floor", "trust_ceiling", "default_trust", "include_tools")}
    return Benchmark(orch.build_tools_json(doc, **export), Reliability(doc))


# --------------------------------------------------------------------------- #
# evaluation
# --------------------------------------------------------------------------- #

def _rows(ev) -> list:
    return list(ev.rows) + list(ev.fp_rows)


def _metrics(agg: Optional[dict]) -> Optional[dict]:
    if not agg or not agg.get("support"):
        return None
    return {k: agg.get(k) for k in SUMMARY_KEYS}


def evaluate_run(run_dir: Union[str, Path], *, out_dir: Union[str, Path, None] = None,
                 baseline: Union[str, Path, None] = None, cases: Optional[Iterable[str]] = None,
                 profile: str = "strict", calibrations: Iterable[str] = ("none",)) -> dict:
    """Merge each case of an orchestrator run and score the merges, the concatenation and every tool.

    Returns the evaluation document; with ``out_dir`` it is also written there (``evaluation.json``,
    ``report.md``) together with each merge (``<case>/merged.2cbom.json`` and the scored projection
    ``<case>/merged.cdx.json``; ``merged-held-out.*`` and ``merged-in-sample.*`` for calibrated merges).
    """
    calibrations = list(dict.fromkeys(calibrations or ("none",)))
    for mode in calibrations:
        if mode not in CALIBRATIONS:
            raise EvaluationError(f"unknown calibration {mode!r}; one of {', '.join(CALIBRATIONS)}")
    run_dir = Path(run_dir)
    manifest = load_manifest(run_dir)
    orch = _orchestrator()
    scoring = {**orch.default_scoring, **((manifest.get("config") or {}).get("scoring") or {})}
    tolerance = int(scoring.get("line_tolerance", 1))
    failed_zero = bool(scoring.get("treat_failed_as_zero", False))
    base_info = manifest.get("baseline") or {}
    base_path = Path(baseline) if baseline else Path(base_info.get("path") or ".")
    all_cases = [c for c in base_info["cases"] if isinstance(c, dict) and c.get("id")]
    wanted = list(dict.fromkeys(cases or ()))
    unknown = [c for c in wanted if c not in {x["id"] for x in all_cases}]
    if unknown:
        raise EvaluationError(f"case(s) {', '.join(unknown)} not in run {manifest.get('runId')}; it has "
                              f"{', '.join(c['id'] for c in all_cases)}")
    out = Path(out_dir) if out_dir else None
    warnings: list = []

    # 1. ground truth, and every tool re-scored on every case (calibration needs the other cases too)
    gts: dict = {}
    case_dirs: dict = {}
    inputs: dict = {}
    tool_rows: list = []
    for c in all_cases:
        cid = c["id"]
        gt_path = base_path / cid / Path(c.get("groundTruth") or "ground-truth.json").name if baseline \
            else Path(c.get("groundTruth") or base_path / cid / "ground-truth.json")
        if not gt_path.is_file():
            warnings.append(f"{cid}: no ground truth at {gt_path}; case skipped")
            continue
        gts[cid] = orch.GroundTruth.load(gt_path, cid)
        case_dirs[cid] = base_path / cid if baseline else Path(c.get("dir") or gt_path.parent)
        inputs[cid] = []
        for rec in manifest.get("runs") or []:
            if rec.get("case") != cid:
                continue
            status = rec.get("status", "failed")
            path = run_dir / rec["output"] if rec.get("output") else None
            cbom = None
            if path is not None and path.is_file() and status in ("ok", "empty", "failed", "timeout"):
                try:
                    cbom = orch.read_cbom_file(path)
                except Exception as exc:  # noqa: BLE001 -- unreadable output: a failed run, as in the orchestrator
                    warnings.append(f"{rec.get('tool')}/{cid}: cannot read {path}: {exc}")
                    status = "failed"
            ev = orch.evaluate_case(gts[cid], cbom, rec["tool"], rec.get("toolVersion"), status=status,
                                    tolerance=tolerance, treat_failed_as_zero=failed_zero)
            tool_rows += _rows(ev)
            if cbom is not None and status in _USABLE:
                inputs[cid].append(SimpleNamespace(tool=rec["tool"], version=rec.get("toolVersion"), path=path,
                                                   cbom=cbom))
    if not gts:
        raise EvaluationError("no ground truth found for any case: " + "; ".join(warnings))
    selected = [c for c in all_cases if c["id"] in gts and (not wanted or c["id"] in wanted)]
    sel_ids = {c["id"] for c in selected}
    ledger = [r for r in tool_rows if r.get("case") in sel_ids]

    # 2. per case: the concatenation and the merges
    in_sample = benchmark_from_rows(orch, manifest, tool_rows, scoring) if "in-sample" in calibrations else None
    case_info: list = []
    for c in selected:
        cid, gt = c["id"], gts[c["id"]]
        srcs = inputs[cid]
        info: dict = {"id": cid, "language": gt.language,
                      "inputs": [{"tool": s.tool, "version": s.version, "path": str(s.path),
                                  "detections": len(s.cbom.detections)} for s in srcs]}
        case_info.append(info)
        if not srcs:
            info["note"] = "no tool produced a CBOM for this case; nothing to merge"
            continue
        dets = [dataclasses.replace(d, ref=f"{s.tool}:{d.ref}") for s in srcs for d in s.cbom.detections]
        concat = orch.NormalizedCBOM(path=f"{cid}/concatenation", format="cyclonedx",
                                     metadata=orch.ToolMetadata(tool_name=CONCATENATION), detections=dets)
        ledger += _rows(orch.evaluate_case(gt, concat, CONCATENATION, None, status="ok" if dets else "empty",
                                           tolerance=tolerance))
        reported = {o.file for s in srcs for d in s.cbom.detections for o in d.occurrences if o.file}
        files = case_files(case_dirs[cid]) if case_dirs[cid].is_dir() else sorted(
            {o.file for o in gt.occurrences.values() if o.file})
        prefixes = location_prefixes(reported, files)
        info["stripPrefixes"] = prefixes
        info["merges"] = {}
        for mode in calibrations:
            bench = None
            if mode == "held-out":
                bench = benchmark_from_rows(orch, manifest, tool_rows, scoring, exclude_case=cid)
            elif mode == "in-sample":
                bench = in_sample
            paths = [str(s.path) for s in srcs]
            result = merge_files(paths, MergeOptions(
                profile=profile, strip_prefixes=tuple(prefixes), tool_overrides={str(s.path): s.tool for s in srcs},
                trace=False, timestamp=manifest.get("finishedAt"), benchmark=bench))
            doc = result.document
            projection = to_cyclonedx(doc)
            label = f"{cid}/{FILE_STEMS[mode]}.cdx.json"
            files_out = {}
            if out is not None:
                (out / cid).mkdir(parents=True, exist_ok=True)
                for key, body in (("2cbom", doc), ("cdx", projection)):
                    target = out / cid / f"{FILE_STEMS[mode]}.{key}.json"
                    target.write_text(json.dumps(body, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                                      encoding="utf-8")
                    files_out[key] = str(target)
            merged = orch.read_cbom(projection, files_out.get("cdx", label))
            ledger += _rows(orch.evaluate_case(gt, merged, FUSION_IDS[mode], __version__,
                                               status="ok" if merged.detections else "empty", tolerance=tolerance))
            conf = doc.get("conformance") or {}
            conflicts = (doc.get("lineage") or {}).get("conflicts") or []
            info["merges"][mode] = {
                "id": FUSION_IDS[mode], "assets": len(doc.get("assets") or []),
                "components": len(doc.get("components") or []), "relations": len(doc.get("relations") or []),
                "detections": len(merged.detections), "conformant": conf.get("conformant"),
                "errors": conf.get("errors"), "warnings": conf.get("warnings"),
                "unresolved": sum(1 for a in doc.get("assets") or [] if a.get("unresolved")),
                "conflicts": len(conflicts),
                "benchmarkDecided": sum(1 for x in conflicts if x.get("rule") == "settle.benchmark-preference"),
                "digest": (doc.get("integrity") or {}).get("digest"), "files": files_out,
            }
            if bench is not None:
                info["merges"][mode]["benchmark"] = (bench.reliability.doc.get("run") or {}).get("id")

    # 3. aggregation with the orchestrator's own code
    cbom_ids = sorted({r["tool"] for r in tool_rows}) + [CONCATENATION] + [FUSION_IDS[m] for m in calibrations]
    sc = orch.Scorecard({"ledger": ledger, "run": {"config": {"scoring": scoring}}})
    weights = sc.weights
    summary, by_case = {}, {}
    for cid in [c["id"] for c in selected]:
        by_case[cid] = {t: _metrics(sc.category_score(t, {"case": cid})) for t in cbom_ids}
    for t in cbom_ids:
        m = _metrics(sc.overall(t))
        if m is not None:
            m["cases"] = sorted(cid for cid, row in by_case.items() if row.get(t))
        summary[t] = m
    # each fused row on exactly the cases a tool covers: the fair comparison with that tool
    same_cases: dict = {}
    for t in sorted({r["tool"] for r in tool_rows}):
        covered = set((summary.get(t) or {}).get("cases") or [])
        if not covered:
            continue
        same_cases[t] = {}
        for other in [CONCATENATION] + [FUSION_IDS[m] for m in calibrations]:
            gt_rows = [r for r in sc.gt_rows(other) if r.get("case") in covered]
            fp_rows = [r for r in sc.fp_rows(other) if r.get("case") in covered]
            same_cases[t][other] = _metrics(orch.aggregate(gt_rows, fp_rows, weights))

    commit, describe = _git_head(base_path)
    if base_info.get("commit") and commit and commit != base_info.get("commit"):
        warnings.append(f"the baseline checkout is at {commit[:12]}, the run was made on "
                        f"{str(base_info['commit'])[:12]}; the tools' outputs are scored against a different commit")
    tools_doc = _manifest_tools(manifest)
    tools_doc[CONCATENATION] = {"name": "concatenation of the tools' CBOMs (no fusion)", "kind": "baseline"}
    for mode in calibrations:
        tools_doc[FUSION_IDS[mode]] = {"name": "2CBOM merge", "version": __version__, "kind": "fusion",
                                       "profile": profile, "calibration": mode}
    doc = {
        "schemaVersion": orch.schema_version, "scoringModelVersion": orch.scoring_model,
        "orchestrator": {"version": orch.version},
        "twocbom": {"version": __version__, "profile": profile, "calibrations": calibrations},
        "run": {"id": manifest.get("runId"), "dir": str(run_dir), "startedAt": manifest.get("startedAt"),
                "finishedAt": manifest.get("finishedAt"), "config": {"scoring": scoring}},
        "baseline": {**{k: v for k, v in base_info.items() if k != "cases"}, "path": str(base_path),
                     "evaluatedCommit": commit, "evaluatedDescribe": describe},
        "cases": case_info, "tools": tools_doc, "summary": summary, "byCase": by_case, "sameCases": same_cases,
        "warnings": warnings, "ledger": ledger,
    }
    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "evaluation.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
                                             encoding="utf-8")
        (out / "report.md").write_text(to_markdown(doc), encoding="utf-8")
    return doc


# --------------------------------------------------------------------------- #
# presentation
# --------------------------------------------------------------------------- #

def _pct(v: Optional[float]) -> str:
    return "–" if v is None else f"{100 * v:.0f}%"


def _score(v: Optional[float]) -> str:
    return "–" if v is None else f"{v:.3f}"


def _order(doc: dict) -> list:
    """Fused rows first, then the concatenation, then the tools."""
    fused = [FUSION_IDS[m] for m in (doc.get("twocbom") or {}).get("calibrations") or []]
    tools = sorted(t for t in doc.get("summary") or {} if t not in fused and t != CONCATENATION)
    return fused + [CONCATENATION] + tools


def summary_text(doc: dict) -> str:
    base = doc.get("baseline") or {}
    commit = str(base.get("evaluatedCommit") or base.get("commit") or "?")[:12]
    lines = [f"run {doc['run'].get('id')}: {len(doc.get('cases') or [])} case(s), ground truth {base.get('path')} "
             f"@ {commit}, scored by orchestrator {doc['orchestrator']['version']} (scoring model "
             f"{doc.get('scoringModelVersion')})", ""]
    lines.append(f"{'cbom':18} {'cases':>5} {'score':>6} {'recall':>7} {'prec':>6} {'compl':>6} {'corr':>6} {'loc':>6}"
                 f" {'TP':>5} {'FP':>4}")
    for t in _order(doc):
        s = (doc.get("summary") or {}).get(t)
        if not s:
            continue
        lines.append(f"{t:18} {len(s.get('cases') or []):>5} {_score(s.get('score')):>6} {_pct(s.get('recall')):>7} "
                     f"{_pct(s.get('precision')):>6} {_pct(s.get('completeness')):>6} {_pct(s.get('correctness')):>6} "
                     f"{_pct(s.get('locality')):>6} {s.get('truePositives'):>5} {s.get('falsePositives'):>4}")
    cols = [t for t in _order(doc) if (doc.get("summary") or {}).get(t)]
    width = max([len(t) for t in cols] + [6])
    lines += ["", "score by case".ljust(14) + " ".join(t.rjust(width) for t in cols)]
    for cid, row in (doc.get("byCase") or {}).items():
        lines.append(cid.ljust(14) + " ".join(_score((row.get(t) or {}).get("score")).rjust(width) for t in cols))
    for w in doc.get("warnings") or []:
        lines.append(f"warning: {w}")
    return "\n".join(lines)


def to_markdown(doc: dict) -> str:
    base = doc.get("baseline") or {}
    tw = doc.get("twocbom") or {}
    run = doc.get("run") or {}
    commit = base.get("evaluatedCommit") or base.get("commit")
    lines = [
        "# 2CBOM against the baseline ground truth", "",
        f"Orchestrator run `{run.get('id')}` ({run.get('dir')}); ground truth `{base.get('repo')}` at "
        f"`{str(commit or '?')[:12]}` ({base.get('path')}); scored by orchestrator {doc['orchestrator']['version']}, "
        f"scoring model {doc.get('scoringModelVersion')}; twocbom {tw.get('version')}, profile `{tw.get('profile')}`, "
        f"calibration {', '.join(tw.get('calibrations') or [])}.", "",
        "Every row is scored by the same evaluator on the same cases of the corpus: the tools from their raw "
        "outputs in the run, `concatenation` from all of a case's tool CBOMs put together without fusion, and "
        "the 2CBOM rows from the CycloneDX projection of the case's merge.  A row covers the cases it has output "
        "for, so compare a tool with the merge in the third table, on the tool's own cases.", "",
        "## Overall", "",
        "| CBOM | cases | score | recall | precision | completeness | correctness | locality | TP | FP |",
        "|---|---|--:|--:|--:|--:|--:|--:|--:|--:|",
    ]
    for t in _order(doc):
        s = (doc.get("summary") or {}).get(t)
        if s:
            lines.append(f"| {t} | {len(s.get('cases') or [])} | {_score(s.get('score'))} | {_pct(s.get('recall'))} | "
                         f"{_pct(s.get('precision'))} | {_pct(s.get('completeness'))} | {_pct(s.get('correctness'))} | "
                         f"{_pct(s.get('locality'))} | {s.get('truePositives')} | {s.get('falsePositives')} |")
    cols = [t for t in _order(doc) if (doc.get("summary") or {}).get(t)]
    lines += ["", "## Score by case (recall / precision)", "",
              "| case | " + " | ".join(cols) + " |", "|---|" + "--:|" * len(cols)]
    for cid, row in (doc.get("byCase") or {}).items():
        cells = []
        for t in cols:
            m = row.get(t)
            cells.append(f"{_score(m.get('score'))} ({_pct(m.get('recall'))} / {_pct(m.get('precision'))})"
                         if m else "–")
        lines.append(f"| {cid} | " + " | ".join(cells) + " |")
    fused_cols = [CONCATENATION] + [FUSION_IDS[m] for m in tw.get("calibrations") or []]
    lines += ["", "## Each tool against the merge on the tool's own cases", "",
              "| tool | cases | tool score | " + " | ".join(fused_cols) + " |",
              "|---|---|--:|" + "--:|" * len(fused_cols)]
    for t, row in sorted((doc.get("sameCases") or {}).items()):
        s = (doc.get("summary") or {}).get(t) or {}
        lines.append(f"| {t} | {', '.join(s.get('cases') or [])} | {_score(s.get('score'))} | "
                     + " | ".join(_score((row.get(o) or {}).get("score")) for o in fused_cols) + " |")
    lines += ["", "## Merges", "", "| case | merged | assets | detections | unresolved | conflicts | conformant |",
              "|---|---|--:|--:|--:|--:|---|"]
    for c in doc.get("cases") or []:
        tools = ", ".join(i["tool"] for i in c.get("inputs") or []) or "–"
        for mode, m in (c.get("merges") or {}).items():
            lines.append(f"| {c['id']} | {tools} ({m['id']}) | {m['assets']} | {m['detections']} | {m['unresolved']} | "
                         f"{m['conflicts']}" + (f", {m['benchmarkDecided']} by the benchmark" if mode != "none" else "")
                         + f" | {'yes' if m.get('conformant') else 'no'} |")
        if c.get("note"):
            lines.append(f"| {c['id']} | – | – | – | – | – | {c['note']} |")
    lines += ["", "## Notes", "",
              "- The orchestrator credits every detection that matches an asset, so a duplicate is not a false "
              "positive; this flatters the concatenation's precision compared with a one-to-one protocol.",
              "- `held-out` calibration settles a case's conflicts with tool profiles and priors computed from the "
              "run's other cases; `in-sample` uses every case, the merged one included, and overstates what "
              "calibration buys."]
    for w in doc.get("warnings") or []:
        lines.append(f"- Warning: {w}")
    return "\n".join(lines) + "\n"
