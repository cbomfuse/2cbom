# twocbom — Canonical Cryptography Bill of Materials (2CBOM)

`twocbom` is the reference implementation of the **2CBOM** model (see
`spec/2cbom-standard.tex`) and a **rule-based expert system** that merges the
CBOMs produced by heterogeneous generators — CycloneDX 1.5/1.6/1.7 documents
from CBOMkit, cdxgen, cryptobom-forge, cbomkit-theia, … and pre-standard IBM
`1.4-cbom-1.0` documents — into one canonical, deterministic, conformance-checked
2CBOM document suitable for post-quantum-cryptography (PQC) compliance work.

Pure Python 3.10+, no runtime dependencies (`jsonschema` is optional).

```
pip install -e ".[dev]"
python -m pytest -q                      # 168 tests (six need the orchestrator and are skipped without it)
twocbom merge examples/*.json -o merged.2cbom.json --cyclonedx merged.cdx.json --report report.md --trace trace.json
twocbom merge cboms/*.json -o merged.2cbom.json --benchmark ../orch/results/latest   # use an orchestrator run
twocbom evaluate ../orch/results/latest  # merge every baseline case of a run and score it against the ground truth
twocbom benchmark ../orch/results/latest
twocbom reconcile ../orch/results/latest --tool-a cbomkit --tool-b cdxgen --category "language=Java;assetType=algorithm" --attribute parameterSet
twocbom validate merged.2cbom.json
twocbom explain trace.json 2cbom:alg:x25519+ml-kem-768
twocbom canon "AES/GCM/NoPadding" "SHA256withRSA" "Kyber768" "0x1301"
twocbom inspect examples/ibm-prestandard-cbom14.json
twocbom rules
twocbom schema > twocbom-1.0.schema.json
```

## What problem it solves

CBOM generators disagree on *names* (`AES128-GCM`, `AES/GCM/NoPadding`,
`aes-128-gcm`, `2.16.840.1.101.3.4.1.6`), on *structure* (CycloneDX 1.6
`cryptographic-asset` vs. IBM `crypto-asset`, `evidence.occurrences` vs.
`detectionContext`, kebab-case vs. camelCase enumerations), on *completeness*
(one tool sees the key size, another the mode, a third only "AES"), and on
*assessment* (security levels copied from different tables). A compliance
inventory built on such inputs is neither reproducible nor auditable.

2CBOM fixes this with three ideas, all formalised in the specification:

1. **Canonical identity.** A deterministic naming grammar maps every spelling
   of an algorithm to one identifier (`2cbom:alg:rsa-pkcs1v15-sha2-256`);
   certificates, keys, protocols and software components get content-derived
   identifiers as well. Pre-standard names (Kyber, Dilithium, Falcon, SPHINCS+)
   are mapped to their FIPS names and recorded as aliases.
2. **Strict closure and assessment.** Every certificate links to its signature
   and key algorithms, every key to its algorithm, every protocol to the
   constituents of its cipher suites; every asset receives a determinate
   quantum class, NIST IR 8547 status, CNSA 2.0 and FIPS status and a
   migration priority. *Unknown is never upgraded to safe.*
3. **Order-free merge with provenance.** Inputs are turned into a set of
   provenance-tagged assertions; a monotonic forward-chaining rule engine
   computes the unique fixpoint; attributes are resolved by a total order
   (catalogue > derived > benchmark preference > tool specificity > tool trust > confidence > value).
   The result is byte-identical for any input order (RFC 8785 canonical JSON,
   SHA-256 digest, UUIDv5 serial number) and every conflict is recorded.

## Architecture

```
inputs ──► ingest/            syntactic lifting to a format-agnostic IR
            cyclonedx.py       CycloneDX 1.5 / 1.6 / 1.7
            ibmcbom.py         IBM 1.4-cbom-1.0 (crypto-asset, detectionContext, dependencyType)
        ──► engine/            production system: typed facts, indexed working memory,
                               salience-ordered agenda, refraction, monotonic fixpoint, trace
        ──► rules/             the knowledge-driven rule base (46 rules, 7 phases)
            normalize.py  900  canonical identity candidates
            resolve.py    850  subsumption ("AES" @ line 42 ⊂ "aes-128-gcm" @ line 42); DN-cert ⊂ fingerprint-cert
                          800  materialisation, provenance-tagged attributes, evidence, typed relations
            closure.py    700  cert → signature/key algorithms, key → algorithm (+size refinement),
                               protocol → cipher-suite constituents, hybrid → constituents
            enrich.py     600  knowledge base: security levels, OIDs, standards, FIPS, CNSA 2.0
            settle.py     500  deterministic attribute resolution + conflict records (+ benchmark preferences)
            assess.py     400  quantum class, IR 8547 timeline, migration priority (worst-of aggregation)
            check.py      300  conformance findings C1–C20, P1–P2, I03 (profile-dependent severities)
        ──► merge.py           assembly, canonical serialisation, sealing (digest + serial number)
        ──► export/            CycloneDX 1.6 projection (lossy but conformant), Markdown report
        ──► validate.py        JSON Schema (generated from the closed vocabularies) + semantic checks
knowledge/                     declarative KB: catalogue.json (≈70 families, parameter sets, levels,
                               OIDs), aliases.json (lexicon), tools.json (trust profiles), policies.json
benchmark.py                   orchestrator runs: benchmark tool profiles, reliability priors and a
                               dependency-free port of the orchestrator's reconcile() (scoring models 1.0, 1.1)
evaluate.py                    orchestrator runs: merge each baseline case, score the merge with the
                               orchestrator's evaluator next to the tools and their concatenation
```

The engine is a classic expert-system architecture: facts are immutable
dataclasses in a set-semantics working memory; a rule is a condition generator
plus an action; on each cycle the highest-salience rule with unfired
activations fires all of them. Because actions only add facts, the computation
is a monotone fixpoint whose result does not depend on input order, which is
what makes the merge commutative, associative and idempotent (tested in
`tests/test_merge.py`). Every firing is logged, so `twocbom explain` can answer
*why* an asset was classified the way it was.

## Example

`examples/` contains five synthetic CBOMs of one fictitious payments service
scanned by five tools (CBOMkit, cdxgen, cryptobom-forge, an IBM pre-standard
scanner and a CycloneDX 1.7 container scanner). Merged under the strict profile
they yield 27 canonical assets from 30 raw detections, among them:

| canonical id | merged from | assessment |
|---|---|---|
| `2cbom:alg:aes-128-gcm` | `AES128-GCM` (CBOMkit), `AES-128-GCM` (IBM 1.4), `AES` (forge, subsumed by location) | quantum-safe, cat. 1, not CNSA 2.0 |
| `2cbom:alg:rsa-pkcs1v15-sha2-256` | `SHA256withRSA`, `RSA` (forge), `sha256WithRSAEncryption` (cert), OID `1.2.840.113549.1.1.11` | quantum-vulnerable, deprecated after 2030 |
| `2cbom:alg:ml-dsa-65` | `Dilithium3` | quantum-safe, cat. 3 |
| `2cbom:alg:x25519+ml-kem-768` | `X25519MLKEM768` (+ synthesised constituents) | quantum-safe hybrid |
| `2cbom:cert:fp:sha256:8f43…` | IBM (by DN) + 1.7 scanner (by fingerprint) | quantum-vulnerable (RSA) |
| `2cbom:proto:tls-1.2` | CBOMkit + IBM (suites decomposed to `tdea-cbc`, `sha1`, …) | classically weak (3DES/SHA-1 suite) |
| `2cbom:proto:tls-1.3` | cdxgen + 1.7 scanner (hybrid group + RSA certificate) | quantum-vulnerable (authentication) |

The example is built to exercise the formats and rules; real tool outputs, scored against an exact ground
truth, come from the baseline corpus (see
[Checking a merge against the baseline ground truth](#checking-a-merge-against-the-baseline-ground-truth)).

## Profiles and findings

* **core** — structural validity: identities resolved or flagged, evidence
  present, closed vocabularies, referential integrity, lineage.
* **strict** (PQC compliance) — additionally: no unresolved identities, no
  unknown assessments, parameter sets for all located detections, certificate
  and key closure. A document is conformant when it has no `error` findings.

Finding codes are stable (`2CBOM-C10-PARAMETER-SET-MISSING`, …) and listed in
the specification, Section 7.

## Using benchmark results from the orchestrator

The trust values in `knowledge/tools.json` are hand-set. The CBOMFuse
orchestrator ([cbomfuse/orch](https://github.com/cbomfuse/orch)) measures the
generators instead: it runs the newest (or pinned) releases against the
[cbomfuse/baseline](https://github.com/cbomfuse/baseline) ground truth and writes,
per run, `scorecard.json` (scores, head-to-head tables and the ledger),
`priors.json` (the same without the ledger) and `twocbom/tools.json` (a tool
profile in this repository's schema). Point a merge at the run directory:

```
twocbom merge cboms/*.json -o merged.2cbom.json --report report.md --benchmark ../orch/results/<run-id>
```

(`--tool-profiles FILE` and `--priors FILE` name the two parts explicitly; either
may be used alone.) The benchmark enters the merge in two places.

* **Tool profiles.** The run's `twocbom/tools.json` is laid over the packaged
  profile: each benchmarked tool gets its measured trust (overall score × 100,
  clamped to [20, 95]) and its measured strengths (attributes stated correctly
  ≥ 80 % of the time, in at least five statements and for at least half of the
  items that have them), and the names the tools write into their own CBOMs are
  added to its aliases. Tools the run did not measure (codeql, semgrep, manual,
  …) keep their hand-set entries.
* **Settlement.** When two benchmarked tools assert different values for a
  tool-asserted attribute, `settle.resolve-attribute` asks the run's
  `reconcile()` which tool is more reliable for that attribute in the asset's
  category: the language of its evidence, its asset type, subtype (primitive,
  material type, protocol type) and family. Decided answers form a Copeland
  score that ranks the candidates *before* strength and trust; undecided
  answers (confidence below 0.6) leave strength and trust in charge. This is the
  "reconcile, scalar fallback" rule, which scored best among the rules the
  orchestrator evaluated on conflicts from held-out languages (79 % against 71 %
  for hand-set trust, on a sample of 58 that cannot yet separate the rules
  statistically). Values from the knowledge base
  or derived from the canonical identity still outrank every tool, and tools
  the benchmark did not measure are never compared through it.

`reconcile()` is ported from the orchestrator (`twocbom/benchmark.py`), so 2CBOM
keeps no runtime dependencies; the tests check the port against answers
produced by the orchestrator itself. Files from a scoring model other than 1.0 or 1.1
are refused. Prefer `scorecard.json` (what `--benchmark` picks in a run
directory): `priors.json` has no ledger, so the attribute tier is unavailable
and answers fall back to composite scores.

The merged document records what was used and why:

* `lineage.benchmark` holds the scoring model, the tool profile (run, digest,
  baseline commit, and per tool the trust, strengths and the measured version,
  tag, commit, image digest and self-reported version), the priors (run,
  digest, ledger) and the settlement parameters;
* every conflict the benchmark was consulted for carries a `reconciliation`
  list (tools, attribute, queried and used category, backoff steps, tier,
  decision, confidence, support, measured versions and the evidence trail),
  conflicts it decided have rule `settle.benchmark-preference`, and finding C14
  states the reason;
* finding `2CBOM-I03-UNBENCHMARKED-VERSION` (info) marks a source whose tool
  reports a version other than the one the benchmark measured.

Without a benchmark the output is unchanged. `twocbom benchmark RUN` summarises
a run and `twocbom reconcile RUN --tool-a A --tool-b B [--category …]
[--attribute …]` answers a single query.

Measure-what-you-merge caveats: trust is one number over the whole corpus, so
it is only as meaningful as the corpus is for the tool. cbomkit-theia and
cbom-lens scan files rather than source code, so a source-code baseline
underrates them; export the profile without them
(`orchestrator export twocbom RUN --tool cbomkit --tool cdxgen …`) to keep
their hand-set entries.

### Tool attribution

A source is attributed to the first `metadata.tools` entry that names a known
tool exactly, else to the first one that contains a known alias (the longest
alias wins, so `cbomkit-theia` is not `cbomkit` and `CBOM-Lens` is not the
generic `cbom`). This matters for tools that list a helper library first
(cdxgen lists `dosai` before itself). A CBOM without `metadata.tools` is
attributed to its `metadata.component` only when that name is exactly a known
alias, which is how CBOM-Lens identifies itself.

## Checking a merge against the baseline ground truth

`examples/` exercises the merge rules; it cannot tell whether a merge is right.  The
[cbomfuse/baseline](https://github.com/cbomfuse/baseline) corpus can, because every asset and every
occurrence in its six cases is recorded.  2CBOM does not ship a copy of it (its inputs are tool outputs,
not programs); it takes the corpus, and the tools' outputs on it, from an orchestrator run:

```
pip install -e ../orch/orchestrator          # scoring uses the orchestrator's evaluator; merging does not
twocbom evaluate ../orch/results/latest      # or results/<run-id>
```

For each case of the run, `evaluate` merges the CBOMs of every tool that produced one, projects the merge
onto CycloneDX and scores it against the ground truth that run used: the baseline checkout recorded in its
manifest, or another one with `--baseline PATH`.  Every tool is re-scored the same way, and so is the
*concatenation*, all of a case's tool CBOMs in one document without fusion, so every row comes from one
scorer, one scoring model and one baseline commit.  Paths are made case-relative before merging (tools
prefix mount points and work directories), so that two tools reporting the same line agree.  The table
gives score, recall, precision, completeness, correctness, locality and true and false positives per CBOM
and per case.  `RUN/twocbom/evaluation/` (or `-o DIR`) receives `evaluation.json` (shaped like a
scorecard, so `twocbom reconcile` reads it), `report.md`, and each case's `merged.2cbom.json` with the
scored `merged.cdx.json`.

`--calibration` chooses how conflicts are settled; repeat it to get one row per mode:

* `none` (default): the packaged, hand-set tool profiles;
* `held-out`: tool profiles and priors computed from the run's other cases (for a language case, the
  other languages), so the benchmark never saw the case it settles;
* `in-sample`: the benchmark of the whole run, the merged case included.  This is what
  `twocbom merge --benchmark RUN` does on the corpus, and it overstates what calibration buys.

Read the rows with care.  A tool covers the cases it supports and the merge every case that at least one
tool covers, so `report.md` also compares each tool with the merge on the tool's own cases.  The
orchestrator credits every detection that matches an asset, so duplicates are not false positives, which
flatters the concatenation's precision.  What is scored is the CycloneDX projection, which is what a
consumer of 2CBOM reads.

## Positioning

The ingestion layer is designed to take per-tool outputs as produced by a CBOM
benchmarking harness, so the expert system can be used both to reconcile
production scans and to study generator disagreement on a benchmark corpus.

## Knowledge base caveats

The catalogue encodes NIST SP 800-57, the NIST PQC security categories, FIPS
203/204/205, SP 800-208, CNSA 2.0 and NIST IR 8547 as understood at the
knowledge-base date (`catalogue.json` → `version`). Entries carry a `note`
where a value is a conservative estimate (e.g. RSA-4096 → 128 bits) or where a
standard was not final. Review the catalogue before using the output as a
formal attestation; the whole point of the design is that every such decision
is a data item that can be audited and changed without touching code.

## Layout

```
twocbom/            package            spec/2cbom-standard.tex   formal specification (Overleaf-ready)
tests/              pytest suite       examples/                 five tool outputs of one application
twocbom/schema/     JSON Schema 1.0    pyproject.toml
```

Licence: Apache-2.0.
