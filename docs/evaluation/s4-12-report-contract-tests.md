# S4-12 incident report contract tests

Related to [#39](https://github.com/nine11-tech/soc-rag-assistant/issues/39).

Status: implemented and passing focused tests; scope acceptance remains pending.
Keep the PR in Draft and issue #39 open until the owner's changes-requested
review is revisited and the validation scope is accepted.

## Components and scope

The branch starts at `origin/dev`, commit
`4cc8d9f562cf84a88b3936eac7dfd13847e6f775`.
Both dependencies are available there:

- S4-03, issue #30, merged PR #107: `generation.report.generate_report`.
- S4-04, issue #31, merged PR #108: `guardrails.mitre_ids.TechniqueValidator`.

`tests/contracts/test_incident_report.py` exercises the real local provider's
JSON parsing and schema checks, the real generator, and the real corpus loader
and lookup together. Only the HTTP completion transport is replaced with
`httpx.MockTransport`; it returns a fixed synthetic completion. The tests never
contact a runtime, download a model, or require credentials or paid services.
An autouse guard fails any attempted use of the real HTTP transport.

The corpus loader verifies a temporary copy of the existing
`tests/fixtures/synthetic_attack_stix.json`, using a manifest with its actual
size and SHA-256. This exercises S4-04 rather than substituting a fake registry.
It establishes behavior on that synthetic corpus, not coverage of every entry
in the production ATT&CK export. Synthetic names are intentionally used.

Existing `tests/generation/test_report_prompts.py` tests the S4-02 schema and
prompt independently. `tests/generation/test_report.py` already replays the
preserved S4-02 evaluation artifacts with a fake provider and fake corpus.
The new suite adds the provider/generator/corpus composition and public-report
required-field matrix; it neither duplicates those saved-output replays nor
changes any S4-02 artifact or production rule.

## Covered cases and rejection boundaries

| Cases | Expected boundary/result |
| --- | --- |
| Supported report and model-generated abstention | Accepted; generated JSON and public `IncidentReport` validate, citations resolve, metadata and approval are preserved |
| Missing generated fields, including nested citation/hypothesis/recommendation fields | JSON Schema and Pydantic reject; provider returns `invalid_output` |
| Missing public report fields and pipeline metadata | Public JSON Schema and Pydantic reject |
| Wrong object/list/scalar types, invalid enum values, non-boolean approval flags, malformed MITRE IDs | Provider returns `invalid_output` |
| Extra generated fields in every object, including bilingual text and model-supplied server metadata | Strict generation contract rejects; provider returns `invalid_output` |
| Missing or non-string FR/EN text in every bilingual field | Provider returns `invalid_output` |
| Blank FR/EN text in every bilingual field | Structurally valid, but generator returns `invalid_model_output` |
| Hypotheses with abstention, supported report with a reason, empty non-abstained report, missing reason, abstention with sources | Structurally valid, but generator returns `inconsistent_report` |
| Syntax-valid unknown, deprecated or revoked MITRE ID | Real corpus validator classifies it; generator returns `unknown_technique` |
| Citation not retrieved, wrong corpus version, retrieved but unknown ID, missing citation, unevaluated Sigma citation | Generator returns `invalid_citation`, `unknown_technique`, `unsupported_hypothesis` or `unevaluated_sigma`, as appropriate |
| Public-schema-valid report with an unresolved citation | Existing provenance checker flags the citation path and missing hypothesis support |
| Weak or absent evidence | Existing evidence gate produces deterministic abstention with no completion transport call |

Schema validity and reference validity are deliberately separate. The schemas
come directly from the existing Pydantic models; there is no parallel schema.
`TriageGenerationOutput` forbids extras; the public v0.2 `IncidentReport` model
is more permissive and does not itself enforce corpus membership, citation
resolution, nonempty bilingual text, or abstention consistency. Those rules
must be applied through the generator/reference checks. This task does not
tighten the public model or claim that schema validation alone is sufficient.

## Local verification, 2026-12-03

Environment: Windows, Python 3.12.10, existing repository virtual environment;
pytest 9.1.1, Pydantic 2.14.1, Ruff 0.16.8 and mypy 2.4.0. Commands ran from
the isolated worktree, with its `src/` configured as the pytest/mypy import root.

| Check | Exact result |
| --- | --- |
| Unmodified base: `python -m pytest -q` | 1261 passed, 5 failed, 13 skipped, 3 warnings, 6 subtests passed |
| Target: `python -m pytest -q tests/contracts/test_incident_report.py --tb=short` | 136 passed; 0 failed, 0 skipped |
| With S4-12: `python -m pytest -q --tb=short` | 1397 passed, 5 failed, 13 skipped, 3 warnings, 6 subtests passed |
| `python -m ruff check src tests scripts` | Passed |
| `python -m ruff format --check` | Passed; no formatting changes required |
| `python -m mypy src tests` | Passed; no issues in 104 source files |
| `python -m pip check` | No broken requirements found |
| `git diff --check` | Passed |

All five final failures also occur on the unmodified base:

- `tests/test_knowledge_index.py::test_build_index_writes_chunks_manifest_and_provenance`
- `tests/test_knowledge_index.py::test_rebuild_records_the_previous_active_pointer`
- `tests/test_knowledge_index.py::test_simulated_update_preserves_document_ids_and_previous_index`
- `tests/test_knowledge_index.py::test_dry_run_leaves_the_active_manifest_untouched`
- `tests/test_sources.py::test_catalog_points_to_version_manifests`

The first four fail at `os.replace(temp_dir, final_dir)` with Windows
`PermissionError: [WinError 5]` during Chroma index publication. The fifth
compares a manifest's forward-slash path with Windows backslashes. A separate
run of these two files outside the sandbox, using a fresh temporary directory,
confirmed the same five failures: **19 passed, 5 failed, 0 skipped**. An earlier
diagnostic retry could not access the sandbox-created pytest temporary root
(3 passed, 1 failed, 20 setup errors); the fresh-directory run supersedes it.
No new failing test was observed after adding S4-12.

The 13 skipped tests are unchanged: 11 require the uncommitted local vector
index, one requires fetched Sigma sources, and one needs symlink privileges.
The three warnings are existing Chroma legacy embedding configuration
deprecations. The new tests have no skips or expected failures.

On 2026-12-12, the focused command was run again on Windows / Python 3.12.10
with the unchanged test code at `f0c675fd7902a2ebf7014a19d4fc2b9c7e2823ae`
and this documentation edit: **136 passed in 8.88s**. The full Windows suite
was not rerun for this documentation-only correction.

## GitHub CI and independent review of the original PR head

The following checks passed on PR head
`f0c675fd7902a2ebf7014a19d4fc2b9c7e2823ae` on 2026-12-03:

- [quality](https://github.com/nine11-tech/soc-rag-assistant/actions/runs/47006027684/job/143911269217):
  pinned Linux / Python 3.12.16. Abdelhak's independent inspection of this job
  reports **1,403 passed, 12 skipped, 6 subtests passed**, with no failures.
- [secret-scan](https://github.com/nine11-tech/soc-rag-assistant/actions/runs/47006027684/job/143911269706): passed.
- [compose-health](https://github.com/nine11-tech/soc-rag-assistant/actions/runs/47006027654/job/143911268237): passed.

These are GitHub results on the original head, not a new local Docker run or
evidence for a later commit. The GitHub job metadata confirms the tested SHA
and success; the detailed test count and Python version above are attributed
to [Abdelhak's review](https://github.com/nine11-tech/soc-rag-assistant/pull/112#pullrequestreview-6214552255).
That review separately reports **1,403 passed, 12 skipped, 6 subtests** on the
same head using local Linux / Python 3.14.8, and **1,691 passed, 12 skipped,
6 subtests** after applying the patch to dev `da38eb37e2afe8536f29b562143cd44631c6f2db`.
These colleague-reported runs are distinct from the Windows results above.

Abdelhak approved the library contract-test scope on the original head. This
does not dismiss or replace the owner's existing changes-requested review.
Revalidation of the updated PR and acceptance of its scope remain human decisions.

## Remaining validation and limitations

- No S4-03/S4-04 integration test is blocked by a missing component: both real
  components execute in this suite.
- CI for any subsequent commit must be checked on that commit; the documented
  local Windows full suite above was not green and its five baseline failures
  are not Linux failures.
- S4-07 endpoint integration was subsequently merged into dev in PR #118.
  These library tests do not establish end-to-end endpoint enforcement.
- The transport fixture proves validation of supplied JSON, not that a real
  model generates compliant output. Bilingual semantic equivalence, factual
  prose quality, real model inference and analyst sign-off remain outside
  these mechanical contract tests.
- No schema, validator, threshold, dependency, evaluation artifact, issue
  state or automatic reviewer request is changed by this task.
