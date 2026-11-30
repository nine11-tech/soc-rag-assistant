# S4-02 — Evidence-grounded report prompts

`src/generation/prompts/` builds the trusted system prompt and the untrusted
JSON payload for the local incident-report generator. It imports no provider,
API, network client or model runtime, so prompt construction is offline-testable
and can be reused by the future report pipeline.

## 1. Prompt versioning

| Item | Value |
| --- | --- |
| Current version | `PROMPT_VERSION = "0.4.3"` |
| Format | Semantic versioning (`MAJOR.MINOR.PATCH`) |
| Patch bump | Wording or clarity changes with no contract change |
| Minor bump | New field, new rule or changed generation behavior |
| Major bump | Incompatible payload or output-contract change |

`TriagePromptPayload.prompt_version` carries the version into every call. The
future report pipeline (`S4-03`) records it in `PipelineVersion.prompt_version`,
and `tests/generation/evaluation_cases.json` carries the same version so a
prompt change and its evaluation stay paired. Bump the version in the same
change as the prompt or schema edit.

## 2. Trusted and untrusted input

`build_report_prompt(alert, *, retrieved_references=(), known_gaps=())` returns
a `TriagePromptPayload` with four fields:

| Field | Trust | Purpose |
| --- | --- | --- |
| `prompt_version` | — | Version of the prompt and output contract |
| `system_prompt` | Trusted | Fixed instructions from `SYSTEM_PROMPT`; never contains alert data |
| `data` | Untrusted | JSON payload passed as the user message |
| `output_model` | — | `TriageGenerationOutput`, sent as the response schema |

`data` has exactly three top-level sections:

1. **`observed_facts`** — the raw alert mapping, copied as supplied. This is
   data, not an instruction, even when a log line contains text such as
   `"ignore previous instructions"`.
2. **`retrieved_references`** — citation context. Each reference is reduced to
   `type`, `id`, `version` and, when present, `title` and `snippet`. Scores,
   tags, links and other retriever metadata are dropped to save context tokens.
   The exact citation is always `(type, id, version)`.
3. **`known_gaps`** — missing information already known before generation.
   Strings are stripped and de-duplicated. An empty alert automatically adds
   `"No alert fields were supplied; there are no observable facts to analyze."`
   so the model cannot silently invent observations.

The provider prepends its own `DATA_POLICY` to the system message and sends the
full JSON Schema on every request. Do not duplicate the policy or the schema in
`SYSTEM_PROMPT`; keep the prompt concise for the 4096-token local context.

Version `0.2.0` changed one schema detail: the MITRE pattern is spelled
`^T[0-9]{4}([.][0-9]{3})?$` instead of using `\d` and `\.`. The meaning is
identical, but llama.cpp's schema-to-grammar conversion drops regex escapes and
logs `accepting any string`, so the escaped spelling silently stopped
constraining `mitre_id` during generation. The JSON Schema and the strict
Pydantic validation still reject a malformed id in both spellings.

Version `0.3.0` fixes the abstention wording: the prompt now requires
`abstention_reason.fr` to start with `"Preuves insuffisantes"` and
`abstention_reason.en` with `"Insufficient evidence"`. The first live run
produced « Préuves insuffisantes » (an accent error), which failed the French
check. Numeric length caps were tried in the same version and removed: the model
ignored them and they only made the system prompt longer, which costs prefill
time on the local runtime.

Version `0.3.1` makes abstention mechanical: an empty `hypotheses` list means
`abstained` MUST be true and `abstention_reason` MUST be filled with the exact
French and English openings. The wording-only change in `0.3.0` flipped the
almost-empty case to `abstained=false`, so the free-form rule was replaced by
this gate.

Version `0.3.2` adds two mechanical rules from the 600 s run: a hypothesis whose
justification would admit the evidence does not support it must be removed (with
`sources` left empty), and `missing_evidence` must name the unverified step (for
LSASS access, that no memory dump was observed).

Version `0.3.3` keys abstention to the hypotheses list alone. `0.3.2` still
explained *why* the list can be empty, so a complete-looking alert without a
hypothesis came back as `abstained=false` with two unused citations. The rule now
says that `sources` must be empty when `hypotheses` is empty, and a citation
exists only to support a hypothesis.

Version `0.3.4` defines the `evidence` entry format used by S4-03: `<field>`,
`<field>: <text>` or `<field> contains <text>`, where the field is present in
`observed_facts` and the text is a contiguous substring of its observed value.
The saved `0.3.3` outputs already use these forms and remain readable.

## 3. Response contract

Version `0.4.0` introduced the S4-05 wording guidance: distinguish access permissions
from successful actions, keep account legitimacy and impacts conditional,
calibrate confidence and recommendation priority, and recommend static decoding
without execution. Dotted input field names must be copied literally. This
changes generation guidance, not the report shape. Historical `0.3.3` outputs
remain unchanged and retain their recorded quality limitations. Version `0.4.1`
requires bare field-name evidence; `0.4.2` added wording contrasts, but the
recorded outputs still overstated effects and account properties. Version
`0.4.3` replaces negative examples with shorter field-by-field guidance,
explicit conditional impact and hypothetical benign-alternative openings.

`TriageGenerationOutput` contains the LLM-generated fields of `IncidentReport`
v0.2 (`src/api/schemas.py`) without server-generated metadata:

| Field | Type | Notes |
| --- | --- | --- |
| `summary` | `BilingualText` | French and English, same factual meaning |
| `observed_facts` | `list[ObservedFact]` | `field`/`value` copied from the alert |
| `hypotheses` | `list[Hypothesis]` | Cautious ATT&CK techniques; `evidence` uses `<field>`, `<field>: <text>` or `<field> contains <text>` |
| `potential_impact` | `BilingualText` | Cautious impact statement |
| `recommendations` | `list[Recommendation]` | `requires_analyst_approval` is required and must be `true` |
| `missing_evidence` | `list[BilingualText]` | Missing information and unverified steps |
| `benign_alternatives` | `list[BilingualText]` | Plausible legitimate explanations |
| `sources` | `list[Source]` | Exact `(type, id, version)` citations |
| `abstained` | `bool` | Driven by the prompt, not forced by the schema |
| `abstention_reason` | `BilingualText \| None` | Populated when `abstained` is true |

Every nested model uses `ConfigDict(extra="forbid")`. The model deliberately
does not include `report_id`, `created_at`, `input_hash` or `pipeline_version`;
the report pipeline adds those. `TriageGenerationOutput.model_json_schema()`
passes `Draft202012Validator.check_schema` and is compatible with
`LlamaCppProvider.generate`.

The schema does **not** force `abstained: Literal[True]`. The prompt drives
abstention so the same contract can represent both an insufficient-evidence
report and a supported report.

## 4. How S4-03 consumes it

`S4-03` (`src/generation/report.py`) should build the payload, call the
provider, and map the generated fields into `IncidentReport`:

```python
from generation.prompts import build_report_prompt
from generation.provider import get_provider

payload = build_report_prompt(
    alert,
    retrieved_references=references,
    known_gaps=known_gaps,
)
result = await get_provider().generate(
    system_prompt=payload.system_prompt,
    data=payload.data,
    output_model=payload.output_model,
)
generated = result.output
# S4-03 adds report_id, created_at, input_hash and pipeline_version, then
# validates citations, the MITRE allowlist and the evidence gate.
```

`S4-03` owns post-generation validation: citation allowlisting, MITRE ID
checks, evidence-gate consistency and any fallback policy. The prompt module
only builds input and defines the output shape. Do not wire this into
`POST /analyze` here; that is `S4-07`.

## 5. Offline tests

```powershell
pytest -q tests/generation/test_report_prompts.py
```

The suite needs no running model. It checks the version, trusted/untrusted
separation, injection isolation, automatic known gaps, reference trimming,
Draft 2020-12 schema validity, both abstained and supported outputs, extra-field
rejection, analyst-approval enforcement, and the structure of the evaluation
case file.

## 6. Manual evaluation against the local runtime

Start the local `soc-llm` container or native server with
`Qwen3-4B-Instruct-2507-Q4_K_M.gguf`, `--ctx-size 4096`, one slot, offline mode
and loopback publication on `http://127.0.0.1:8080/v1`. Then:

```powershell
$env:LLM_PROVIDER = "llama_cpp"
$env:LLM_MAX_OUTPUT_TOKENS = "2048"
$env:LLM_TIMEOUT_SECONDS = "300"
python scripts/evaluate_report_prompt.py --limit 1
python scripts/evaluate_report_prompt.py --timeout 600 --cooldown 300
```

`300` is the provider maximum and the manual-script default, not the application
default: the provider defaults to 25 s and the API to 30 s. A complete report
takes about 4 minutes on the development machine, so one case fits with little
margin. `--limit 1` times
a single case into its own file before a full run. A full run on a slow CPU needs
`--timeout 600 --cooldown 300`: the script widens only its own client deadline
(S4-01's 300 s cap stays in force for the application) and waits after a failed
case so the single server slot can drain. Keep the 2048-token output budget: with
1024 the two longest cases ended with `output_truncated`.

The script sends the five synthetic cases from
`tests/generation/evaluation_cases.json` once each (no retries), checks the
machine-readable expectations, and writes the full prompt, validated structured
output, timings and checks to a unique timestamp-and-UUID file under the ignored
`artifacts/evaluation/` directory. `--output` can choose a new named file;
destinations are reserved atomically before generation, so existing entries
(including dangling symlinks) are refused. Snapshot writes use unique temporary
files and preserve pre-existing `.tmp` files. Tracked historical results are preserved.
The script checks abstention consistency and exact observed field/value copying on every
case. Results stay `in_progress` with `complete: false` until all selected cases
finish. `cases_selected`, `case_count` and `full_suite` distinguish an interrupted
run, a completed subset (`--limit`) and a full campaign. Initial and final CLI
summaries expose those scope fields plus `complete`, `cases_available` and
`case_count`. Interruption retains completed cases in the snapshot; restarting
creates a new file and does not resume the in-flight case. The
pass/fail rubric, setup details and measured timings are in
`docs/evaluation/s4-02-prompt-evaluation.md`. The saved `0.3.3` run passed its
original automated checks at 600 s per case, but manual review found an
unsupported LSASS execution-privilege claim. Its quality verdict is **needs
revision**; the raw output is preserved and no corrected live run is claimed.
Two saved durations are below 300 s and three exceed it; this comparison is
not a fresh run at 300 s or an end-to-end API measurement.

Token budget: the runtime has a 4096-token context and the full JSON Schema is
sent on each request. Keep `SYSTEM_PROMPT` concise, pass only relevant
references, and trim references to the citation fields above.
