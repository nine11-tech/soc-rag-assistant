# S6-03 FR/EN demo runbook

[S6-03 (#58)](https://github.com/nine11-tech/soc-rag-assistant/issues/58) is verified against the final candidate `615af2b` (rehearsal R6). The demonstration uses synthetic Sysmon JSON, `FakePipeline`, and `FakeChat`. Tell the audience that the analysis and follow-up answers are simulated. The report supports analyst review, and every recommendation requires analyst approval.

## Deployment and preflight

Use a dedicated Bash shell from the root of a clean demo checkout. Have Git, Docker Engine with Compose supporting `!reset` and `!override`, `curl`, `jq`, and a browser. Reserve two free loopback ports. Image preparation needs the pinned base image and Python packages or a prepared cache. The override and empty interpolation file live in the evidence directory. Each run gets its own project and image tag. See the [README](../../README.md), [base Compose file](../../compose.yaml), and [Compose merge rules](https://docs.docker.com/reference/compose-file/merge/).

### Validate configuration before activation

Run this block in the dedicated shell. Bash exits on a failed check or pipeline. If it exits, resolve the failure and rerun configuration from a fresh shell. Change the example ports here if occupied.

```bash
set -euo pipefail
git rev-parse HEAD
docker compose version

evidence_dir="$(mktemp -d "${TMPDIR:-/tmp}/s6-03-evidence.XXXXXX")"
run_id="${evidence_dir##*.}"
demo_project="soc-rag-s6-03-${run_id,,}"
export S603_IMAGE="soc-rag-assistant:$demo_project"
export S603_API_PORT=18058 S603_UI_PORT=18558
api="http://127.0.0.1:$S603_API_PORT"
ui="http://127.0.0.1:$S603_UI_PORT"

: > "$evidence_dir/compose.env"
cat > "$evidence_dir/compose.override.yaml" <<'YAML'
services:
  api:
    image: ${S603_IMAGE:?Set S603_IMAGE}
    env_file: !reset []
    environment:
      PIPELINE: fake
      RETRIEVER: fake
      LLM_PROVIDER: disabled
    ports: !override
      - "127.0.0.1:${S603_API_PORT:?Set S603_API_PORT}:8000"
  ui:
    image: ${S603_IMAGE:?Set S603_IMAGE}
    environment:
      MAX_ALERT_BYTES: "65536"
      MAX_CHAT_BYTES: "262144"
      ANALYZE_TIMEOUT_SECONDS: "30"
    ports: !override
      - "127.0.0.1:${S603_UI_PORT:?Set S603_UI_PORT}:8501"
YAML

demo_compose() {
  docker compose --env-file "$evidence_dir/compose.env" \
    -f compose.yaml -f "$evidence_dir/compose.override.yaml" \
    -p "$demo_project" "$@"
}

verify_demo_config() {
  demo_compose config --format json > "$evidence_dir/compose.resolved.json"
  jq -e --arg project "$demo_project" --arg image "$S603_IMAGE" \
    --arg api_port "$S603_API_PORT" --arg ui_port "$S603_UI_PORT" '
      def loopback($published; $target):
        length == 1 and .[0].host_ip == "127.0.0.1"
        and (.[0].published | tostring) == $published
        and .[0].target == $target and .[0].protocol == "tcp";
      .name == $project and (.services | keys) == ["api", "ui"]
      and .services.api.image == $image and .services.ui.image == $image
      and (.services.api.build | type) == "object"
      and .services.ui.build == null and .services.ui.pull_policy == "never"
      and (.services.api.env_file // []) == []
      and .services.api.environment == {
        "PIPELINE": "fake", "RETRIEVER": "fake", "LLM_PROVIDER": "disabled"
      }
      and (.services.ui.env_file // []) == []
      and .services.ui.environment == {
        "API_URL": "http://api:8000", "MAX_ALERT_BYTES": "65536",
        "MAX_CHAT_BYTES": "262144", "ANALYZE_TIMEOUT_SECONDS": "30"
      }
      and (.services.api.ports | loopback($api_port; 8000))
      and (.services.ui.ports | loopback($ui_port; 8501))
    ' "$evidence_dir/compose.resolved.json"
}
verify_demo_config
```

The resolved model must pass the check before image preparation or activation. The override clears the API's inherited `.env` file, sets simulated mode and disables the provider. Both services use the dedicated tag and publish only the selected loopback ports. The base Compose file and any existing project `.env` stay untouched.

### Start and smoke-check during an authorized rehearsal

Continue in the same shell. Check for existing resources with the generated project or image name before starting. Leave existing images and deployments in place.

```bash
set -euo pipefail
verify_demo_config
existing_containers="$(demo_compose ps --all --quiet)"
existing_networks="$(docker network ls --quiet --filter "label=com.docker.compose.project=$demo_project")"
existing_images="$(docker image ls --quiet --filter "reference=$S603_IMAGE")"
test -z "$existing_containers$existing_networks$existing_images"

demo_compose up -d --build --wait --wait-timeout 120
demo_compose ps

curl -fsS --max-time 5 "$api/health" | jq -e '.status == "ok"'
curl -fsS --max-time 5 "$ui/_stcore/health"
curl -fsS --max-time 5 "$api/version" | tee "$evidence_dir/version.json"
jq -e '.model == "none-fake" and .prompt_version == "v0-fake"
  and .corpus_version == "fake-0"' "$evidence_dir/version.json"

status="$(curl -sS --max-time 40 -o "$evidence_dir/powershell-smoke.json" -w '%{http_code}' \
  -H 'Content-Type: application/json' \
  --data-binary @data/samples/sysmon_suspicious_powershell.json "$api/analyze")"
test "$status" = 200
jq -e '(.recommendations | length > 0)
  and all(.recommendations[]; .requires_analyst_approval == true)' \
  "$evidence_dir/powershell-smoke.json"
```

Expect both services to be healthy, the Streamlit health endpoint to return `ok`, and the smoke checks to pass. Open the UI at `http://127.0.0.1:18558` (or the chosen UI port). Confirm the API connection badge and the footer showing a simulated pipeline and unloaded ATT&CK and Sigma corpora. Resolve any setup failure before presenting or use the offline walkthrough below. After the rehearsal, stop only that run's stack in the same shell. This keeps images in place.

```bash
set -euo pipefail
demo_compose down
```

## French walkthrough

1. Open a fresh browser session. In **Préférences** (bottom of the sidebar), select **Français** under **Langue**, source `sysmon`, and **FR** under **Langue du rapport**. The queue shows alert facts and status before triage.
2. In **File d'alertes**, triage the Sysmon 1 row for `WS-LAB-042.lab.local` ([suspicious sample](../../data/samples/sysmon_suspicious_powershell.json)). Show **À INVESTIGUER**, Word launching PowerShell, and candidate `T1059.001` at medium confidence. Point to the observed facts and analyst review requirement. Keep the effects of the encoded argument unresolved. Show that **Impact potentiel** is stated as an unconfirmed hypothesis and that recommendation 1 requires static, text-only decoding without executing the payload (R1-F3, fixed in #126).
3. Select **Nouveau triage**, attach [sysmon_benign_admin.json](../../data/samples/sysmon_benign_admin.json) in the chat box, and submit. Show **PROBABLEMENT LÉGITIME** and explain that the scheduled administration script and account still need verification.
4. Select **Nouveau triage**, then paste and submit the [network JSON sample](../../data/samples/sysmon_network_unknown.json). Show **PREUVES INSUFFISANTES**, the French abstention reason, and empty hypotheses and sources. The network event remains visible in observed facts.
5. Reopen the PowerShell conversation from sidebar history. Ask **« Quelles preuves manquent ? »**. The answer repeats the evidence gaps from that report. Show that the report is still available in the conversation without resubmitting the alert.
6. Paste `{"EventID":` and submit. Show **JSON invalide**. Ask the follow-up again to verify that the existing report still works.

## English walkthrough

1. Open a fresh browser session. In **Préférences** (bottom of the sidebar; shown as **Preferences** once the interface is in English), select **English** under **Langue**, source `sysmon`, and **EN** under **Report language**. Confirm English labels and a fresh **Alert queue**.
2. Triage the Sysmon 1 row for `WS-LAB-042.lab.local`. Show **NEEDS INVESTIGATION**, the Word → PowerShell observation, and candidate `T1059.001` at medium confidence. Show the analyst review requirement. Show that **Potential impact** is stated as an unconfirmed hypothesis and that recommendation 1 requires static, text-only decoding without executing the payload (R1-F3, fixed in #126).
3. Select **New triage**, attach `sysmon_benign_admin.json`, and submit. Show **PROBABLY LEGITIMATE** and identify what would confirm the expected administration activity.
4. Select **New triage**, paste `sysmon_network_unknown.json`, and submit. Show **INSUFFICIENT EVIDENCE**, the English abstention reason, observed network facts, and empty hypotheses and sources.
5. Reopen the PowerShell report from history. Ask **“What evidence is missing?”**. Compare the meaning and cited sources with the French walkthrough.
6. Paste `{"EventID":` and submit. Show **Invalid JSON**, then repeat the follow-up to confirm recovery.

Use the contents of the sample file for pasting. The UI accepts the full sample envelope or its inner `alert` object and uses the source and report language selected in Preferences. The interface language controls labels. Reports and answers retain the language selected when submitted. Use separate sessions for the two walkthroughs. The report language option **FR + EN** displays both variants. Stable facts, technique IDs, confidence, abstention and source IDs should agree across languages. Timestamps and report IDs may differ.

## Controlled errors

The malformed paste is rejected in Streamlit before a POST. The message heading follows the UI language and the parser detail may be in English. To demonstrate server validation, run these requests against the same isolated API in the preflight shell. Use the [API contract](../contracts/triage-api.md) for the error envelope.

```bash
set -euo pipefail
check_error() {
  local expected_status="$1" code="$2" body="$3" status
  local output="$evidence_dir/$code.json"
  status="$(curl -sS --max-time 5 -o "$output" -w '%{http_code}' \
    -H 'Content-Type: application/json' --data-binary "$body" "$api/analyze")" || return 1
  printf '%s %s\n' "$status" "$code"
  test "$status" = "$expected_status" || return 1
  jq -e --arg code "$code" '
    keys == ["error"] and (.error | keys) == ["code", "message"]
    and .error.code == $code and (.error.message | keys) == ["en", "fr"]
    and all(.error.message[]; type == "string" and length > 0)
    and (tostring | contains("S6-03-INPUT-MARKER") | not)
  ' "$output"
}

check_error 400 invalid_json '{"S6-03-INPUT-MARKER":'
check_error 422 invalid_alert '{"language":"S6-03-INPUT-MARKER"}'
```

Expect HTTP 400 for malformed JSON and HTTP 422 for valid JSON with an invalid request shape. Both responses contain only `error.code` and a bilingual `error.message` and omit the submitted marker. With default settings the API also returns `413 payload_too_large` for an oversized request, `415 unsupported_media_type` for a non-JSON content type, and `504 timeout` when its processing deadline expires. Existing [invalid-input tests](../../tests/api/test_invalid_inputs.py) cover those cases. Reuse the deterministic 400 and 422 checks on stage.

## Offline backup

**Relecture hors ligne — résultats simulés / Offline replay — simulated results.**

Keep a local copy of this section and the three synthetic inputs. Open the copy before the event and confirm it is readable with networking off. Show the following scripted results by default. Add labeled screenshots or output excerpts only after a passing rehearsal, and identify their source revision and capture date.

| Step | Résultat simulé (FR) | Simulated result (EN) |
| --- | --- | --- |
| Suspicious PowerShell | À investiguer. Word lance PowerShell. Hypothèse T1059.001, confiance moyenne. | Needs investigation. Word launches PowerShell. Candidate T1059.001, medium confidence. |
| Follow-up | Quelles preuves manquent ? Vérifier notamment la provenance du document et les actions ultérieures. | What evidence is missing? Check the document's provenance and subsequent activity. |
| Benign administration | Probablement légitime. Confirmer le script planifié et le compte. | Probably legitimate. Verify the scheduled script and account. |
| Network telemetry | Preuves insuffisantes. Le rapport s'abstient de proposer une technique. | Insufficient evidence. The report abstains from proposing a technique. |
| Controlled failure | Saisie JSON invalide. Le scénario API correspondant renvoie HTTP 400 et `invalid_json`. | Invalid JSON input. The corresponding API scenario returns HTTP 400 and `invalid_json`. |

Switch to the local copy if preflight fails, the app becomes unavailable, or a step exceeds the presentation time budget recorded in rehearsal. Tell the audience that this is a static walkthrough of simulated outputs and that there is no running app, retrieval, or model inference in this mode. Point out the history, upload, and paste steps using the script or any captured screens.

## Rehearsal and evidence

[S6-12 (#67)](https://github.com/nine11-tech/soc-rag-assistant/issues/67) tracks independent fresh-clone reproduction. The [successful Compose run](https://github.com/nine11-tech/soc-rag-assistant/actions/runs/47717772604) on revision `da38eb3` verifies automated startup, both health endpoints, and a simulated PowerShell request with analyst approval required. The [quality workflow](https://github.com/nine11-tech/soc-rag-assistant/actions/runs/47717772587) also passed on that revision. These are existing CI results. Rehearsals R1 to R6 ran in simulated mode, R6 on the final candidate `615af2b`. See the [rehearsal log](#rehearsal-log) for results and findings. The independent reproduction is pending.

- [x] Record the candidate SHA, versions, free ports, mode, and time budget. Run preflight and save its outputs.
- [x] Rehearsal 1. Complete both language walkthroughs in fresh sessions, including history, upload, paste, and follow-up. Run both controlled API checks and confirm a successful UI recovery.
- [x] Rehearsal 2. Repeat both walkthroughs in fresh sessions. Then make the app unavailable, disconnect networking, and switch to the offline copy. Verify all five scripted steps remain presentable.
- [x] Compare outcomes across languages and runs. Record deviations and repeat affected steps after any correction.
- [ ] Ask a second operator to reproduce setup from a clean checkout and record their own result for S6-12. Keep automated smoke, rehearsal, and independent reproduction evidence attributable to their respective runs.

**Presentation time budget (observed in R6):** about 10 minutes for the English and French walkthroughs together (EN 5 min 46 s, FR 4 min 13 s, 10 min 17 s combined), and under 1 minute to switch to the offline copy (54 s). Switch to the offline backup if a step runs well past this budget.

Use [integration contracts](../../tests/integration/README.md), [UI language tests](../../tests/test_ui_language.py), [report parity tests](../../tests/test_i18n_parity.py), [conversation tests](../../tests/test_conversation.py), and [chat API tests](../../tests/test_chat_api.py) for regression checks in an isolated test environment. Follow the [pinned quality setup](../../infra/README.md) when preparing that environment.

Copy this record per run. Save sanitized synthetic captures or excerpts in the evidence directory or the team's evidence store. Record links and avoid collecting environment files, credentials, or unrelated telemetry.

| Field | Fill in during rehearsal |
| --- | --- |
| Run | ID, operator, local date/time and time zone, source SHA |
| Environment | Host/architecture, Docker and Compose versions, API/UI ports, `/version` output |
| Mode and timing | Simulated application or offline replay, agreed time budget, observed durations |
| Step result | Step, language, expected outcome, observed outcome, HTTP status/code where applicable, pass/fail |
| Evidence | Sanitized screenshot/output link, fallback trigger and switch duration, defects and retest links |

### Rehearsal log

R1 and R2 used simulated mode, source revision `7aca39d`, API port 18058, and UI port 18558. Evidence stays in each run's evidence directory and is not committed.

**R1** — 2026-12-10, project `soc-rag-s6-03-r1`, image `sha256:9559e088…`.

- API checks PASS: `/health`, `/version`, HTTP 400 `invalid_json`, HTTP 422 `invalid_alert` without the marker echoed, and the `/analyze` PowerShell smoke check (HTTP 200, `T1059.001`, medium confidence).
- French UI walkthrough PASS: suspicious PowerShell, EN report, benign administration, network abstention, history, and LSASS recovery.
- Offline backup not confirmed in R1.

**R2** — 2026-12-10/11, project `soc-rag-s6-03-r2`, image `sha256:69215466…` rebuilt from `7aca39d`.

- Healthy start.
- Benign administration PASS in FR (**PROBABLEMENT LÉGITIME**) and EN (**PROBABLY LEGITIMATE**, **LOW**).
- Offline backup PASS on 2026-12-11: the offline copy opened and stayed readable with networking off (operator-confirmed, screenshot captured).
- Stack stopped after the run.

**R1-F3 reproduction** — 2026-12-11, worktree commit `cf7e92e` (`src/api/pipeline.py` and the sample are unchanged since `7aca39d`). Fake mode, no live inference: `FakePipeline().analyze()` was called in-process on the `alert` object from `data/samples/sysmon_suspicious_powershell.json` (`source` `sysmon`), with no API, network, retriever, or model. The run used `language="fr"` and then `language="en"`. Both runs returned the same bilingual fields because the fake pipeline ignores `language`.

- `potential_impact.fr`: « Exécution de code arbitraire sur le poste, pouvant mener au téléchargement d'une charge malveillante ou à une persistance. »
- `potential_impact.en`: "Arbitrary code execution on the host, which could lead to a malicious payload download or persistence."
- `recommendations[0].action.fr`: « Décoder et analyser la commande PowerShell dans un environnement isolé. » (`priority` `high`, `requires_analyst_approval` `true`)
- `recommendations[0].action.en`: "Decode and analyse the PowerShell command in an isolated environment." (`priority` `high`, `requires_analyst_approval` `true`)

**R3, 2026-12-11: R1-F3 reproduced through the app API (fake mode)** — source `31993fe`, image `sha256:33c814579fb0…`, project `soc-rag-s6-03-r3`, API and UI published on loopback only (`127.0.0.1:18058` and `127.0.0.1:18558`). The resolved configuration had `PIPELINE=fake`, `RETRIEVER=fake`, and `LLM_PROVIDER=disabled`, with no live inference. `POST /analyze` was sent twice with `data/samples/sysmon_suspicious_powershell.json`, once with `language` `fr` and once with `language` `en`. Both returned HTTP 200, `T1059.001` at medium confidence, and analyst approval required on every recommendation. The two reports differ only in report ID and timestamp. The quoted fields below are identical to the earlier `FakePipeline` reproduction. Evidence stays in the local r3 evidence directory and is not committed.

- `potential_impact.fr`: « Exécution de code arbitraire sur le poste, pouvant mener au téléchargement d'une charge malveillante ou à une persistance. »
- `potential_impact.en`: "Arbitrary code execution on the host, which could lead to a malicious payload download or persistence."
- `recommendations[0].action.fr`: « Décoder et analyser la commande PowerShell dans un environnement isolé. » (`priority` `high`, `requires_analyst_approval` `true`)
- `recommendations[0].action.en`: "Decode and analyse the PowerShell command in an isolated environment." (`priority` `high`, `requires_analyst_approval` `true`)

**R4, 2026-12-12: R1-F3 retest passed (fake mode)** — dev `998b155` (includes #126), image `sha256:29f6515d220a…`, project `soc-rag-r4`, API and UI on loopback only (`127.0.0.1:18058` and `127.0.0.1:18558`), `PIPELINE=fake`, no live inference. `POST /analyze` with `data/samples/sysmon_suspicious_powershell.json`, language `fr` and `en`: HTTP 200. The potential impact is stated as a hypothesis the evidence does not establish, and recommendation 1 requires static, text-only decoding without executing the payload. The FR and EN UI walkthroughs (step 2, separate sessions) show the same texts. Evidence (API responses, two screenshots, `SHA256SUMS`) stays in the local r4 evidence directory and is not committed.

R5, the retest and R6 number the UI steps 1 to 5 from the first triage: step 1 is the suspicious PowerShell triage, 2 the benign upload, 3 the network paste, 4 the history follow-up, and 5 the malformed JSON paste (walkthrough steps 2 to 6 above).

**R5, 2026-12-12: walkthrough on dev `d719087` (fake mode)** — image `sha256:7162d40fb481…`, project `soc-rag-r5`, API and UI on loopback only (`127.0.0.1:18058` and `127.0.0.1:18558`), `/version`: model `none-fake`, prompt `v0-fake`, corpus `fake-0`. Startup 20 s.

- API checks PASS: `/health`, HTTP 400 `invalid_json` and HTTP 422 `invalid_alert` without the marker echoed.
- EN steps 1 to 5 and FR steps 2, 3 and 5 passed in fresh sessions. EN step 1 showed the corrected impact and recommendation 1 (R1-F3). EN step 4 returned the PowerShell report's gaps, so R1-F2 did not reproduce there.
- R1-F1 reproduced in EN and FR at step 5: the paste was rejected before sending, without a useful detail.
- Not covered: the LSASS step (R1-O1), a timed pass, and the offline switch. Per-step durations were not recorded.
- Evidence (11 screenshots, API outputs, `SHA256SUMS`) stays in the local r5 evidence directory and is not committed.

**R1-F2 and R1-O1 retest, 2026-12-12 (fake mode)** — dev `77231a5` (includes #137 and #142), image `sha256:8a799d7e18b9…`, project `soc-rag-retest`, API and UI on loopback only, `/version` as in R5.

- R1-F2 PASS in EN and FR: after pasting the network sample, **“What evidence is missing?”** and **« Quelles preuves manquent ? »** no longer list fields present in the alert.
- R1-O1 PASS in EN and FR: the LSASS T1003.001 justification names only the recorded source process, without "non-system" or « non système » wording. Credential access remains a low-confidence hypothesis.
- Per-step durations were not recorded. Evidence (4 screenshots, `SHA256SUMS`) stays in the local retest evidence directory and is not committed.

**R6, 2026-12-12/13: final candidate dev `615af2b` (fake mode)** — image `sha256:042487f2336f…`, project `soc-rag-r6`, API and UI on loopback only (`127.0.0.1:18058` and `127.0.0.1:18558`), `/version`: model `none-fake`, prompt `v0-fake`, corpus `fake-0`. Host x86_64, Docker 29.10.1, Compose v5.8.1.

- Preflight: startup 19 s, `/health` ok. HTTP 400 `invalid_json` and HTTP 422 `invalid_alert` PASS, marker not echoed.
- Timed walkthrough, one fresh session per language, all five steps completed in both: EN 5 min 46 s (00:00:15 to 00:06:01), FR 4 min 13 s (00:06:19 to 00:10:32), 10 min 17 s combined. The FR step 4 timing has two end timestamps (00:09:46 and 00:10:03), kept as recorded; the FR total does not depend on them. The PowerShell verdicts at EN and FR step 1 were checked on screen but are not visible in the saved screenshots.
- R1-F1 retest PASS in EN and FR at step 5: the malformed paste `{"a":` was rejected before sending, and the message now gives the position (line 1, column 6). With the runbook paste `{"EventID":` the expected position is line 1, column 12 (covered by the UI input-validation tests).
- Offline drill PASS in 54 s (00:13:30 to 00:14:24): the API and UI containers were confirmed stopped, networking was off, and all five scripted steps were readable from the local copy. An earlier 28 s attempt is excluded as invalid because the containers were still running.
- Evidence (12 screenshots, API outputs, run record, timings, `SHA256SUMS`) stays in the local r6 evidence directory and is not committed.

All four rehearsal findings are fixed. Each fix passed an FR/EN UI retest, and the tracking issues are closed. No rehearsal finding is open.

| ID | Finding |
| --- | --- |
| R1-F1 | **Fixed** by [#141](https://github.com/nine11-tech/soc-rag-assistant/pull/141); issue [#127](https://github.com/nine11-tech/soc-rag-assistant/issues/127) closed after the FR/EN UI retest passed (R6). Original finding: the UI error banner shows **JSON invalide :** with an empty detail. |
| R1-F2 | **Fixed** by [#142](https://github.com/nine11-tech/soc-rag-assistant/pull/142); issue [#128](https://github.com/nine11-tech/soc-rag-assistant/issues/128) closed after the FR/EN UI retest passed on `77231a5`. Original finding: the follow-up **« Quelles preuves manquent ? »** returns a generic answer. It lists image, command line, and parent as missing although the PowerShell report uses them. The walkthrough expects report-specific gaps. |
| R1-O1 | **Fixed** by [#137](https://github.com/nine11-tech/soc-rag-assistant/pull/137); issue [#129](https://github.com/nine11-tech/soc-rag-assistant/issues/129) closed after the FR/EN UI retest passed on `77231a5`. Original finding: the simulated LSASS template calls `rundll32.exe` a "non-system process". This affects simulated text only. |
| R1-F3 | **Fixed** by [#126](https://github.com/nine11-tech/soc-rag-assistant/pull/126); issue [#124](https://github.com/nine11-tech/soc-rag-assistant/issues/124) closed after the FR/EN API and UI retest passed (R4). Original finding: The fake PowerShell report claims "arbitrary code execution on the host" in FR and EN. The process and command-line evidence shows that Word started PowerShell with an encoded argument. It does not show that the encoded payload ran or what it did. Recommendation 1 asks to decode and analyse the command in an isolated environment but does not require static, non-executing analysis. |

### Local harness troubleshooting

During review, the host's in-process request to `/health` timed out while waiting for AnyIO worker dispatch. The same five-second diagnostic deadline reproduced a timeout with a standalone `anyio.to_thread.run_sync` call and with a minimal FastAPI synchronous route, both without SOC code. A minimal asynchronous route returned HTTP 200. This isolates the symptom to the host's worker-thread harness. The host used Python 3.14.10 and FastAPI 0.143.3, while the repository pins Python 3.12.16 and FastAPI 0.146.0 in its [test environment](../../infra/README.md). The diagnostic does not establish which host dependency caused the stall.

Keep the existing test and application timeouts. Use the pinned environment and existing tests for acceptance. A synchronous verification shim can confirm response content during diagnosis, but the Compose health endpoints and standard tests still need to run through their normal paths for rehearsal evidence.

## Pending real-mode acceptance

Before presenting live RAG, wait for the [PR #117 gate](https://github.com/nine11-tech/soc-rag-assistant/pull/117) and S4-07 integration to clear, then verify the merged candidate. The [S4-07 deployment guide at the audited checkout](https://github.com/nine11-tech/soc-rag-assistant/blob/e4ebae1a48e1a87373517251fe9a78e77bf8fe8d/docs/runbooks/real-deployment.md) describes the separate runtime. Verify the pinned local model, embedding assets, validated active index, and corpus revisions on the demo machine. Check health, readiness, and actual pipeline versions. Keep separate evidence for real-mode execution.

Requalify the three cases on that candidate, including source provenance, FR/EN meaning, analyst approval, an evidence-bounded suspicious result, a proportionate benign assessment, and deterministic abstention without per-request inference where applicable. Confirm the exact language and scope of follow-up support on the candidate, along with deadlines, controlled errors, and fallback behavior. Record end-to-end timings on the demo machine and rehearse the real-mode workflow and fallback before presenting it. Simulated verdicts and timings are expectations for this runbook's baseline.
