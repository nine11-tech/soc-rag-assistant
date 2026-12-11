# S6-03 FR/EN demo runbook

[S6-03 (#58)](https://github.com/nine11-tech/soc-rag-assistant/issues/58) is verified against source revision `7aca39d`. The demonstration uses synthetic Sysmon JSON, `FakePipeline`, and `FakeChat`. Tell the audience that the analysis and follow-up answers are simulated. The report supports analyst review, and every recommendation requires analyst approval.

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

## Presenter note: PowerShell impact (open demo blocker R1-F3)

**Internal rehearsals only, not a mitigation for the final presentation.**

Until [R1-F3](#rehearsal-log) is fixed, the simulated PowerShell report shows an impact that its own evidence does not support. **Impact potentiel** reads *« Exécution de code arbitraire sur le poste… »* and **Potential impact** reads *"Arbitrary code execution on the host…"*. Recommendation 1 says *decode and analyse in an isolated environment* but does not say the analysis must not execute anything. Saying "simulated" does not fix this. It only identifies the source and does not limit the claim.

When the impact field appears in either walkthrough, say the sentence for that report language before moving on.

- FR : « Ce champ d'impact est le pire scénario hypothétique du simulateur. Les preuves affichées ne l'établissent pas. Rien ici ne montre que la commande encodée s'est exécutée, ni ce qu'elle a fait. Ses effets restent donc non résolus. Tout décodage doit être statique, par exemple décoder le base64 puis l'UTF-16LE en simple texte, dans un environnement isolé. La charge ne doit jamais être exécutée. »
- EN: "This impact field is the simulator's hypothetical worst case. The evidence shown does not establish it. Nothing here shows that the encoded command ran or what it did, so its effects remain unresolved. Any decoding must be static, for example decoding the base64 and then UTF-16LE as text only, in an isolated environment. The payload must never be executed."

Say the same thing when you present recommendation 1. If the walkthrough runs in **FR + EN**, say both sentences.

## French walkthrough

1. Open a fresh browser session. In **Paramètres**, select **Français** under **Langue**, source `sysmon`, and **FR** under **Langue du rapport**. The queue shows alert facts and status before triage.
2. In **File d'alertes**, triage the Sysmon 1 row for `WS-LAB-042.lab.local` ([suspicious sample](../../data/samples/sysmon_suspicious_powershell.json)). Show **À INVESTIGUER**, Word launching PowerShell, and candidate `T1059.001` at medium confidence. Point to the observed facts and analyst review requirement. Keep the effects of the encoded argument unresolved. When the impact field appears, say the FR sentence from the [presenter note](#presenter-note-powershell-impact-open-demo-blocker-r1-f3).
3. Select **Nouveau triage**, attach [sysmon_benign_admin.json](../../data/samples/sysmon_benign_admin.json) in the chat box, and submit. Show **PROBABLEMENT LÉGITIME** and explain that the scheduled administration script and account still need verification.
4. Select **Nouveau triage**, then paste and submit the [network JSON sample](../../data/samples/sysmon_network_unknown.json). Show **PREUVES INSUFFISANTES**, the French abstention reason, and empty hypotheses and sources. The network event remains visible in observed facts.
5. Reopen the PowerShell conversation from sidebar history. Ask **« Quelles preuves manquent ? »**. The answer repeats the evidence gaps from that report. Show that the report is still available in the conversation without resubmitting the alert.
6. Paste `{"EventID":` and submit. Show **JSON invalide**. Ask the follow-up again to verify that the existing report still works.

## English walkthrough

1. Open a fresh browser session. In **Settings**, select **English** under **Language**, source `sysmon`, and **EN** under **Report language**. Confirm English labels and a fresh **Alert queue**.
2. Triage the Sysmon 1 row for `WS-LAB-042.lab.local`. Show **NEEDS INVESTIGATION**, the Word → PowerShell observation, and candidate `T1059.001` at medium confidence. Show the analyst review requirement. When the impact field appears, say the EN sentence from the [presenter note](#presenter-note-powershell-impact-open-demo-blocker-r1-f3).
3. Select **New triage**, attach `sysmon_benign_admin.json`, and submit. Show **PROBABLY LEGITIMATE** and identify what would confirm the expected administration activity.
4. Select **New triage**, paste `sysmon_network_unknown.json`, and submit. Show **INSUFFICIENT EVIDENCE**, the English abstention reason, observed network facts, and empty hypotheses and sources.
5. Reopen the PowerShell report from history. Ask **“What evidence is missing?”**. Compare the meaning and cited sources with the French walkthrough.
6. Paste `{"EventID":` and submit. Show **Invalid JSON**, then repeat the follow-up to confirm recovery.

Use the contents of the sample file for pasting. The UI accepts the full sample envelope or its inner `alert` object and uses the source and report language selected in Settings. The interface language controls labels. Reports and answers retain the language selected when submitted. Use separate sessions for the two walkthroughs. The report language option **FR + EN** displays both variants. Stable facts, technique IDs, confidence, abstention and source IDs should agree across languages. Timestamps and report IDs may differ.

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

[S6-12 (#67)](https://github.com/nine11-tech/soc-rag-assistant/issues/67) tracks independent fresh-clone reproduction. The [successful Compose run](https://github.com/nine11-tech/soc-rag-assistant/actions/runs/47717772604) on revision `da38eb3` verifies automated startup, both health endpoints, and a simulated PowerShell request with analyst approval required. The [quality workflow](https://github.com/nine11-tech/soc-rag-assistant/actions/runs/47717772587) also passed on that revision. These are existing CI results. Two rehearsals ran in simulated mode on `7aca39d`. See the [rehearsal log](#rehearsal-log) for results and open findings. The independent reproduction is pending.

- [ ] Record the candidate SHA, versions, free ports, mode, and time budget. Run preflight and save its outputs.
- [ ] Rehearsal 1. Complete both language walkthroughs in fresh sessions, including history, upload, paste, and follow-up. Run both controlled API checks and confirm a successful UI recovery.
- [ ] Rehearsal 2. Repeat both walkthroughs in fresh sessions. Then make the app unavailable, disconnect networking, and switch to the offline copy. Verify all five scripted steps remain presentable.
- [ ] Compare outcomes across languages and runs. Record deviations and repeat affected steps after any correction.
- [ ] Ask a second operator to reproduce setup from a clean checkout and record their own result for S6-12. Keep automated smoke, rehearsal, and independent reproduction evidence attributable to their respective runs.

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

Findings are open, have no owner yet, and are not fixed in this change.

| ID | Finding |
| --- | --- |
| R1-F1 | The UI error banner shows **JSON invalide :** with an empty detail. |
| R1-F2 | The follow-up **« Quelles preuves manquent ? »** returns a generic answer. It lists image, command line, and parent as missing although the PowerShell report uses them. The walkthrough expects report-specific gaps. |
| R1-O1 | The simulated LSASS template calls `rundll32.exe` a "non-system process". This affects simulated text only. |
| R1-F3 | **Blocking for the final presentation**, issue [#124](https://github.com/nine11-tech/soc-rag-assistant/issues/124), owner unassigned (lead to assign). Gate: fixed at source, then FR/EN UI retest by integration. The fake PowerShell report claims "arbitrary code execution on the host" in FR and EN. The process and command-line evidence shows that Word started PowerShell with an encoded argument. It does not show that the encoded payload ran or what it did. Recommendation 1 asks to decode and analyse the command in an isolated environment but does not require static, non-executing analysis. The fix belongs to the `FakePipeline` owner and is outside this docs change. Until it lands, use the [presenter note](#presenter-note-powershell-impact-open-demo-blocker-r1-f3) in internal rehearsals only. |

### Local harness troubleshooting

During review, the host's in-process request to `/health` timed out while waiting for AnyIO worker dispatch. The same five-second diagnostic deadline reproduced a timeout with a standalone `anyio.to_thread.run_sync` call and with a minimal FastAPI synchronous route, both without SOC code. A minimal asynchronous route returned HTTP 200. This isolates the symptom to the host's worker-thread harness. The host used Python 3.14.10 and FastAPI 0.143.3, while the repository pins Python 3.12.16 and FastAPI 0.146.0 in its [test environment](../../infra/README.md). The diagnostic does not establish which host dependency caused the stall.

Keep the existing test and application timeouts. Use the pinned environment and existing tests for acceptance. A synchronous verification shim can confirm response content during diagnosis, but the Compose health endpoints and standard tests still need to run through their normal paths for rehearsal evidence.

## Pending real-mode acceptance

Before presenting live RAG, wait for the [PR #117 gate](https://github.com/nine11-tech/soc-rag-assistant/pull/117) and S4-07 integration to clear, then verify the merged candidate. The [S4-07 deployment guide at the audited checkout](https://github.com/nine11-tech/soc-rag-assistant/blob/e4ebae1a48e1a87373517251fe9a78e77bf8fe8d/docs/runbooks/real-deployment.md) describes the separate runtime. Verify the pinned local model, embedding assets, validated active index, and corpus revisions on the demo machine. Check health, readiness, and actual pipeline versions. Keep separate evidence for real-mode execution.

Requalify the three cases on that candidate, including source provenance, FR/EN meaning, analyst approval, an evidence-bounded suspicious result, a proportionate benign assessment, and deterministic abstention without per-request inference where applicable. Confirm the exact language and scope of follow-up support on the candidate, along with deadlines, controlled errors, and fallback behavior. Record end-to-end timings on the demo machine and rehearse the real-mode workflow and fallback before presenting it. Simulated verdicts and timings are expectations for this runbook's baseline.
