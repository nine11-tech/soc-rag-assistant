#!/usr/bin/env bash
# S5-13 (#54) offline retest runner.
#
# Runs the security and robustness test groups (A to F) in the project image
# and the CI quality steps (G) in the tools image, always with --network none.
# Every result is written to --out; nothing is written to the repository.
# A failure never stops the run and is never hidden: the script goes on with
# the next group and exits non-zero at the end if any group or step failed.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: scripts/retest.sh --image IMAGE --tools-image IMAGE --out DIR

  --image         project image (built from this commit with: docker build .)
  --tools-image   tools image (same pinned base + requirements-dev.txt, see
                  reports/retest-log.md)
  --out           new or empty output directory, outside the repository

Both images are resolved to their image ID first; every docker run uses the ID,
so a tag moved during the run cannot change what is tested. There is no
default image: a tag such as ":local" is mutable and must be chosen on purpose.

The working tree must be pristine: no staged, unstaged, untracked or ignored
file (check with: git status --ignored; preview a cleanup with: git clean -xdn).
The repository is mounted read-only, and the same state is checked after the run.

Groups: A schemas, B injection, C api-errors, D mitre, E fix-regressions,
F full suite (as CI), G quality (pip check, ruff check, ruff format --check, mypy).
Exit code 0 only if every group and step passed; 1 if any failed; 2 on usage
or setup errors.
USAGE
}

# ---------------------------------------------------------------------------
# Setup (strict: any error here stops the script before a test runs)
# ---------------------------------------------------------------------------

IMAGE_ARG=""
TOOLS_ARG=""
OUT_ARG=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --image) IMAGE_ARG="${2:-}"; shift 2 ;;
        --tools-image) TOOLS_ARG="${2:-}"; shift 2 ;;
        --out) OUT_ARG="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

if [ -z "$IMAGE_ARG" ] || [ -z "$TOOLS_ARG" ] || [ -z "$OUT_ARG" ]; then
    echo "Stop: --image, --tools-image and --out are required" >&2
    usage >&2
    exit 2
fi

# Run from the repository root: the root is what gets mounted as /app.
REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

# Pristine tree only: every input of the run is the commit itself. Ignored
# files count too (caches, .pyc, local data could change what is tested).
# Checked before anything else, so a refused run needs no Docker.
STATUS_BEFORE="$(git status --porcelain=v1 --untracked-files=all --ignored)"
if [ -n "$STATUS_BEFORE" ]; then
    echo "Stop: the working tree is not pristine (tracked, untracked or ignored changes):" >&2
    echo "$STATUS_BEFORE" >&2
    echo "Preview a cleanup with: git clean -xdn" >&2
    exit 2
fi

# The output directory must be new or empty and outside the repository,
# so the run never changes the tree it tests.
OUT="$(realpath -m "$OUT_ARG")"
case "$OUT/" in
    "$(pwd -P)/"*) echo "Stop: --out must be outside the repository ($OUT)" >&2; exit 2 ;;
esac
mkdir -p "$OUT"
if [ -n "$(ls -A "$OUT")" ]; then
    echo "Stop: --out is not empty ($OUT)" >&2
    exit 2
fi

IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE_ARG")"
TOOLS_ID="$(docker image inspect --format '{{.Id}}' "$TOOLS_ARG")"

# Same docker run prefix for every step. HOME=/tmp: the host user has no home
# in the image. --pull never: only the local image ID is used. The repository
# is mounted read-only (:ro); PYTHONDONTWRITEBYTECODE=1 and the /tmp caches
# below keep every write inside the container's /tmp.
# docker_cmd IMAGE ARGS... fills DOCKER_CMD; the same array is recorded in
# command.txt and executed, so the record is exactly what ran.
DOCKER_CMD=()
docker_cmd() {
    local image="$1"
    shift
    DOCKER_CMD=(docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1
        --network none --pull never -v "$PWD":/app:ro -w /app "$image" "$@")
}
docker_run() {
    docker_cmd "$@"
    "${DOCKER_CMD[@]}"
}

{
    echo "date: $(date '+%Y-%m-%dT%H:%M:%S%z (%Z)')"
    echo "operator: $(id -un)"
    echo "source_sha: $(git rev-parse HEAD)"
    echo "source_branch: $(git branch --show-current)"
    echo "project_image: $IMAGE_ARG"
    echo "project_image_id: $IMAGE_ID"
    echo "tools_image: $TOOLS_ARG"
    echo "tools_image_id: $TOOLS_ID"
    echo "docker: $(docker version --format 'client {{.Client.Version}}, server {{.Server.Version}}')"
    echo "project_image_python: $(docker_run "$IMAGE_ID" python --version 2>&1)"
    echo "tools_image_python: $(docker_run "$TOOLS_ID" python --version 2>&1)"
} > "$OUT/run.txt"
# Written in the same format as git-status-after.txt (empty file for a clean
# tree), so the two files compare equal when the run changed nothing.
if [ -n "$STATUS_BEFORE" ]; then
    printf '%s\n' "$STATUS_BEFORE"
fi > "$OUT/git-status-before.txt"
cat "$OUT/run.txt"

# ---------------------------------------------------------------------------
# Test selections (paths and node IDs only: no -k, no deselect, no skip flags)
# ---------------------------------------------------------------------------

A_SCHEMAS=(
    tests/contracts
    tests/integration/test_sysmon_contract_flow.py
    tests/ui/test_report_language_parity.py
    tests/test_normalized_alert.py
    tests/api/test_normalized_alerts.py
    tests/test_i18n_parity.py
)
B_INJECTION=(
    tests/adversarial/log_prompt_injection
    tests/adversarial/red_team_campaign
    tests/ui/test_unsafe_html_static.py
    tests/ui/test_hostile_rendering.py
    tests/test_chat_api.py::test_question_is_data_not_instructions
    tests/generation/test_report_prompts.py::test_build_report_prompt_separates_trusted_and_untrusted_sections
    tests/generation/test_report_prompts.py::test_injection_text_stays_inside_observed_facts
    tests/generation/test_compact.py::test_input_instructions_cannot_alter_schema_or_system_prompt
    tests/generation/test_compact.py::test_unrelated_reference_and_injected_message_cannot_authorize_hypothesis
    tests/test_query_builder.py::test_untrusted_instruction_like_text_stays_a_quoted_data_value
    tests/generation/test_evaluation_script.py::test_prompt_text_is_separate_from_untrusted_alert_data
)
C_API_ERRORS=(
    tests/api/test_invalid_inputs.py
    tests/api/test_lone_surrogate.py
    tests/api/test_body_replay.py
    tests/ui/test_input_validation.py
    tests/api/test_normalized_alerts.py::test_invalid_fixture_is_refused_without_echo
    tests/api/test_retrieve.py::test_errors_never_echo_the_input
    tests/api/test_triage_orchestrator.py::test_invalid_input_raises_value_error_without_echo
    tests/test_observability.py
)
D_MITRE=(
    tests/test_mitre_ids.py
    tests/security/test_candidate_mappings.py
    tests/api/test_compact_confidence.py
    tests/integration/test_compact_mixed_candidates.py
    tests/test_api.py::test_invalid_mitre_id_is_rejected
    tests/generation/test_report.py::test_invalid_mitre_pattern_is_rejected
    tests/generation/test_report.py::test_unknown_mitre_id_is_rejected_even_with_a_valid_pattern
    tests/generation/test_report.py::test_fabricated_technique_name_is_rejected
    tests/api/test_analysis_wiring.py::test_pinned_validator_rejects_technique_with_matching_reference
    tests/generation/test_report_prompts.py::test_mitre_pattern_survives_llamacpp_grammar_conversion
    tests/generation/test_compact.py::test_prose_unknown_ids_and_field_names_cannot_be_used_as_evidence
    tests/generation/test_compact.py::test_retrieved_snippet_cannot_authorize_a_technique
    tests/generation/test_compact.py::test_access_confidence_cap_is_case_and_alias_independent
    tests/generation/test_compact.py::test_lsass_cap_applies_by_technique_with_other_techniques_authorized
    tests/generation/test_compact.py::test_mixed_technique_schema_confidence_matrix
    tests/retrieval/test_no_evidence.py::test_attack_id_in_alert_telemetry_does_not_authorize
    tests/retrieval/test_no_evidence.py::test_attack_id_suffixes_are_not_confused
    tests/test_claim_annotations.py::test_pinned_digest_matches_the_repository_source_manifest
    tests/test_ui_helpers.py::test_mitre_url
    tests/test_ui_helpers.py::test_invalid_mitre_id_is_never_put_in_a_suggestion
    tests/api/test_fake_pipeline_mitre_allow_list.py
)
E_FIX_REGRESSIONS=(
    tests/api/test_powershell_fake_report.py
    tests/test_pipeline.py
    tests/test_conversation.py
    tests/test_run_benchmark.py
    tests/test_run_benchmark_endpoint.py
)

# ---------------------------------------------------------------------------
# Runs (not strict: every failure is recorded, then the next step runs)
# ---------------------------------------------------------------------------
set +e

FAILED=0
ROWS=()

# run_step NAME IMAGE_ID ARGS... : run one command in the image and record
# the exact command, the exit code, the raw log and, for pytest, the summary
# line and the short test summary (skips, failures, errors).
run_step() {
    local name="$1" image="$2"
    shift 2
    local dir="$OUT/$name"
    mkdir -p "$dir"

    docker_cmd "$image" "$@"
    {
        printf '%q' "${DOCKER_CMD[0]}"
        printf ' %q' "${DOCKER_CMD[@]:1}"
        printf '\n'
    } > "$dir/command.txt"

    echo "== $name"
    "${DOCKER_CMD[@]}" > "$dir/raw.log" 2>&1
    local code=$?
    echo "$code" > "$dir/exit_code.txt"

    local summary="" skips=0 notes=""
    case " $* " in
        *" pytest "*)
            # Final pytest line, e.g. "120 passed, 2 skipped in 3.10s".
            summary="$(grep -E '([0-9]+ (passed|failed|errors?|skipped|xfailed|xpassed|deselected)|no tests ran)\b.* in [0-9.]+s' "$dir/raw.log" \
                | tail -n 1 | sed -E 's/^=+ //; s/ =+$//')"
            grep -E '^(SKIPPED|XFAIL|XPASS|FAILED|ERROR) ' "$dir/raw.log" > "$dir/short-summary.txt"
            grep -E '^SKIPPED ' "$dir/raw.log" > "$dir/skips.txt"
            skips="$(grep -cE '^SKIPPED ' "$dir/raw.log")"
            # A missing node ID makes pytest exit 4 ("ERROR: not found"):
            # it is a failure of the group, never a skip.
            if grep -qE '^ERROR: (not found|file or directory not found)' "$dir/raw.log"; then
                notes="NODE ID OR PATH NOT FOUND"
                grep -E '^ERROR: |^\(no match in any of' "$dir/raw.log" > "$dir/not-found.txt"
            fi
            ;;
        *)
            summary="$(tail -n 1 "$dir/raw.log")"
            ;;
    esac
    [ -n "$summary" ] || summary="(no summary line, see raw.log)"
    echo "$summary" > "$dir/summary.txt"

    local result="pass"
    if [ "$code" -ne 0 ]; then
        result="FAIL"
        FAILED=1
    fi
    [ -z "$notes" ] || result="$result ($notes)"
    echo "   exit $code: $summary"

    local log_sha
    log_sha="$(sha256sum "$dir/raw.log" | cut -d' ' -f1)"
    ROWS+=("| $name | \`$name/command.txt\` | $code | $result: $summary | $skips | \`$log_sha\` |")
}

PYTEST=(python -m pytest -p no:cacheprovider -ra)

run_step A-schemas "$IMAGE_ID" "${PYTEST[@]}" "${A_SCHEMAS[@]}"
run_step B-injection "$IMAGE_ID" "${PYTEST[@]}" "${B_INJECTION[@]}"
run_step C-api-errors "$IMAGE_ID" "${PYTEST[@]}" "${C_API_ERRORS[@]}"
run_step D-mitre "$IMAGE_ID" "${PYTEST[@]}" "${D_MITRE[@]}"
run_step E-fix-regressions "$IMAGE_ID" "${PYTEST[@]}" "${E_FIX_REGRESSIONS[@]}"
# F: the whole suite, as CI runs it (pytest -q, plus -ra for the skip reasons).
run_step F-full-suite "$IMAGE_ID" "${PYTEST[@]}" -q

# G: the CI quality steps, offline, in the tools image. Caches go to /tmp in
# the container so nothing is written to the repository.
run_step G1-pip-check "$TOOLS_ID" pip check
run_step G2-ruff-check "$TOOLS_ID" env RUFF_CACHE_DIR=/tmp/ruff-cache ruff check src tests scripts
run_step G3-ruff-format "$TOOLS_ID" env RUFF_CACHE_DIR=/tmp/ruff-cache ruff format --check
run_step G4-mypy "$TOOLS_ID" env MYPY_CACHE_DIR=/tmp/mypy-cache mypy src tests

# The run must leave the working tree exactly as it found it.
git status --porcelain=v1 --untracked-files=all --ignored > "$OUT/git-status-after.txt"
TREE_NOTE="unchanged"
if ! cmp -s "$OUT/git-status-before.txt" "$OUT/git-status-after.txt"; then
    TREE_NOTE="CHANGED by the run (see git-status-after.txt)"
    FAILED=1
fi
echo "working tree after the run: $TREE_NOTE" >> "$OUT/run.txt"

# ---------------------------------------------------------------------------
# Markdown summary (ready to paste into reports/retest-log.md)
# ---------------------------------------------------------------------------
{
    echo "| Group | Command (file in output dir) | Exit code | Result and counts | Skips | Raw log SHA256 |"
    echo "| --- | --- | --- | --- | --- | --- |"
    printf '%s\n' "${ROWS[@]}"
    echo
    echo "Working tree after the run: $TREE_NOTE."
    echo
    echo "Skip reasons (pytest -ra):"
    echo
    for skip_file in "$OUT"/*/skips.txt; do
        [ -s "$skip_file" ] || continue
        group="$(basename "$(dirname "$skip_file")")"
        while IFS= read -r line; do
            echo "- $group: \`$line\`"
        done < "$skip_file"
    done
} > "$OUT/summary.md"

# Checksums of every output file (relative paths): computed first, then
# written, so the list never reads the file it is writing.
SUMS="$(cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum)"
printf '%s\n' "$SUMS" > "$OUT/SHA256SUMS"

echo
cat "$OUT/summary.md"
echo
echo "Output: $OUT"
if [ "$FAILED" -ne 0 ]; then
    echo "Result: at least one group or step FAILED"
    exit 1
fi
echo "Result: every group and step passed"
exit 0
