#!/usr/bin/env bash
# Lifecycle for the single real project on the local, rootful Docker daemon.
set -euo pipefail
umask 077

project=soc-rag-assistant-real
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
lock_dir=/run/lock/soc-rag-assistant-real
llm_image=ghcr.io/ggml-org/llama.cpp@sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280
app_image=soc-rag-assistant-real:local

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

case "${1:-}" in
    start|status|shutdown|recover) [[ $# == 1 ]] || fail "Expected one lifecycle command." ;;
    *) fail "Usage: $0 {start|status|shutdown|recover}" ;;
esac

# Lock the directory inode itself. Never unlink it, even after shutdown.
mkdir -m 0700 -- "$lock_dir" 2>/dev/null || :
[[ -d "$lock_dir" && ! -L "$lock_dir" && -O "$lock_dir" ]] ||
    fail "Cannot use the real deployment lock; use the same host operator account."
if [[ -n ${SOC_REAL_LOCK_FD:-} ]]; then
    [[ "$SOC_REAL_LOCK_FD" =~ ^[0-9]+$ && "/proc/$$/fd/$SOC_REAL_LOCK_FD" -ef "$lock_dir" ]] ||
        fail "Invalid inherited lifecycle lease."
    flock -n "$SOC_REAL_LOCK_FD" || fail "Lifecycle lease is not exclusive."
else
    exec 9<"$lock_dir"
    flock -x 9
fi

model=${SOC_REAL_MODEL_FILE:-"$HOME/.cache/soc-rag-assistant/models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf"}
embedding=${SOC_REAL_EMBEDDING_CACHE:-"$HOME/.cache/soc-rag-assistant/chroma/onnx_models/all-MiniLM-L6-v2"}
report_generation=${SOC_REAL_REPORT_GENERATION:-full}
e2e_capture=${SOC_REAL_E2E_CAPTURE:-0}
initialization_bounded=${SOC_INITIALIZATION_BOUNDED:-0}
run_id=${SOC_REAL_RUN_ID:-unmanaged}
uid=$(id -u)
gid=$(id -g)
client_config=$(mktemp -d)
trap 'rmdir -- "$client_config"' EXIT

# Fixed local daemon and no user Compose or Docker proxy settings.
engine() {
    env -i PATH="$PATH" SOC_REAL_MODEL_FILE="$model" SOC_REAL_EMBEDDING_CACHE="$embedding" \
        SOC_REAL_UID="$uid" SOC_REAL_GID="$gid" SOC_REAL_REPORT_GENERATION="$report_generation" \
        SOC_REAL_E2E_CAPTURE="$e2e_capture" \
        SOC_INITIALIZATION_BOUNDED="$initialization_bounded" \
        SOC_REAL_RUN_ID="$run_id" \
        docker --config "$client_config" --host unix:///var/run/docker.sock "$@"
}

compose() {
    engine compose --env-file /dev/null --project-directory "$repo" \
        --project-name "$project" --file "$repo/compose.real.yaml" "$@"
}

project_containers() {
    engine ps --all --quiet --filter "label=com.docker.compose.project=$project"
}

list_volumes() {
    engine volume ls --format '{{.Name}}'
}

volume_present() {
    local key=$1 volumes=$2
    [[ $'\n'"$volumes"$'\n' == *$'\n'"${project}_${key}"$'\n'* ]]
}

verify_volume() {
    local key=$1 labels
    labels=$(engine volume inspect --format \
        '{{index .Labels "com.docker.compose.project"}}/{{index .Labels "com.docker.compose.volume"}}' \
        "${project}_${key}")
    [[ "$labels" == "$project/$key" ]] || fail "Refusing to use a volume with unexpected ownership."
}

require_canonical_path() {
    local resolved
    resolved=$(realpath -e -- "$1") || fail "Missing required asset: $1"
    [[ "$1" == "$resolved" ]] || fail "Use an absolute, symlink-free asset path: $1"
}

require_removed() {
    local containers
    containers=$(project_containers)
    [[ -z "$containers" ]] || fail "Real project containers still exist; runtime state retained."
}

stop_stack() {
    compose down --timeout 20
    require_removed
}

case "$1" in
    start)
        case "$report_generation" in
            full|compact) ;;
            *) fail "Report generation must be full or compact." ;;
        esac
        containers=$(project_containers)
        volumes=$(list_volumes)
        if [[ -n "$containers" ]] || volume_present reference "$volumes" ||
            volume_present runtime "$volumes"; then
            fail "Real deployment state already exists. Use status or coordinated recovery."
        fi
        [[ "$uid" != 0 ]] || fail "Start as the non-root model owner."
        security_options=$(engine info --format '{{json .SecurityOptions}}')
        [[ "$security_options" != *rootless* && "$security_options" != *userns* ]] ||
            fail "Real deployment requires rootful Docker without user namespace remapping."
        require_canonical_path "$model"
        [[ -f "$model" && -r "$model" && -O "$model" && -s "$model" ]] ||
            fail "The model must be a readable, nonempty regular file owned by the operator."
        for asset in "$embedding" "$repo/data/"{sources,normalized,chunks,index}; do
            require_canonical_path "$asset"
            [[ -d "$asset" ]] || fail "Expected an asset directory: $asset"
        done
        engine image inspect "$app_image" "$llm_image" >/dev/null
        compose up --detach --no-build --pull never --wait --wait-timeout 300
        ;;
    status)
        compose ps --all
        volumes=$(list_volumes)
        for key in reference runtime; do
            if volume_present "$key" "$volumes"; then
                verify_volume "$key"
                printf 'Retained deployment volume %s_%s\n' "$project" "$key"
            fi
        done
        ;;
    shutdown)
        stop_stack
        ;;
    recover)
        volumes=$(list_volumes)
        for key in reference runtime; do
            if volume_present "$key" "$volumes"; then
                verify_volume "$key"
            fi
        done
        stop_stack
        volumes=$(list_volumes)
        for key in reference runtime; do
            if volume_present "$key" "$volumes"; then
                verify_volume "$key"
                engine volume rm "${project}_${key}"
            fi
        done
        printf 'Real deployment reset. Use %s start to prepare fresh state.\n' "$0"
        ;;
esac
