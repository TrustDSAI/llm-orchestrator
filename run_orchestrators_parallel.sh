#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python}"
DEFAULT_CONCURRENCY=2
DEFAULT_TARGET_REPO_NAME="iTzHuGo/WebGoat"
DEFAULT_TARGET_REPO_URL="https://github.com/iTzHuGo/WebGoat.git"
DEFAULT_TARGET_LANGUAGE="Java / Spring Boot"
DEFAULT_RETRIES=5

usage() {
  cat <<'EOF'
Usage:
  ./run_orchestrators_parallel.sh -f jobs.txt [-j 2]
  ./run_orchestrators_parallel.sh [-j 2] 'CWE-79: ...|src/main/java/.../File.java|3'

Job format:
  CWE_ID|SOURCE_CONTEXT_FILE|TARGET_FILE_RELATIVE_TO_REPO_ROOT|RETRIES

Notes:
  - SOURCE_CONTEXT_FILE can be a path relative to this script or an absolute path.
  - TARGET_FILE should usually be relative to the target repo root, for example:
      src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java
  - If you include a path prefixed with the repo directory name, it will be normalized.
  - Each job runs in its own temporary clone, so jobs can run safely in parallel.
EOF
}

jobs_file=""
concurrency="$DEFAULT_CONCURRENCY"
declare -a job_specs=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -f|--file)
      jobs_file="${2:-}"
      shift 2
      ;;
    -j|--jobs)
      concurrency="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        job_specs+=("$1")
        shift
      done
      ;;
    *)
      job_specs+=("$1")
      shift
      ;;
  esac
done

if [[ -n "$jobs_file" ]]; then
  if [[ ! -f "$jobs_file" ]]; then
    echo "[!] Jobs file not found: $jobs_file" >&2
    exit 1
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" ]] && continue
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    job_specs+=("$line")
  done < "$jobs_file"
fi

if [[ ${#job_specs[@]} -eq 0 ]]; then
  usage
  exit 1
fi

if ! [[ "$concurrency" =~ ^[0-9]+$ ]] || [[ "$concurrency" -lt 1 ]]; then
  echo "[!] -j/--jobs must be a positive integer." >&2
  exit 1
fi

WORK_ROOT="$SCRIPT_DIR/.parallel-work"
LOG_ROOT="$SCRIPT_DIR/reports/parallel-logs"
mkdir -p "$WORK_ROOT" "$LOG_ROOT"

declare -a pids=()
declare -a labels=()
declare -a logs=()

normalize_relative_target_file() {
  local repo_dir_name="$1"
  local target_file="$2"
  target_file="${target_file#./}"
  target_file="${target_file#/}"
  if [[ "$target_file" == "$repo_dir_name/"* ]]; then
    target_file="${target_file#"$repo_dir_name/"}"
  fi
  printf '%s\n' "$target_file"
}

wait_for_slot() {
  while true; do
    local running_count=0
    mapfile -t running_jobs < <(jobs -pr)
    running_count="${#running_jobs[@]}"
    if (( running_count < concurrency )); then
      return 0
    fi
    sleep 2
  done
}

launch_job() {
  local spec="$1"
  local cwe_id source_context_file target_file retries repo_name repo_url target_language
  IFS='|' read -r cwe_id source_context_file target_file retries repo_name repo_url target_language <<< "$spec"

  cwe_id="${cwe_id:-}"
  source_context_file="${source_context_file:-}"
  target_file="${target_file:-}"
  retries="${retries:-$DEFAULT_RETRIES}"
  repo_name="${repo_name:-$DEFAULT_TARGET_REPO_NAME}"
  repo_url="${repo_url:-$DEFAULT_TARGET_REPO_URL}"
  target_language="${target_language:-$DEFAULT_TARGET_LANGUAGE}"

  if [[ -z "$cwe_id" || -z "$source_context_file" || -z "$target_file" ]]; then
    echo "[!] Invalid job spec: $spec" >&2
    return 1
  fi

  local repo_dir_name="${repo_name##*/}"
  local normalized_target_file
  normalized_target_file="$(normalize_relative_target_file "$repo_dir_name" "$target_file")"
  local normalized_source_context_file="$source_context_file"
  if [[ "$normalized_source_context_file" != /* && "$normalized_source_context_file" != [A-Za-z]:/* ]]; then
    normalized_source_context_file="$SCRIPT_DIR/${normalized_source_context_file#./}"
  fi

  local slug log_file job_dir job_repo_dir
  slug="$(printf '%s' "$cwe_id" | tr -cs 'A-Za-z0-9' '-' | sed 's/^-//; s/-$//')"
  log_file="$LOG_ROOT/${slug}_$(date +%Y%m%d_%H%M%S).log"
  job_dir="$(mktemp -d "$WORK_ROOT/${slug}.XXXXXX")"
  job_repo_dir="$job_dir/$repo_dir_name"

  echo "[*] Cloning $repo_name for $cwe_id into $job_repo_dir"
  git clone --depth 1 "$repo_url" "$job_repo_dir" >"$log_file" 2>&1

  echo "[*] Launching orchestrator for $cwe_id"
  (
    cd "$SCRIPT_DIR"
    "$PYTHON_BIN" orchestrator_hardcoded.py \
      --cwe-id "$cwe_id" \
      --source-context-file "$normalized_source_context_file" \
      --target-file "$job_repo_dir/$normalized_target_file" \
      --target-dir "$job_repo_dir" \
      --target-repo-name "$repo_name" \
      --target-repo-url "$repo_url" \
      --target-language "$target_language" \
      --retries "$retries"
  ) >>"$log_file" 2>&1 &

  local pid=$!
  pids+=("$pid")
  labels+=("$cwe_id")
  logs+=("$log_file")
  echo "[+] Started $cwe_id (pid=$pid, log=$log_file)"
}

for spec in "${job_specs[@]}"; do
  wait_for_slot
  launch_job "$spec"
done

exit_code=0
for idx in "${!pids[@]}"; do
  pid="${pids[$idx]}"
  label="${labels[$idx]}"
  log_file="${logs[$idx]}"

  if wait "$pid"; then
    echo "[+] Completed $label"
  else
    status=$?
    echo "[!] Failed $label with exit code $status"
    echo "    Log: $log_file"
    if [[ $exit_code -eq 0 ]]; then
      exit_code="$status"
    fi
  fi
done

exit "$exit_code"
