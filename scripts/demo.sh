#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "${WIPGATE_BIN:-}" ]]; then
  WG=("${WIPGATE_BIN}")
elif [[ -x "${REPO_ROOT}/target/release/wipgate" ]]; then
  WG=("${REPO_ROOT}/target/release/wipgate")
elif command -v wipgate >/dev/null 2>&1; then
  WG=("$(command -v wipgate)")
else
  WG=(python3 -B "${REPO_ROOT}/python/wipgate.py")
fi

DEMO_ROOT="$(mktemp -d "/tmp/wipgate-demo.XXXXXX")"
trap 'rm -rf "${DEMO_ROOT}"' EXIT

WG_DIR="${DEMO_ROOT}/state"
SAMPLE_REPO="${DEMO_ROOT}/sample-app"

mkdir -p "${SAMPLE_REPO}/src"
git -C "${SAMPLE_REPO}" init -q
git -C "${SAMPLE_REPO}" config user.email "demo@example.com"
git -C "${SAMPLE_REPO}" config user.name "Demo User"

cat > "${SAMPLE_REPO}/src/cache.py" <<'PY'
import threading

GLOBAL_LOCK = threading.Lock()

def fetch(key):
    with GLOBAL_LOCK:
        return key
PY
git -C "${SAMPLE_REPO}" add .
git -C "${SAMPLE_REPO}" commit -q -m "Add global mutex lock around async cache"

cat > "${SAMPLE_REPO}/src/cache.py" <<'PY'
def fetch(key):
    return key
PY
git -C "${SAMPLE_REPO}" add .
git -C "${SAMPLE_REPO}" commit -q \
  -m 'Revert "Add global mutex lock around async cache"' \
  -m 'Caused p99 latency spikes (480ms vs 42ms baseline) under burst load.'
LATEST_SHA="$(git -C "${SAMPLE_REPO}" rev-parse HEAD)"

cat > "${DEMO_ROOT}/config.json" <<EOF
{
  "projects": ["app", "lib", "infra"],
  "meta_project": "infra",
  "blocked_projects": ["meta", "theories"],
  "allowed_repos": ["${SAMPLE_REPO}"],
  "wip_cap": 3,
  "meta_wip_cap": 1,
  "ttl_days": 14,
  "stale_warn_days": 7,
  "hint_cooldown_hours": 6,
  "require_independent_verifier": false,
  "language": "en"
}
EOF

echo "=== 1. Initialize workspace & seed day-one dead ends from git history ==="
"${WG[@]}" --dir "${WG_DIR}" init --config "${DEMO_ROOT}/config.json" --json
"${WG[@]}" --dir "${WG_DIR}" seed-git --project app --repo "${SAMPLE_REPO}" --json

echo ""
echo "=== 2. Unrelated prompt stays silent (Claude Code UserPromptSubmit hook) ==="
printf '{"session_id":"demo-1","cwd":"%s","prompt":"load the global config from disk"}\n' "${SAMPLE_REPO}" \
  | "${WG[@]}" --dir "${WG_DIR}" hook --format claude-code

echo ""
echo "=== 3. Paraphrased dead-end prompt triggers Priority-0 warning via stdin hook ==="
printf '{"session_id":"demo-2","cwd":"%s","prompt":"should we put a mutex lock on the async cache?"}\n' "${SAMPLE_REPO}" \
  | "${WG[@]}" --dir "${WG_DIR}" hook --format claude-code

echo ""
echo "=== 4. Fill 3 WIP slots -> 4th idea is blocked by SQLite trigger WIP_CAP_EXCEEDED ==="
H1="$("${WG[@]}" --dir "${WG_DIR}" new --project app --title "Add decorrelated jitter backoff" --mechanism "Bound retry backoff with decorrelated jitter under burst traffic" --json | python3 -B -c "import sys,json; print(json.load(sys.stdin)['id'])")"
H2="$("${WG[@]}" --dir "${WG_DIR}" new --project lib --title "Precompile tokenizer regexes" --mechanism "Hoist compiled regex objects out of hot loop" --json | python3 -B -c "import sys,json; print(json.load(sys.stdin)['id'])")"
H3="$("${WG[@]}" --dir "${WG_DIR}" new --project infra --title "Pool read-only SQLite handles" --mechanism "Reuse WAL read-only connection pool across workers" --json | python3 -B -c "import sys,json; print(json.load(sys.stdin)['id'])")"
echo "Opened 3 slots: ${H1}, ${H2}, ${H3}"
set +e
"${WG[@]}" --dir "${WG_DIR}" new --project app --title "Fourth speculative idea" --mechanism "Should abort because 3 WIP slots are already active" --json
echo "Exit code: $?"
set -e

echo ""
echo "=== 5. Try shipping without a passing benchmark -> blocked by SHIPPED_REQUIRES_RATCHET_PASS ==="
set +e
"${WG[@]}" --dir "${WG_DIR}" ship "${H1}" --repo "${SAMPLE_REPO}" --commit "${LATEST_SHA}" --never-when "Never use on strict single-writer FIFO queues" --json
echo "Exit code: $?"
set -e

echo ""
echo "Demo complete (cleaned up temporary directory)."
