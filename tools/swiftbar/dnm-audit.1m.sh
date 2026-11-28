#!/bin/bash
# <xbar.title>dnm-audit</xbar.title>
# <xbar.version>1.0</xbar.version>
# <xbar.desc>Manual local code reviews with run status and optional snapshots.</xbar.desc>
# <swiftbar.refreshOnOpen>true</swiftbar.refreshOnOpen>

set -u
umask 077
export PATH="/opt/homebrew/bin:/usr/local/bin:${PATH:-/usr/bin:/bin}"
export LC_ALL=C

env_file=${XDG_CONFIG_HOME:-$HOME/.config}/dnm-audit/swiftbar.env
if [ -f "$env_file" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            DNM_AUDIT_REPO=*|DNM_AUDIT_PYTHON=*|DNM_AUDIT_SNAPSHOT_DIR=*|XDG_STATE_HOME=*)
                key=${line%%=*}
                value=${line#*=}
                ;;
            *) continue ;;
        esac
        if printenv "$key" >/dev/null; then continue; fi
        case "$value" in
            '~'|'$HOME') value=$HOME ;;
            '~/'*) value=$HOME/${value:2} ;;
            '$HOME/'*) value=$HOME/${value:6} ;;
        esac
        export "$key=$value"
    done < "$env_file"
fi

plugin=${BASH_SOURCE[0]}
while [ -L "$plugin" ]; do
    directory=$(cd -P "$(dirname "$plugin")" && pwd) || exit 1
    target=$(readlink "$plugin") || exit 1
    case "$target" in
        /*) plugin=$target ;;
        *) plugin=$directory/$target ;;
    esac
done
plugin=$(cd -P "$(dirname "$plugin")" && pwd)/$(basename "$plugin")
repo=${DNM_AUDIT_REPO:-$(cd "$(dirname "$plugin")/../.." && pwd)}
python=${DNM_AUDIT_PYTHON:-python3}
state=${XDG_STATE_HOME:-$HOME/.local/state}/dnm-audit
mkdir -p "$state" || exit 1

read_state() {
    if [ -f "$state/$1" ]; then
        cat "$state/$1"
    fi
}

write_state() {
    printf '%s\n' "$2" > "$state/.$1.$$" && mv "$state/.$1.$$" "$state/$1"
}

quote() {
    local value=$1
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    printf '"%s"' "$value"
}

config_field() {
    "$python" -B - "$repo" "$1" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from dnm_audit.config import DB_PATH, REPOS
if sys.argv[2] == "db":
    print(DB_PATH)
else:
    for repo in REPOS:
        name = repo["name"]
        if Path(repo["path"]).exists() and not any(c in name for c in "\r\n"):
            print(name)
PY
}

running() {
    local pid identity current group
    pid=$(read_state pid)
    identity=$(read_state process_start)
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    [ -n "$identity" ] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    current=$(ps -p "$pid" -o lstart= 2>/dev/null)
    group=$(ps -p "$pid" -o pgid= 2>/dev/null | tr -d ' ')
    [ "$current" = "$identity" ] && [ "$group" = "$pid" ]
}

action() {
    local label=$1 argument index=1
    shift
    printf '%s | bash=%s terminal=false refresh=true' "$label" "$(quote "$plugin")"
    for argument in "$@"; do
        printf ' param%s=%s' "$index" "$(quote "$argument")"
        index=$((index + 1))
    done
    printf '\n'
}

snapshot_cleanup() {
    local workspace=$1
    rm -f "$workspace/state.db" "$workspace/state.db-wal" \
        "$workspace/state.db-shm" "$workspace/state.db-journal" || return 1
    rmdir "$workspace"
}

snapshot() {
    local directory db stamp workspace temporary destination quoted count file name
    directory=${DNM_AUDIT_SNAPSHOT_DIR:-}
    [ -n "$directory" ] || return 0
    db=$(config_field db) || return 1
    [ -f "$db" ] || { printf 'Snapshot source database is missing: %s\n' "$db"; return 1; }
    mkdir -p "$directory" || return 1
    directory=$(cd "$directory" && pwd) || return 1
    stamp=$(date -u '+%Y%m%dT%H%M%S')
    destination=$directory/state-$stamp-$$.db
    workspace=$(mktemp -d "$state/snapshot.XXXXXX") || return 1
    temporary=$workspace/state.db
    quoted=$(quote "$temporary")
    if ! sqlite3 "$db" '.timeout 5000' ".backup $quoted"; then
        snapshot_cleanup "$workspace"
        return 1
    fi
    if [ "$(sqlite3 "$temporary" 'PRAGMA journal_mode=DELETE;')" != delete ]; then
        snapshot_cleanup "$workspace"
        return 1
    fi
    if [ "$(sqlite3 "$temporary" 'PRAGMA quick_check;')" != ok ]; then
        snapshot_cleanup "$workspace"
        return 1
    fi
    if ! "$python" -B - "$temporary" "$destination" <<'PY'
import errno
import os
import sys
try:
    os.replace(sys.argv[1], sys.argv[2])
except OSError as exc:
    if exc.errno == errno.EXDEV:
        print("Snapshot state and destination must be on the same filesystem for atomic publication.", file=sys.stderr)
    else:
        print(f"Snapshot publication failed: {exc}", file=sys.stderr)
    sys.exit(1)
PY
    then
        snapshot_cleanup "$workspace"
        return 1
    fi
    snapshot_cleanup "$workspace" || return 1
    write_state last_snapshot "$destination" || return 1
    set --
    for file in "$directory"/state-*.db; do
        name=${file##*/}
        if [[ $name =~ ^state-[0-9]{8}T[0-9]{6}-[0-9]+[.]db$ ]] && [ -f "$file" ] && [ ! -L "$file" ]; then
            set -- "$@" "$file"
        fi
    done
    count=$#
    while [ "$count" -gt 10 ]; do
        rm -f "$1" || return 1
        shift
        count=$((count - 1))
    done
}

notify() {
    osascript - "$1" "$2" <<'APPLESCRIPT'
on run argv
    display notification (item 2 of argv) with title (item 1 of argv)
end run
APPLESCRIPT
}

finish() {
    local code=$1 finished findings deferred oversized report result notification
    trap - EXIT
    trap '' TERM INT HUP
    findings=$(awk '/^  Findings: [0-9]+$/{total += $2} END{print total+0}' "$state/last.log")
    deferred=$(awk '/^  Deferred: [0-9]+$/{total += $2; seen=1} END{if (seen) print total+0}' "$state/last.log")
    oversized=$(awk '/^  Oversized: [0-9]+$/{total += $2; seen=1} END{if (seen) print total+0}' "$state/last.log")
    report=$(awk '/^  Report: /{sub(/^  Report: /, ""); path=$0} /^Digest: /{sub(/^Digest: /, ""); path=$0} END{print path}' "$state/last.log")
    write_state last_review_exit "$code"
    if [ "$code" -eq 0 ] && ! snapshot; then
        printf 'Snapshot failed after a successful review.\n'
        code=1
    fi
    finished=$(date '+%Y-%m-%dT%H:%M:%S%z')
    case "$code" in 0) result=ok ;; 3) result=skipped ;; *) result=failed ;; esac
    write_state last_exit "$code"
    write_state last_finish "$finished"
    write_state last_findings "$findings"
    write_state last_deferred "$deferred"
    write_state last_oversized "$oversized"
    write_state last_report "$report"
    write_state last_log "$state/last.log"
    write_state last_result "$result"
    rm -f "$state/pid" "$state/process_start"
    notification=$result
    [ "$result" != ok ] || notification=done
    notify "dnm-audit $notification" "$finished, $findings findings, exit $code" || true
    exit "$code"
}

run() {
    exec > "$state/last.log" 2>&1
    write_state pid "$$"
    write_state process_start "$(ps -p "$$" -o lstart=)"
    write_state start_time "$(date +%s)"
    trap 'finish $?' EXIT
    trap 'exit 143' TERM HUP
    trap 'exit 130' INT
    if [ -n "${DNM_AUDIT_COMMAND:-}" ]; then
        "$DNM_AUDIT_COMMAND" --llm gemma --local-only "$@"
    else
        "$python" -B "$repo/dnm-audit" --llm gemma --local-only "$@"
    fi
    exit "$?"
}

start() {
    if running; then
        printf 'A review is already running.\n' >&2
        return 3
    fi
    "$python" -B - "$plugin" "$state" "$@" <<'PY'
import fcntl
import os
import sys
lock = os.open(os.path.join(sys.argv[2], "run.lock"), os.O_CREAT | os.O_RDWR, 0o600)
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print("A review is already running.", file=sys.stderr)
    sys.exit(3)
os.set_inheritable(lock, True)
if os.fork():
    sys.exit(0)
os.setsid()
os.environ["DNM_AUDIT_RUN_PID"] = str(os.getpid())
null = os.open(os.devnull, os.O_RDWR)
for descriptor in (0, 1, 2):
    os.dup2(null, descriptor)
os.execv("/bin/bash", ["bash", sys.argv[1], "_run", *sys.argv[3:]])
PY
}

menu() {
    local elapsed started result lens name names deferred oversized
    if running; then
        started=$(read_state start_time)
        case "$started" in ''|*[!0-9]*) started=$(date +%s) ;; esac
        elapsed=$(( $(date +%s) - started ))
        printf 'dnm-audit running %dm %02ds\n' "$((elapsed / 60))" "$((elapsed % 60))"
        printf '%s\n' '---'
        action 'Stop review' stop
    else
        result=$(read_state last_result)
        printf 'dnm-audit %s\n---\n' "${result:-idle}"
        action "Start: all repos, today's lens" start
        printf 'Start with lens\n'
        for lens in architecture duplication complexity interfaces resilience; do
            action "--$lens" start --lens "$lens"
        done
        printf 'Start for one repo\n'
        if names=$(config_field repos 2> "$state/config.log"); then
            while IFS= read -r name; do
                [ -n "$name" ] || continue
                printf -- '--%s\n' "${name//|/ }"
                action "----Today's lens" start --repo "$name"
                for lens in architecture duplication complexity interfaces resilience; do
                    action "----$lens" start --repo "$name" --lens "$lens"
                done
            done <<< "$names"
        else
            printf '%s\n' '--Configuration unavailable, check config.log'
        fi
    fi
    printf '%s\n' '---'
    printf 'Last run: %s\n' "$(read_state last_finish)"
    printf 'Findings: %s\n' "$(read_state last_findings)"
    deferred=$(read_state last_deferred)
    oversized=$(read_state last_oversized)
    if [ -n "$deferred" ]; then printf 'Deferred: %s\n' "$deferred"; fi
    if [ -n "$oversized" ]; then printf 'Oversized: %s\n' "$oversized"; fi
    printf 'Exit code: %s\n' "$(read_state last_exit)"
    if [ -f "$(read_state last_report)" ]; then action 'Open last report' open-report; fi
    if [ -f "$state/last.log" ]; then action 'Open log' open-log; fi
}

validate_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --repo) [ "$#" -ge 2 ] && [ -n "$2" ] || return 2; shift 2 ;;
            --lens)
                [ "$#" -ge 2 ] || return 2
                case "$2" in architecture|duplication|complexity|interfaces|resilience) ;; *) return 2 ;; esac
                shift 2 ;;
            *) return 2 ;;
        esac
    done
}

case "${1:-menu}" in
    menu) menu ;;
    start|_run)
        operation=$1
        shift
        validate_args "$@" || exit 2
        if [ "$operation" = start ]; then
            start "$@"
        else
            [ "${DNM_AUDIT_RUN_PID:-}" = "$$" ] || exit 2
            run "$@"
        fi
        ;;
    stop)
        if running; then kill -TERM -- "-$(read_state pid)"; else printf 'No owned review is running.\n'; fi
        ;;
    open-report) report=$(read_state last_report); [ -f "$report" ] && open "$report" ;;
    open-log) [ -f "$state/last.log" ] && open "$state/last.log" ;;
    *) printf 'Unknown action.\n' >&2; exit 2 ;;
esac
