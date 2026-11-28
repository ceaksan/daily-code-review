import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

PLUGIN = Path(__file__).resolve().parents[1] / "tools/swiftbar/dnm-audit.1m.sh"
FAKE_REVIEW = """#!/usr/bin/env python3
import json, os, subprocess, sys, time
from pathlib import Path
root = Path(os.environ["FAKE_ROOT"])
with (root / "calls.jsonl").open("a") as out:
    out.write(json.dumps(sys.argv[1:]) + "\\n")
if os.environ.get("FAKE_HOLD"):
    child = subprocess.Popen([sys.executable, "-c", "import os,signal,time; from pathlib import Path; signal.signal(signal.SIGTERM, lambda *a: (Path(os.environ['FAKE_ROOT'], 'child-stopped').touch(), exit(0))); Path(os.environ['FAKE_ROOT'], 'child-ready').touch(); time.sleep(15)"])
    (root / "child-pid").write_text(str(child.pid))
    deadline = time.monotonic() + 15
    while not (root / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    child.terminate()
    child.wait()
report = root / "report with spaces.md"
report.write_text("Synthetic review\\n")
print("  Findings: 2")
print("  Findings: 3")
print("  Report: " + str(report))
print("Digest: " + str(report))
sys.exit(int(os.environ.get("FAKE_EXIT", "0")))
"""


def wait_for(predicate, timeout=6):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("Timed out waiting for fake plugin run")


@pytest.fixture
def plugin_env(tmp_path):
    repo = tmp_path / "repository with spaces"
    package = repo / "dnm_audit"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("")
    (package / "config.py").write_text(
        "from pathlib import Path\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "DB_PATH = ROOT / 'state.db'\n"
        "REPOS = [{'name': 'example repo', 'path': ROOT}, "
        "{'name': 'missing repo', 'path': ROOT / 'absent'}]\n"
    )
    fake = tmp_path / "fake-audit"
    fake.write_text(FAKE_REVIEW)
    fake.chmod(0o755)
    binaries = tmp_path / "bin"
    binaries.mkdir()
    for name, variable in (("osascript", "NOTIFY_LOG"), ("open", "OPEN_LOG")):
        tool = binaries / name
        tool.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> "${variable}"\n')
        tool.chmod(0o755)
    env = {
        **os.environ,
        "PATH": str(binaries) + os.pathsep + os.environ.get("PATH", ""),
        "DNM_AUDIT_REPO": str(repo),
        "DNM_AUDIT_COMMAND": str(fake),
        "DNM_AUDIT_PYTHON": sys.executable,
        "XDG_STATE_HOME": str(tmp_path / "state"),
        "FAKE_ROOT": str(tmp_path),
        "NOTIFY_LOG": str(tmp_path / "notifications"),
        "OPEN_LOG": str(tmp_path / "opened"),
    }
    env.pop("DNM_AUDIT_SNAPSHOT_DIR", None)
    yield env
    subprocess.run([str(PLUGIN), "stop"], env=env, capture_output=True, timeout=5)


def state(env):
    return Path(env["XDG_STATE_HOME"]) / "dnm-audit"


def call(env, *args, plugin=PLUGIN):
    return subprocess.run(
        [str(plugin), *args], env=env, capture_output=True, text=True, timeout=5
    )


def finished(env):
    wait_for(
        lambda: (
            (state(env) / "last_result").exists()
            and not (state(env) / "pid").exists()
            and Path(env["NOTIFY_LOG"]).exists()
        )
    )


def test_menu_and_symlink_resolution(plugin_env, tmp_path):
    repo = Path(plugin_env["DNM_AUDIT_REPO"])
    installed = repo / "tools/swiftbar/dnm-audit.1m.sh"
    installed.parent.mkdir(parents=True)
    shutil.copy2(PLUGIN, installed)
    link = tmp_path / "menu plugin.1m.sh"
    link.symlink_to(installed.relative_to(tmp_path))
    plugin_env.pop("DNM_AUDIT_REPO")
    result = call(plugin_env, plugin=link)
    assert result.returncode == 0
    assert result.stdout.startswith("dnm-audit idle\n---\n")
    assert "--example repo" in result.stdout
    assert "missing repo" not in result.stdout
    assert f'bash="{installed}"' in result.stdout
    for lens in (
        "architecture",
        "duplication",
        "complexity",
        "interfaces",
        "resilience",
    ):
        assert f"--{lens} |" in result.stdout
        assert f'param5="{lens}"' in result.stdout


@pytest.mark.parametrize("exit_code,result", [(0, "ok"), (7, "failed"), (3, "skipped")])
def test_run_outcomes_and_notification(plugin_env, exit_code, result):
    plugin_env["FAKE_EXIT"] = str(exit_code)
    assert (
        call(
            plugin_env, "start", "--repo", "example repo", "--lens", "architecture"
        ).returncode
        == 0
    )
    finished(plugin_env)
    current = state(plugin_env)
    assert (current / "last_exit").read_text().strip() == str(exit_code)
    assert (current / "last_result").read_text().strip() == result
    assert (current / "last_findings").read_text().strip() == "5"
    notification = "done" if result == "ok" else result
    assert "dnm-audit " + notification in Path(plugin_env["NOTIFY_LOG"]).read_text()
    args = json.loads((Path(plugin_env["FAKE_ROOT"]) / "calls.jsonl").read_text())
    assert args == [
        "--llm",
        "gemma",
        "--local-only",
        "--repo",
        "example repo",
        "--lens",
        "architecture",
    ]
    assert call(plugin_env).stdout.startswith("dnm-audit " + result + "\n")
    assert not (current / "last_snapshot").exists()
    assert call(plugin_env, "open-report").returncode == 0
    assert call(plugin_env, "open-log").returncode == 0
    opened = Path(plugin_env["OPEN_LOG"]).read_text()
    assert "report with spaces.md" in opened
    assert "last.log" in opened


def test_concurrent_start_and_stop_entire_group(plugin_env):
    plugin_env["FAKE_HOLD"] = "1"
    commands = [
        subprocess.Popen(
            [str(PLUGIN), "start"],
            env=plugin_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(2)
    ]
    for command in commands:
        command.communicate(timeout=5)
    assert sorted(command.returncode for command in commands) == [0, 3]
    root = Path(plugin_env["FAKE_ROOT"])
    wait_for(lambda: (root / "child-ready").exists())
    menu = call(plugin_env).stdout
    assert menu.startswith("dnm-audit running ")
    assert "Stop review" in menu
    assert call(plugin_env, "start").returncode == 3
    assert len((root / "calls.jsonl").read_text().splitlines()) == 1
    assert call(plugin_env, "stop").returncode == 0
    finished(plugin_env)
    wait_for(lambda: (root / "child-stopped").exists())
    assert (state(plugin_env) / "last_exit").read_text().strip() == "143"
    assert not (state(plugin_env) / "pid").exists()
    plugin_env.pop("FAKE_HOLD")
    assert call(plugin_env, "start").returncode == 0
    wait_for(lambda: len((root / "calls.jsonl").read_text().splitlines()) == 2)


def test_stale_pid_does_not_stop_unrelated_process(plugin_env):
    current = state(plugin_env)
    current.mkdir(parents=True)
    (current / "pid").write_text(str(os.getpid()))
    (current / "process_start").write_text("not this process")
    assert "No owned review" in call(plugin_env, "stop").stdout
    os.kill(os.getpid(), 0)


def test_snapshot_reads_wal_and_retains_ten(plugin_env, tmp_path):
    directory = tmp_path / "snapshots with 'single' and \"double\" quotes"
    directory.mkdir()
    plugin_env["DNM_AUDIT_SNAPSHOT_DIR"] = str(directory)
    for day in range(1, 13):
        (directory / f"state-200001{day:02d}T000000-1.db").write_text("old fixture")
    (directory / "unrelated.db").write_text("keep")
    db_path = Path(plugin_env["DNM_AUDIT_REPO"]) / "state.db"
    db = sqlite3.connect(db_path)
    try:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("CREATE TABLE evidence (value TEXT)")
        db.execute("INSERT INTO evidence VALUES ('committed in WAL')")
        db.commit()
        assert Path(str(db_path) + "-wal").exists()
        assert call(plugin_env, "start").returncode == 0
        finished(plugin_env)
        assert (state(plugin_env) / "last_exit").read_text().strip() == "0"
        snapshot = Path((state(plugin_env) / "last_snapshot").read_text().strip())
        with sqlite3.connect(snapshot) as copy:
            assert (
                copy.execute("SELECT value FROM evidence").fetchone()[0]
                == "committed in WAL"
            )
        assert len(list(directory.glob("state-*.db"))) == 10
        assert (directory / "unrelated.db").read_text() == "keep"
        assert not list(directory.glob("*.tmp"))
    finally:
        db.close()


def test_snapshot_failure_is_visible(plugin_env, tmp_path):
    plugin_env["DNM_AUDIT_SNAPSHOT_DIR"] = str(tmp_path / "snapshots")
    assert call(plugin_env, "start").returncode == 0
    finished(plugin_env)
    assert (state(plugin_env) / "last_exit").read_text().strip() == "1"
    assert (state(plugin_env) / "last_review_exit").read_text().strip() == "0"
    assert "Snapshot failed" in (state(plugin_env) / "last.log").read_text()


def test_plugin_rejects_cloud_arguments(plugin_env):
    assert call(plugin_env, "start", "--llm", "claude").returncode == 2
    assert not (Path(plugin_env["FAKE_ROOT"]) / "calls.jsonl").exists()


def test_internal_worker_requires_launcher(plugin_env):
    assert call(plugin_env, "_run", "--lens", "architecture").returncode == 2
    assert not (Path(plugin_env["FAKE_ROOT"]) / "calls.jsonl").exists()


def test_default_python_launcher(plugin_env):
    plugin_env.pop("DNM_AUDIT_COMMAND")
    wrapper = Path(plugin_env["DNM_AUDIT_REPO"]) / "dnm-audit"
    wrapper.write_text(FAKE_REVIEW)
    assert call(plugin_env, "start", "--lens", "interfaces").returncode == 0
    finished(plugin_env)
    args = json.loads((Path(plugin_env["FAKE_ROOT"]) / "calls.jsonl").read_text())
    assert args == ["--llm", "gemma", "--local-only", "--lens", "interfaces"]
    assert (state(plugin_env) / "last_exit").read_text().strip() == "0"


@pytest.mark.parametrize("exit_code", [3, 7])
def test_failed_or_skipped_run_does_not_snapshot(plugin_env, tmp_path, exit_code):
    directory = tmp_path / "snapshots"
    plugin_env["FAKE_EXIT"] = str(exit_code)
    plugin_env["DNM_AUDIT_SNAPSHOT_DIR"] = str(directory)
    assert call(plugin_env, "start").returncode == 0
    finished(plugin_env)
    assert (state(plugin_env) / "last_exit").read_text().strip() == str(exit_code)
    assert not directory.exists()
    assert not (state(plugin_env) / "last_snapshot").exists()
