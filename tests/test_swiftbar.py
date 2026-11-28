import json
import os
import shlex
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
print("  Deferred: 2")
print("  Deferred: 3")
print("  Oversized: 1")
print("  Oversized: 0")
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
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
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
    assert (current / "last_deferred").read_text().strip() == "5"
    assert (current / "last_oversized").read_text().strip() == "1"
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


def write_env_file(env, content):
    path = Path(env["XDG_CONFIG_HOME"]) / "dnm-audit/swiftbar.env"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_menu_action_uses_env_file_snapshot(plugin_env, tmp_path):
    destination = tmp_path / "file configured snapshots"
    write_env_file(plugin_env, f"DNM_AUDIT_SNAPSHOT_DIR={destination}\n")
    with sqlite3.connect(Path(plugin_env["DNM_AUDIT_REPO"]) / "state.db") as db:
        db.execute("CREATE TABLE evidence (value TEXT)")
        db.execute("INSERT INTO evidence VALUES ('env file snapshot')")
    menu = call(plugin_env).stdout
    action = next(
        line for line in menu.splitlines() if line.startswith("--architecture |")
    )
    attributes = dict(
        token.split("=", 1) for token in shlex.split(action.split(" | ", 1)[1])
    )
    assert "DNM_AUDIT_SNAPSHOT_DIR" not in plugin_env
    assert (
        call(
            plugin_env,
            *(attributes[f"param{i}"] for i in range(1, 4)),
            plugin=Path(attributes["bash"]),
        ).returncode
        == 0
    )
    finished(plugin_env)
    assert (state(plugin_env) / "last_exit").read_text().strip() == "0"
    assert len(list(destination.glob("state-*.db"))) == 1
    snapshot = Path((state(plugin_env) / "last_snapshot").read_text().strip())
    assert snapshot.parent == destination
    with sqlite3.connect(snapshot) as copy:
        assert (
            copy.execute("SELECT value FROM evidence").fetchone()[0]
            == "env file snapshot"
        )


@pytest.mark.parametrize("empty_override", [False, True])
def test_env_file_preserves_environment(plugin_env, tmp_path, empty_override):
    destination = tmp_path / "environment snapshots"
    plugin_env["DNM_AUDIT_SNAPSHOT_DIR"] = "" if empty_override else str(destination)
    write_env_file(
        plugin_env,
        "\n".join(
            f"{key}={tmp_path / 'must not be used'}"
            for key in (
                "DNM_AUDIT_REPO",
                "DNM_AUDIT_PYTHON",
                "DNM_AUDIT_SNAPSHOT_DIR",
                "XDG_STATE_HOME",
            )
        ),
    )
    with sqlite3.connect(Path(plugin_env["DNM_AUDIT_REPO"]) / "state.db") as db:
        db.execute("CREATE TABLE evidence (value TEXT)")
    assert "--example repo" in call(plugin_env).stdout
    assert call(plugin_env, "start").returncode == 0
    finished(plugin_env)
    assert (state(plugin_env) / "last_exit").read_text().strip() == "0"
    assert not (tmp_path / "must not be used").exists()
    assert destination.exists() is not empty_override


@pytest.mark.parametrize("prefix", ["~", "$HOME"])
def test_env_file_loads_all_settings_and_expands_home(plugin_env, tmp_path, prefix):
    relative = os.path.relpath(tmp_path, plugin_env["HOME"])
    destination = tmp_path / "expanded snapshots"
    write_env_file(
        plugin_env,
        f"DNM_AUDIT_REPO={plugin_env['DNM_AUDIT_REPO']}\n"
        f"DNM_AUDIT_PYTHON={plugin_env['DNM_AUDIT_PYTHON']}\n"
        f"DNM_AUDIT_SNAPSHOT_DIR={prefix}/{relative}/expanded snapshots\n"
        f"XDG_STATE_HOME={prefix}/{relative}/state",
    )
    with sqlite3.connect(Path(plugin_env["DNM_AUDIT_REPO"]) / "state.db") as db:
        db.execute("CREATE TABLE evidence (value TEXT)")
    invocation_env = plugin_env.copy()
    for key in ("DNM_AUDIT_REPO", "DNM_AUDIT_PYTHON", "XDG_STATE_HOME"):
        invocation_env.pop(key)
    assert "--example repo" in call(invocation_env).stdout
    invocation_env["FAKE_HOLD"] = "1"
    assert call(invocation_env, "start").returncode == 0
    wait_for(lambda: (tmp_path / "child-ready").exists())
    assert "running" in call(invocation_env).stdout
    (tmp_path / "release").touch()
    finished(plugin_env)
    assert (state(plugin_env) / "last_exit").read_text().strip() == "0"
    assert len(list(destination.glob("state-*.db"))) == 1
    assert "No owned review" in call(invocation_env, "stop").stdout


def test_env_file_does_not_execute_shell(plugin_env, tmp_path):
    unknown_marker = tmp_path / "pwned"
    allowed_marker = tmp_path / "pwned-allowed"
    write_env_file(
        plugin_env,
        f"X=$(touch {unknown_marker})\n"
        f"DNM_AUDIT_SNAPSHOT_DIR=$(touch {allowed_marker})\n"
        "export XDG_STATE_HOME=/must-not-be-used\n"
        "DNM_AUDIT_COMMAND=/must-not-be-used\n"
        "# comment\n",
    )
    assert call(plugin_env).returncode == 0
    assert "No owned review" in call(plugin_env, "stop").stdout
    assert not unknown_marker.exists()
    assert not allowed_marker.exists()


@pytest.mark.parametrize("large_file", [None, "oversized", "solo"])
def test_real_cli_budget_outcomes_snapshot_and_menu(plugin_env, tmp_path, large_file):
    repo = Path(plugin_env["DNM_AUDIT_REPO"])
    sizes = {"first.py": 6, "middle.py": 5, "last.py": 2}
    if large_file:
        sizes["oversized.py"] = 11
    for name, size in sizes.items():
        (repo / name).write_text("x" * size)
    runner = tmp_path / "mock-http-cli"
    runner.write_text(
        f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(PLUGIN.parents[2])!r})\n"
        "import io, os\nfrom pathlib import Path\nfrom unittest.mock import patch\n"
        "from dnm_audit import cli, reviewer\n"
        "repo = Path(os.environ['DNM_AUDIT_REPO'])\n"
        f"names = {list(sizes)!r}\n"
        "files = [{'path': name, 'hash': name, 'complexity': 5-i, 'issues': 0} for i, name in enumerate(names)]\n"
        "def response(*args, **kwargs):\n"
        '    result = io.BytesIO(b\'{"response": "[]", "done_reason": "stop"}\')\n'
        "    result.status = 200\n    return result\n"
        f"with patch.multiple(cli, REPOS=[{{'name': 'example repo', 'path': repo, 'gemma_enabled': True}}], DB_PATH=repo/'state.db', VAULT_DIR=repo/'reports', scan_repo=lambda _: files), patch.multiple(reviewer, GEMMA_MAX_CHARS_PER_BATCH=8, GEMMA_MAX_CHARS_SOLO={12 if large_file == 'solo' else 8}, MAX_FILES_PER_BATCH=5), patch('urllib.request.urlopen', side_effect=response):\n"
        "    sys.exit(cli.main())\n"
    )
    runner.chmod(0o755)
    plugin_env["DNM_AUDIT_COMMAND"] = str(runner)
    plugin_env["DNM_AUDIT_SNAPSHOT_DIR"] = str(tmp_path / "snapshots")
    assert call(plugin_env, "start", "--lens", "architecture").returncode == 0
    finished(plugin_env)
    current = state(plugin_env)
    assert (current / "last_result").read_text().strip() == "ok"
    assert (current / "last_exit").read_text().strip() == "0"
    snapshot = Path((current / "last_snapshot").read_text().strip())
    with sqlite3.connect(snapshot) as copy:
        rows = dict(copy.execute("SELECT path, last_llm_date FROM file_health"))
        assert rows["last.py"] is not None
        assert rows["middle.py"] is None
        if large_file == "oversized":
            assert rows["oversized.py"] is None
        elif large_file == "solo":
            assert rows["oversized.py"] is not None
            assert "Reviewed solo: oversized.py" in (current / "last.log").read_text()
    menu = call(plugin_env).stdout
    assert "Deferred: 1\n" in menu
    assert f"Oversized: {int(large_file == 'oversized')}\n" in menu
    assert (current / "last_deferred").read_text().strip() == "1"
    assert (current / "last_oversized").read_text().strip() == str(
        int(large_file == "oversized")
    )


def test_published_snapshot_uses_delete_journal(plugin_env, tmp_path):
    directory = tmp_path / "single-file snapshots"
    directory.mkdir()
    (directory / "unrelated.txt").write_text("keep")
    plugin_env["DNM_AUDIT_SNAPSHOT_DIR"] = str(directory)
    db_path = Path(plugin_env["DNM_AUDIT_REPO"]) / "state.db"
    with sqlite3.connect(db_path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE evidence (value TEXT)")
        db.execute("INSERT INTO evidence VALUES ('journal fixture')")
        db.commit()
        assert call(plugin_env, "start").returncode == 0
        finished(plugin_env)
        assert (state(plugin_env) / "last_exit").read_text().strip() == "0"
        snapshot = Path((state(plugin_env) / "last_snapshot").read_text().strip())
        with sqlite3.connect(snapshot) as copy:
            assert copy.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
            assert (
                copy.execute("SELECT value FROM evidence").fetchone()[0]
                == "journal fixture"
            )
            assert copy.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert {p.name for p in directory.iterdir()} == {
                "unrelated.txt",
                snapshot.name,
            }
        assert {p.name for p in directory.iterdir()} == {"unrelated.txt", snapshot.name}
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert not list(state(plugin_env).glob("snapshot.*"))


def snapshot_source(plugin_env):
    path = Path(plugin_env["DNM_AUDIT_REPO"]) / "state.db"
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE evidence (value TEXT)")
        db.execute("INSERT INTO evidence VALUES ('failure fixture')")


@pytest.mark.parametrize("phase", ["backup", "convert", "verify", "publish"])
def test_snapshot_failure_leaves_no_new_files(plugin_env, tmp_path, phase):
    directory = tmp_path / "synced snapshots"
    directory.mkdir()
    before = {"unrelated.db": b"keep", "state-20000101T000000-1.db": b"old snapshot"}
    for name, content in before.items():
        (directory / name).write_bytes(content)
    plugin_env["DNM_AUDIT_SNAPSHOT_DIR"] = str(directory)
    snapshot_source(plugin_env)
    current = state(plugin_env)
    current.mkdir(parents=True)
    previous = directory / "state-20000101T000000-1.db"
    (current / "last_snapshot").write_text(str(previous))
    plugin_env["FAKE_SNAPSHOT_PHASE"] = phase
    sqlite_shim = tmp_path / "bin/sqlite3"
    sqlite_shim.write_text(
        f"#!{sys.executable}\nimport os, shlex, subprocess, sys\nfrom pathlib import Path\n"
        f"real = {shutil.which('sqlite3')!r}\n"
        "args = sys.argv[1:]\nphase = os.environ['FAKE_SNAPSHOT_PHASE']\n"
        "matched = (phase == 'backup' and args[-1].startswith('.backup ')) or (phase == 'convert' and args[-1] == 'PRAGMA journal_mode=DELETE;') or (phase == 'verify' and args[-1] == 'PRAGMA quick_check;')\n"
        "if matched:\n"
        "    subprocess.run([real, *args], capture_output=True, check=True)\n"
        "    target = shlex.split(args[-1])[1] if phase == 'backup' else args[0]\n"
        "    for suffix in ('-wal', '-shm', '-journal'):\n"
        "        Path(target + suffix).write_text('injected side file')\n"
        "    print('injected failure')\n    sys.exit(9)\n"
        "os.execv(real, [real, *args])\n"
    )
    sqlite_shim.chmod(0o755)
    if phase == "publish":
        python_shim = tmp_path / "snapshot-python"
        python_shim.write_text(
            f"#!{sys.executable}\nimport errno, os, sys\n"
            "code = sys.stdin.read()\nsys.argv = sys.argv[2:]\n"
            "if 'os.replace(' in code:\n"
            "    def cross_device(*args):\n        raise OSError(errno.EXDEV, 'injected cross-device rename')\n"
            "    os.replace = cross_device\n"
            "exec(compile(code, '<stdin>', 'exec'), {'__name__': '__main__'})\n"
        )
        python_shim.chmod(0o755)
        plugin_env["DNM_AUDIT_PYTHON"] = str(python_shim)
    assert call(plugin_env, "start").returncode == 0
    finished(plugin_env)
    assert (current / "last_exit").read_text().strip() == "1"
    assert (current / "last_review_exit").read_text().strip() == "0"
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before
    assert (current / "last_snapshot").read_text().strip() == str(previous)
    assert not list(current.glob("snapshot.*"))
    if phase == "publish":
        assert "same filesystem" in (current / "last.log").read_text()


def test_snapshot_retention_preserves_unowned_names(plugin_env, tmp_path):
    directory = tmp_path / "retained snapshots"
    directory.mkdir()
    for day in range(1, 13):
        (directory / f"state-200001{day:02d}T000000-1.db").write_text("old snapshot")
    unrelated = {
        "unrelated.db",
        "state-notadateTnotime-user.db",
        "state-20000101T000000-not-a-pid.db",
    }
    for name in unrelated:
        (directory / name).write_text("keep")
    plugin_env["DNM_AUDIT_SNAPSHOT_DIR"] = str(directory)
    snapshot_source(plugin_env)
    assert call(plugin_env, "start").returncode == 0
    finished(plugin_env)
    snapshot = Path((state(plugin_env) / "last_snapshot").read_text().strip())
    expected = (
        unrelated
        | {snapshot.name}
        | {f"state-200001{day:02d}T000000-1.db" for day in range(4, 13)}
    )
    assert {p.name for p in directory.iterdir()} == expected
    assert all((directory / name).read_text() == "keep" for name in unrelated)
