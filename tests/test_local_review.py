import io
import json
import runpy
import sys
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

import pytest

from dnm_audit import cli, reviewer
from dnm_audit.db import HealthDB


def response(raw="[]", reason="stop"):
    body = io.BytesIO(json.dumps({"response": raw, "done_reason": reason}).encode())
    body.status = 200
    return body


@pytest.fixture
def audit_case(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("value = 1\n")
    repo = {"name": "example", "path": source, "gemma_enabled": True}
    monkeypatch.setattr(cli, "REPOS", [repo])
    monkeypatch.setattr(cli, "DB_PATH", tmp_path / "state.db")
    monkeypatch.setattr(cli, "VAULT_DIR", tmp_path / "reports")
    monkeypatch.setattr(
        cli,
        "scan_repo",
        lambda _: [{"path": "app.py", "hash": "abc", "complexity": 1, "issues": 0}],
    )
    monkeypatch.setattr(reviewer, "OLLAMA_MODEL", "primary")
    monkeypatch.setattr(reviewer, "OLLAMA_FALLBACK_MODEL", "fallback")
    return repo


def invoke(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["dnm-audit", *args])
    try:
        return cli.main()
    except SystemExit as exc:
        return exc.code


def test_schema_payload(audit_case):
    with patch("urllib.request.urlopen", return_value=response()) as send:
        reviewer.review_batch(
            audit_case,
            [{"path": "app.py"}],
            "architecture",
            reviewer.LLMChoice("gemma"),
        )
    assert json.loads(send.call_args.args[0].data).get("format") == {
        "type": "array",
        "items": {"type": "object"},
    }


@pytest.mark.parametrize(
    "raw,reason",
    [
        ("not JSON", "stop"),
        ("{}", "stop"),
        ("[]", "length"),
        ("null", "stop"),
        ("[1]", "stop"),
        ("```json\n[]\n```", "stop"),
    ],
)
def test_invalid_primary_retries(audit_case, raw, reason):
    fallback = json.dumps([{"file": "app.py", "title": "fallback finding"}])
    with patch(
        "urllib.request.urlopen",
        side_effect=[response(raw, reason), response(fallback)],
    ) as send:
        result = reviewer.review_batch(
            audit_case,
            [{"path": "app.py"}],
            "architecture",
            reviewer.LLMChoice("gemma"),
        )
    assert len(result) == 1
    assert result[0]["model"] == "fallback"
    assert send.call_count == 2
    assert all(
        json.loads(c.args[0].data).get("format")
        == {"type": "array", "items": {"type": "object"}}
        for c in send.call_args_list
    )


def test_failed_batch_keeps_candidates(audit_case):
    db = HealthDB(cli.DB_PATH)
    with patch("urllib.request.urlopen", side_effect=URLError("offline")):
        entry = cli.run_repo_audit(
            audit_case, db, "architecture", reviewer.LLMChoice("gemma"), "2026-01-05"
        )
    assert db.get_file("example", "app.py")["last_llm_date"] is None
    assert db.get_file("example", "app.py")["status"] == "dirty"
    assert entry["files_reviewed"] == 0
    assert entry["failed_files"] == 1
    assert db.get_candidates("example", "architecture")[0]["path"] == "app.py"


def test_local_only_offline_never_calls_cloud(audit_case, monkeypatch, capsys):
    with (
        patch("urllib.request.urlopen", side_effect=URLError("offline")),
        patch("subprocess.run") as cloud,
    ):
        cloud.return_value.stdout = "[]"
        code = invoke(
            monkeypatch,
            "--local-only",
            "--llm",
            "gemma",
            "--lens",
            "architecture",
            "--quiet",
        )
    assert code == 1
    assert cloud.call_count == 0
    output = capsys.readouterr()
    assert "Ollama unreachable" in output.err + output.out
    assert not cli.DB_PATH.exists()


def test_default_offline_behavior_unchanged(audit_case, monkeypatch):
    with (
        patch("urllib.request.urlopen", side_effect=URLError("offline")),
        patch("subprocess.run") as cloud,
    ):
        cloud.return_value.stdout = "[]"
        assert invoke(monkeypatch, "--llm", "gemma", "--lens", "architecture") in (
            None,
            0,
        )
    assert cloud.call_count == 1


@pytest.mark.parametrize("choice", ["claude", "gemini", "both", "gemma+opus", "all"])
def test_local_only_forces_local_reviewer(audit_case, monkeypatch, choice):
    with (
        patch("urllib.request.urlopen", side_effect=[response(), response()]) as send,
        patch("subprocess.run") as cloud,
    ):
        assert (
            invoke(
                monkeypatch, "--local-only", "--llm", choice, "--lens", "architecture"
            )
            == 0
        )
    assert cloud.call_count == 0
    assert send.call_count == 2


def test_local_only_rejects_security(audit_case, monkeypatch):
    with patch("subprocess.run") as cloud:
        assert invoke(monkeypatch, "--local-only", "--security") == 2
    assert not cloud.called
    assert not cli.DB_PATH.exists()


def test_cli_failed_review_is_nonzero(audit_case, monkeypatch):
    with patch(
        "urllib.request.urlopen",
        side_effect=[response(), URLError("offline"), URLError("offline")],
    ):
        assert invoke(monkeypatch, "--local-only", "--lens", "architecture") == 1
    db = HealthDB(cli.DB_PATH)
    assert db.get_file("example", "app.py")["last_llm_date"] is None


def test_valid_empty_fallback_marks_reviewed(audit_case):
    db = HealthDB(cli.DB_PATH)
    with patch("urllib.request.urlopen", side_effect=[response("bad"), response()]):
        entry = cli.run_repo_audit(
            audit_case, db, "architecture", reviewer.LLMChoice("gemma"), "2026-01-05"
        )
    assert db.get_file("example", "app.py")["last_llm_date"] is not None
    assert entry["files_reviewed"] == 1
    assert entry.get("failed_files", 0) == 0


def test_only_successful_batch_is_marked(audit_case, monkeypatch):
    (audit_case["path"] / "other.py").write_text("value = 2\n")
    monkeypatch.setattr(
        cli,
        "scan_repo",
        lambda _: [
            {"path": "app.py", "hash": "abc", "complexity": 2, "issues": 0},
            {"path": "other.py", "hash": "def", "complexity": 1, "issues": 0},
        ],
    )
    monkeypatch.setattr(reviewer, "MAX_FILES_PER_BATCH", 1)
    db = HealthDB(cli.DB_PATH)
    with patch(
        "urllib.request.urlopen",
        side_effect=[response(), URLError("offline"), URLError("offline")],
    ):
        entry = cli.run_repo_audit(
            audit_case, db, "architecture", reviewer.LLMChoice("gemma"), "2026-01-05"
        )
    assert db.get_file("example", "app.py")["last_llm_date"] is not None
    assert db.get_file("example", "other.py")["last_llm_date"] is None
    assert entry["files_reviewed"] == 1
    assert entry["failed_files"] == 1
    assert db.get_trends("example")[0]["files_reviewed"] == 1


def test_unread_files_are_not_marked(audit_case, monkeypatch):
    monkeypatch.setattr(reviewer, "GEMMA_MAX_CHARS_PER_BATCH", 1)
    monkeypatch.setattr(reviewer, "GEMMA_MAX_CHARS_SOLO", 1)
    db = HealthDB(cli.DB_PATH)
    with patch("urllib.request.urlopen") as send:
        entry = cli.run_repo_audit(
            audit_case, db, "architecture", reviewer.LLMChoice("gemma"), "2026-01-05"
        )
    assert not send.called
    assert db.get_file("example", "app.py")["last_llm_date"] is None
    assert entry["failed_files"] == 0
    assert entry["oversized_files"] == 1


def test_local_only_weekend_is_skipped(audit_case, monkeypatch, capsys):
    monkeypatch.setattr(cli, "get_todays_lens", lambda: None)
    assert invoke(monkeypatch, "--local-only") == 3
    assert "Weekend" in capsys.readouterr().out
    assert not cli.DB_PATH.exists()


def test_direct_wrapper_propagates_exit_status():
    with patch.object(cli, "main", return_value=7), pytest.raises(SystemExit) as exc:
        runpy.run_path(
            str(Path(__file__).resolve().parents[1] / "dnm-audit"), run_name="__main__"
        )
    assert exc.value.code == 7


@pytest.mark.parametrize("local_only", [False, True])
def test_local_only_suppresses_critical_escalation(audit_case, monkeypatch, local_only):
    finding = json.dumps(
        [
            {
                "file": "app.py",
                "line": 1,
                "title": "Critical fixture",
                "severity": "critical",
                "category": "architecture",
                "detail": "Synthetic detail",
                "suggestion": "Synthetic suggestion",
                "confidence": 0.9,
                "needs_escalation": True,
            }
        ]
    )
    with (
        patch("urllib.request.urlopen", side_effect=[response(), response(finding)]),
        patch("subprocess.run") as cloud,
    ):
        cloud.return_value.stdout = '{"verdict": "confirmed", "severity": "critical"}'
        flags = ["--local-only"] if local_only else []
        assert (
            invoke(monkeypatch, "--llm", "gemma+opus", "--lens", "architecture", *flags)
            == 0
        )
    assert cloud.call_count == (0 if local_only else 1)
