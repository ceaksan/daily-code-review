import io
import json
import sys
from unittest.mock import patch
from urllib.error import URLError

import pytest

from dnm_audit import cli, reviewer
from dnm_audit.db import HealthDB


def response():
    result = io.BytesIO(b'{"response": "[]", "done_reason": "stop"}')
    result.status = 200
    return result


@pytest.fixture
def budget_case(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    sizes = {"first.py": 6, "middle.py": 5, "last.py": 2}
    for name, size in sizes.items():
        (source / name).write_text("x" * size)
    repo = {"name": "budget-example", "path": source, "gemma_enabled": True}
    monkeypatch.setattr(cli, "REPOS", [repo])
    monkeypatch.setattr(cli, "DB_PATH", tmp_path / "state.db")
    monkeypatch.setattr(cli, "VAULT_DIR", tmp_path / "reports")
    monkeypatch.setattr(
        cli,
        "scan_repo",
        lambda _: [
            {"path": name, "hash": name, "complexity": 3 - i, "issues": 0}
            for i, name in enumerate(sizes)
        ],
    )
    monkeypatch.setattr(reviewer, "GEMMA_MAX_CHARS_PER_BATCH", 8)
    monkeypatch.setattr(reviewer, "GEMMA_MAX_CHARS_SOLO", 8)
    monkeypatch.setattr(reviewer, "MAX_FILES_PER_BATCH", 5)
    monkeypatch.setattr(reviewer, "OLLAMA_MODEL", "primary")
    monkeypatch.setattr(reviewer, "OLLAMA_FALLBACK_MODEL", "fallback")
    monkeypatch.setattr(
        sys, "argv", ["dnm-audit", "--local-only", "--lens", "architecture"]
    )
    return repo


def test_budget_skips_middle_file_but_reviews_later_small(budget_case):
    db = HealthDB(cli.DB_PATH)
    with patch(
        "urllib.request.urlopen", side_effect=lambda *a, **k: response()
    ) as send:
        entry = cli.run_repo_audit(
            budget_case, db, "architecture", reviewer.LLMChoice("gemma"), "2026-01-05"
        )
    prompt = json.loads(send.call_args.args[0].data)["prompt"]
    assert "first.py" in prompt
    assert "middle.py" not in prompt
    assert "last.py" in prompt
    assert db.get_file("budget-example", "last.py")["last_llm_date"] is not None
    assert db.get_file("budget-example", "middle.py")["last_llm_date"] is None
    assert entry["files_reviewed"] == 2
    assert entry["deferred_files"] == 1
    assert entry["failed_files"] == 0
    assert db.get_trends("budget-example")[0]["files_reviewed"] == 2
    assert "middle.py" in {
        f["path"] for f in db.get_candidates("budget-example", "architecture")
    }


@pytest.mark.parametrize("quiet", [False, True])
def test_deferrals_do_not_fail_cli(budget_case, capsys, quiet):
    if quiet:
        sys.argv.append("--quiet")
    with patch("urllib.request.urlopen", side_effect=lambda *a, **k: response()):
        assert cli.main() == 0
    output = capsys.readouterr()
    assert "1 files deferred (read budget)" in output.out + output.err
    report = next(cli.VAULT_DIR.glob("*/budget-example.md")).read_text()
    assert "1 files deferred (read budget)" in report
    assert "Incomplete review" not in report
    if not quiet:
        assert "  Deferred: 1\n" in output.out
        assert "  Oversized: 0\n" in output.out


def test_model_failure_stays_separate_from_deferral(budget_case, capsys):
    with patch(
        "urllib.request.urlopen",
        side_effect=[response(), URLError("failed"), URLError("failed")],
    ):
        assert cli.main() == 1
    output = capsys.readouterr()
    assert "Incomplete review: 2 files" in output.err
    assert "1 files deferred (read budget)" in output.err
    db = HealthDB(cli.DB_PATH)
    assert all(
        f["last_llm_date"] is None
        for f in db.get_candidates("budget-example", "architecture")
    )


def test_oversized_file_warns_without_sending_or_failing(
    budget_case, monkeypatch, capsys
):
    (budget_case["path"] / "first.py").write_text("x" * 11)
    monkeypatch.setattr(
        cli,
        "scan_repo",
        lambda _: [{"path": "first.py", "hash": "big", "complexity": 1, "issues": 0}],
    )
    with patch(
        "urllib.request.urlopen", side_effect=lambda *a, **k: response()
    ) as send:
        assert cli.main() == 0
    assert send.call_count == 1
    assert send.call_args.args[0].full_url.endswith("/api/tags")
    warning = "Oversized: first.py (11 chars; exceeds read budget)"
    output = capsys.readouterr()
    assert warning in output.err
    assert "  Deferred: 0\n" in output.out
    assert "  Oversized: 1\n" in output.out
    assert warning in next(cli.VAULT_DIR.glob("*/budget-example.md")).read_text()
    db = HealthDB(cli.DB_PATH)
    assert db.get_candidates("budget-example", "architecture")[0]["path"] == "first.py"
    assert db.get_file("budget-example", "first.py")["last_llm_date"] is None
    assert db.get_trends("budget-example")[0]["files_reviewed"] == 0


def test_missing_source_is_not_silently_deferred(budget_case, capsys):
    (budget_case["path"] / "first.py").unlink()
    with patch("urllib.request.urlopen", side_effect=lambda *a, **k: response()):
        assert cli.main() == 1
    output = capsys.readouterr()
    assert "Incomplete review: 1 files" in output.err
    assert "  Deferred: 0\n" in output.out


def test_oversized_candidate_costs_one_slot(budget_case):
    db = HealthDB(cli.DB_PATH)
    for i, name in enumerate(("oversized.py", "first.py", "middle.py", "last.py")):
        db.upsert_file("budget-example", name, name, 4 - i, 0)
    selected = db.get_candidates("budget-example", "architecture", limit=3)
    assert [f["path"] for f in selected] == ["oversized.py", "first.py", "middle.py"]
