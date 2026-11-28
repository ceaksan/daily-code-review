import io
import json
import runpy
import sys
from unittest.mock import patch
from urllib.error import URLError

import pytest

from dnm_audit import cli, reviewer
from dnm_audit.db import HealthDB


def response(raw="[]", reason="stop"):
    result = io.BytesIO(json.dumps({"response": raw, "done_reason": reason}).encode())
    result.status = 200
    return result


@pytest.fixture
def solo_case(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "large.py").write_text("L" * 100_000)
    (source / "small.py").write_text("small = 1\n")
    (source / "tail.py").write_text("tail = 1\n")
    (source / "architecture.md").write_text("ARCHITECTURE_SENTINEL\n" + "A" * 24_000)
    repo = {
        "name": "solo-example",
        "path": source,
        "architecture": "architecture.md",
        "gemma_enabled": True,
    }
    monkeypatch.setattr(cli, "REPOS", [repo])
    monkeypatch.setattr(cli, "DB_PATH", tmp_path / "state.db")
    monkeypatch.setattr(cli, "VAULT_DIR", tmp_path / "reports")
    monkeypatch.setattr(
        cli,
        "scan_repo",
        lambda _: [
            {"path": name, "hash": name, "complexity": 3 - i, "issues": 0}
            for i, name in enumerate(("large.py", "small.py", "tail.py"))
        ],
    )
    monkeypatch.setattr(reviewer, "GEMMA_MAX_CHARS_PER_BATCH", 60_000)
    monkeypatch.setattr(reviewer, "GEMMA_MAX_CHARS_SOLO", 200_000, raising=False)
    monkeypatch.setattr(reviewer, "MAX_FILES_PER_BATCH", 2)
    monkeypatch.setattr(reviewer, "OLLAMA_MODEL", "primary")
    monkeypatch.setattr(reviewer, "OLLAMA_FALLBACK_MODEL", "fallback")
    return repo


def test_large_file_runs_alone_after_normal_batches(solo_case):
    db = HealthDB(cli.DB_PATH)
    with patch(
        "urllib.request.urlopen", side_effect=lambda *a, **k: response()
    ) as send:
        entry = cli.run_repo_audit(
            solo_case, db, "architecture", reviewer.LLMChoice("gemma"), "2026-01-05"
        )
    prompts = [json.loads(c.args[0].data)["prompt"] for c in send.call_args_list]
    assert len(prompts) == 3
    assert "### small.py" in prompts[0]
    assert "### tail.py" in prompts[1]
    assert all("### large.py" not in prompt for prompt in prompts[:2])
    assert "L" * 100_000 in prompts[2]
    assert "### small.py" not in prompts[2] and "### tail.py" not in prompts[2]
    assert db.get_file("solo-example", "large.py")["last_llm_date"] is not None
    assert entry["oversized_files"] == 0
    assert entry["solo_files"] == 1
    assert entry["files_reviewed"] == 3
    assert (
        "Reviewed solo: large.py"
        in (cli.VAULT_DIR / "2026-01-05/solo-example.md").read_text()
    )


@pytest.mark.parametrize("size", [60_000, 60_001, 200_000, 200_001])
def test_solo_size_boundaries_and_full_prompt(solo_case, monkeypatch, capsys, size):
    (solo_case["path"] / "large.py").write_text("L" * size)
    monkeypatch.setattr(
        cli,
        "scan_repo",
        lambda _: [{"path": "large.py", "hash": "large", "complexity": 1, "issues": 0}],
    )
    db = HealthDB(cli.DB_PATH)
    with patch(
        "urllib.request.urlopen", side_effect=lambda *a, **k: response()
    ) as send:
        entry = cli.run_repo_audit(
            solo_case,
            db,
            "architecture",
            reviewer.LLMChoice("gemma"),
            "2026-01-05",
            quiet=True,
        )
    sent = size <= 200_000
    assert send.call_count == int(sent)
    assert entry["failed_files"] == 0
    assert entry["oversized_files"] == int(not sent)
    assert entry.get("solo_files", 0) == int(60_000 < size <= 200_000)
    output = capsys.readouterr()
    if sent:
        payload = json.loads(send.call_args.args[0].data)
        assert "L" * size in payload["prompt"]
        assert "ARCHITECTURE_SENTINEL" in payload["prompt"]
        assert payload["format"] == {"type": "array", "items": {"type": "object"}}
        assert payload["options"]["num_predict"] == 4096
        if size == 200_000:
            assert len(payload["prompt"]) > 224_000
        assert db.get_file("solo-example", "large.py")["last_llm_date"] is not None
        if size > 60_000:
            assert "Reviewed solo: large.py" in output.err
    else:
        assert db.get_file("solo-example", "large.py")["last_llm_date"] is None
        assert (
            db.get_candidates("solo-example", "architecture")[0]["path"] == "large.py"
        )
        assert "200001 chars" in output.err


@pytest.mark.parametrize("failure", ["transport", "length"])
def test_solo_failure_preserves_normal_success(solo_case, monkeypatch, capsys, failure):
    monkeypatch.setattr(
        sys, "argv", ["dnm-audit", "--local-only", "--lens", "architecture"]
    )
    failures = (
        [URLError("failed"), URLError("failed")]
        if failure == "transport"
        else [response(reason="length"), response(reason="length")]
    )
    with patch(
        "urllib.request.urlopen",
        side_effect=[response(), response(), response(), *failures],
    ) as send:
        assert cli.main() == 1
    assert send.call_count == 5
    db = HealthDB(cli.DB_PATH)
    assert db.get_file("solo-example", "large.py")["last_llm_date"] is None
    assert db.get_file("solo-example", "small.py")["last_llm_date"] is not None
    assert db.get_trends("solo-example")[0]["files_reviewed"] == 2
    output = capsys.readouterr()
    assert "Incomplete review: 1 files" in output.err
    assert "Reviewed solo:" not in output.err
    assert "  Oversized: 0\n" in output.out


def test_solo_fallback_success(solo_case):
    db = HealthDB(cli.DB_PATH)
    with patch(
        "urllib.request.urlopen",
        side_effect=[response(), response(), response("invalid"), response()],
    ) as send:
        entry = cli.run_repo_audit(
            solo_case, db, "architecture", reviewer.LLMChoice("gemma"), "2026-01-05"
        )
    assert send.call_count == 4
    payloads = [json.loads(c.args[0].data) for c in send.call_args_list]
    assert [p["model"] for p in payloads] == [
        "primary",
        "primary",
        "primary",
        "fallback",
    ]
    assert payloads[-1]["prompt"] == payloads[-2]["prompt"]
    assert all(
        p["format"] == {"type": "array", "items": {"type": "object"}} for p in payloads
    )
    assert entry["solo_files"] == 1
    assert db.get_file("solo-example", "large.py")["last_llm_date"] is not None


def test_solo_preserves_lens_architecture_and_static_summary(
    solo_case, tmp_path, monkeypatch
):
    prompts = tmp_path / "prompts"
    prompts.mkdir()
    (prompts / "lens-architecture.md").write_text("LENS_SENTINEL")
    monkeypatch.setattr(reviewer, "PROMPTS_DIR", prompts)
    with patch(
        "urllib.request.urlopen", side_effect=lambda *a, **k: response()
    ) as send:
        reviewer.review_batch(
            solo_case,
            [{"path": "large.py", "static_summary": "STATIC_SENTINEL"}],
            "architecture",
            reviewer.LLMChoice("gemma"),
        )
    assert send.call_count == 1
    prompt = json.loads(send.call_args.args[0].data)["prompt"]
    for text in (
        "LENS_SENTINEL",
        "ARCHITECTURE_SENTINEL",
        "STATIC_SENTINEL",
        "L" * 100_000,
    ):
        assert text in prompt


@pytest.mark.parametrize("configured", [None, 123_456])
def test_solo_config_default_and_override(monkeypatch, configured):
    if configured is None:
        monkeypatch.delattr(reviewer.config, "GEMMA_MAX_CHARS_SOLO", raising=False)
    else:
        monkeypatch.setattr(
            reviewer.config, "GEMMA_MAX_CHARS_SOLO", configured, raising=False
        )
    loaded = runpy.run_path(reviewer.__file__)
    assert loaded["GEMMA_MAX_CHARS_SOLO"] == (
        200_000 if configured is None else configured
    )


def test_two_large_files_are_separate_solo_calls(solo_case, monkeypatch):
    (solo_case["path"] / "other.py").write_text("O" * 100_000)
    monkeypatch.setattr(
        cli,
        "scan_repo",
        lambda _: [
            {"path": name, "hash": name, "complexity": 4 - i, "issues": 0}
            for i, name in enumerate(("large.py", "other.py", "small.py", "tail.py"))
        ],
    )
    db = HealthDB(cli.DB_PATH)
    with patch(
        "urllib.request.urlopen", side_effect=lambda *a, **k: response()
    ) as send:
        entry = cli.run_repo_audit(
            solo_case, db, "architecture", reviewer.LLMChoice("gemma"), "2026-01-05"
        )
    prompts = [json.loads(c.args[0].data)["prompt"] for c in send.call_args_list]
    assert len(prompts) == 3
    assert "### small.py" in prompts[0] and "### tail.py" in prompts[0]
    assert "### large.py" in prompts[1] and "### other.py" not in prompts[1]
    assert "### other.py" in prompts[2] and "### large.py" not in prompts[2]
    assert entry["files_reviewed"] == 4
    assert entry["solo_files"] == 2


def test_appended_solo_does_not_repeat_cloud_review(solo_case):
    with (
        patch("urllib.request.urlopen", side_effect=lambda *a, **k: response()) as send,
        patch("subprocess.run") as cloud,
    ):
        cloud.return_value.stdout = "[]"
        reviewer.review_batch(
            solo_case, [{"path": "large.py"}], "architecture", reviewer.LLMChoice("all")
        )
    assert send.call_count == 1
    assert cloud.call_count == 2
