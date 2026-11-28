"""Tests for lib/reviewer.py"""

import io
import json
import runpy
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest

from dnm_audit import reviewer
from dnm_audit.reviewer import (
    LLMChoice,
    build_prompt,
    group_by_directory,
    parse_findings,
    parse_opus_verdict,
    should_escalate,
)


class TestParseFindings:
    def test_json_code_block(self):
        raw = '```json\n[{"file": "a.py", "severity": "high"}]\n```'
        result = parse_findings(raw)
        assert len(result) == 1
        assert result[0]["file"] == "a.py"

    def test_plain_json(self):
        raw = '[{"file": "b.py", "severity": "low"}]'
        result = parse_findings(raw)
        assert len(result) == 1
        assert result[0]["file"] == "b.py"

    def test_empty_array(self):
        raw = "[]"
        result = parse_findings(raw)
        assert result == []

    def test_invalid_returns_empty(self):
        raw = "This is not JSON at all."
        result = parse_findings(raw)
        assert result == []

    def test_surrounding_text(self):
        raw = (
            "Here are my findings:\n"
            '```json\n[{"file": "c.py", "issue": "bad"}]\n```\n'
            "Hope this helps!"
        )
        result = parse_findings(raw)
        assert len(result) == 1
        assert result[0]["file"] == "c.py"


class TestBuildPrompt:
    def test_contains_all_parts(self):
        prompt = build_prompt(
            lens_text="Check for complexity.",
            architecture="Monolith with modules.",
            file_contents={"src/app.py": "print('hello')"},
            static_summary="ruff: 2 issues",
        )
        assert "Check for complexity." in prompt
        assert "## Architecture" in prompt
        assert "Monolith with modules." in prompt
        assert "## Static Analysis" in prompt
        assert "ruff: 2 issues" in prompt
        assert "## Source Code" in prompt
        assert "### src/app.py" in prompt
        assert "print('hello')" in prompt
        assert "Return findings as a JSON array" in prompt


class TestGroupByDirectory:
    def test_groups_correctly(self):
        files = [
            {"path": "src/api/routes.py"},
            {"path": "src/api/models.py"},
            {"path": "src/utils/helpers.py"},
            {"path": "lib/core.py"},
        ]
        groups = group_by_directory(files, depth=2)
        assert "src/api" in groups
        assert len(groups["src/api"]) == 2
        assert "src/utils" in groups
        assert len(groups["src/utils"]) == 1
        assert "lib" in groups or "lib/core.py" in str(groups)


class TestLLMChoice:
    def test_both(self):
        c = LLMChoice("both")
        assert c.use_claude
        assert c.use_gemini
        assert not c.use_gemma
        assert not c.escalate_to_opus

    def test_gemma_opus(self):
        c = LLMChoice("gemma+opus")
        assert not c.use_claude
        assert not c.use_gemini
        assert c.use_gemma
        assert c.escalate_to_opus

    def test_all(self):
        c = LLMChoice("all")
        assert c.use_claude
        assert c.use_gemini
        assert c.use_gemma
        assert c.escalate_to_opus

    def test_gemma_only(self):
        c = LLMChoice("gemma")
        assert not c.use_claude
        assert not c.use_gemini
        assert c.use_gemma
        assert not c.escalate_to_opus


class TestShouldEscalate:
    def test_critical_always_escalates(self):
        f = {"severity": "critical", "confidence": 0.3, "category": "complexity"}
        assert should_escalate(f)

    def test_needs_escalation_flag(self):
        f = {"severity": "warning", "confidence": 0.5, "needs_escalation": True}
        assert should_escalate(f)

    def test_warning_high_confidence_security(self):
        f = {"severity": "warning", "confidence": 0.9, "category": "security"}
        assert should_escalate(f)

    def test_warning_low_confidence_no_escalate(self):
        f = {"severity": "warning", "confidence": 0.3, "category": "security"}
        assert not should_escalate(f)

    def test_warning_high_confidence_non_security(self):
        f = {"severity": "warning", "confidence": 0.9, "category": "complexity"}
        assert not should_escalate(f)

    def test_info_never_escalates(self):
        f = {"severity": "info", "confidence": 1.0, "category": "security"}
        assert not should_escalate(f)


class TestShadowMode:
    def test_shadow_mode_escalates_all(self, tmp_path):
        from unittest.mock import patch

        from dnm_audit.reviewer import review_batch, LLMChoice

        repo_path = tmp_path / "repo"
        repo_path.mkdir()
        (repo_path / "src").mkdir()
        (repo_path / "src" / "app.py").write_text("print('hello')")

        repo_config = {
            "name": "test-repo",
            "path": repo_path,
            "architecture": "",
            "languages": ["python"],
            "source_dirs": ["src/"],
            "ignore_dirs": [],
            "gemma_enabled": True,
        }

        candidates = [{"path": "src/app.py", "complexity": 5, "static_issues": 0}]
        llm = LLMChoice("gemma+opus")

        low_finding = {
            "file": "src/app.py",
            "severity": "info",
            "confidence": 0.2,
            "category": "duplication",
            "title": "Minor dup",
            "detail": "Not important",
            "needs_escalation": False,
        }
        gemma_response = json.dumps([low_finding])
        opus_response = '{"verdict": "dismissed", "severity": "info", "detail": "Not real", "suggestion": ""}'

        with (
            patch("dnm_audit.reviewer.SHADOW_MODE", True),
            patch("dnm_audit.reviewer.call_ollama", return_value=(gemma_response, 100)),
            patch("dnm_audit.reviewer.call_llm", return_value=opus_response),
        ):
            findings = review_batch(
                repo_config=repo_config,
                candidates=candidates,
                lens="duplication",
                llm=llm,
                quiet=True,
            )

        escalated = [f for f in findings if f.get("_escalation")]
        assert len(escalated) == 1
        assert escalated[0]["_shadow_decision"] is False
        assert escalated[0]["opus_verdict"] == "dismissed"


class TestParseOpusVerdict:
    def test_json_block(self):
        raw = '```json\n{"verdict": "confirmed", "severity": "critical", "detail": "Valid", "suggestion": "Fix it"}\n```'
        v = parse_opus_verdict(raw)
        assert v["verdict"] == "confirmed"

    def test_plain_json(self):
        raw = '{"verdict": "dismissed", "detail": "False positive"}'
        v = parse_opus_verdict(raw)
        assert v["verdict"] == "dismissed"

    def test_invalid_returns_error(self):
        raw = "This is not JSON"
        v = parse_opus_verdict(raw)
        assert v["verdict"] == "error"


class TestOllamaFallback:
    @pytest.fixture(autouse=True)
    def configure(self, monkeypatch):
        monkeypatch.setattr(reviewer, "OLLAMA_MODEL", "inkling-2-mini:26b-a5b-nvfp4")
        monkeypatch.setattr(reviewer, "OLLAMA_BASE_URL", "http://ollama.test:11434")
        monkeypatch.setattr(
            reviewer, "OLLAMA_FALLBACK_MODEL", "gemma4:e4b", raising=False
        )
        monkeypatch.setattr(reviewer, "OLLAMA_THINK", False, raising=False)

    def response(self, text):
        return io.BytesIO(json.dumps({"response": text}).encode())

    def review(self, tmp_path):
        (tmp_path / "app.py").write_text("print('hello')")
        return reviewer.review_batch(
            {"path": tmp_path, "gemma_enabled": True},
            [{"path": "app.py"}],
            "complexity",
            LLMChoice("gemma"),
            quiet=True,
        )

    def test_primary_success_payload(self):
        with patch("urllib.request.urlopen", return_value=self.response("[]")) as send:
            raw, elapsed = reviewer.call_ollama("review this", quiet=True)
        assert raw == "[]"
        assert elapsed >= 0
        assert send.call_count == 1
        payload = json.loads(send.call_args.args[0].data)
        assert payload["model"] == "inkling-2-mini:26b-a5b-nvfp4"
        assert payload.get("think") is False
        assert payload["options"]["num_predict"] == 4096
        assert (
            send.call_args.args[0].full_url == "http://ollama.test:11434/api/generate"
        )
        assert send.call_args.kwargs["timeout"] == (
            reviewer.OLLAMA_TIMEOUT_CONNECT + reviewer.OLLAMA_TIMEOUT_READ
        )

    def test_review_batch_timeout_uses_fallback(self, tmp_path, caplog):
        finding = {"file": "app.py", "title": "Example", "severity": "info"}
        with patch(
            "urllib.request.urlopen",
            side_effect=[
                TimeoutError("primary timed out"),
                self.response(json.dumps([finding])),
            ],
        ) as send:
            findings = self.review(tmp_path)
        assert len(findings) == 1
        assert findings[0]["title"] == "Example"
        assert findings[0]["source"] == "gemma"
        assert findings[0].get("model") == "gemma4:e4b"
        assert send.call_count == 2
        payloads = [json.loads(call.args[0].data) for call in send.call_args_list]
        assert [p["model"] for p in payloads] == [
            "inkling-2-mini:26b-a5b-nvfp4",
            "gemma4:e4b",
        ]
        assert all(p["think"] is False for p in payloads)
        assert all(p["options"]["num_predict"] == 4096 for p in payloads)
        assert payloads[0]["prompt"] == payloads[1]["prompt"]
        assert "inkling-2-mini:26b-a5b-nvfp4 failed" in caplog.text
        assert "primary timed out" in caplog.text
        assert "gemma4:e4b answered" in caplog.text

    @pytest.mark.parametrize("empty", ["", "   ", None])
    def test_empty_response_uses_fallback(self, empty):
        with patch(
            "urllib.request.urlopen",
            side_effect=[self.response(empty), self.response("[]")],
        ) as send:
            raw, _ = reviewer.call_ollama("review")
        assert raw == "[]"
        assert send.call_count == 2

    @pytest.mark.parametrize(
        "error", [urllib.error.URLError("offline"), ValueError("bad JSON")]
    )
    def test_exception_uses_fallback(self, error):
        with patch(
            "urllib.request.urlopen", side_effect=[error, self.response("[]")]
        ) as send:
            raw, _ = reviewer.call_ollama("review")
        assert raw == "[]"
        assert send.call_count == 2

    def test_both_fail_no_findings(self, tmp_path, caplog):
        with patch(
            "urllib.request.urlopen", side_effect=TimeoutError("timed out")
        ) as send:
            assert self.review(tmp_path) == []
        assert send.call_count == 2
        assert "gemma4:e4b failed" in caplog.text

    def test_both_fail_preserves_tuple(self):
        with patch(
            "urllib.request.urlopen", side_effect=TimeoutError("timed out")
        ) as send:
            assert reviewer.call_ollama("review") == ("", 0)
        assert send.call_count == 2

    @pytest.mark.parametrize("fallback", [None, "", "inkling-2-mini:26b-a5b-nvfp4"])
    def test_disabled_or_same_fallback_no_retry(self, monkeypatch, fallback):
        monkeypatch.setattr(reviewer, "OLLAMA_FALLBACK_MODEL", fallback)
        with patch(
            "urllib.request.urlopen", side_effect=TimeoutError("timed out")
        ) as send:
            assert reviewer.call_ollama("review") == ("", 0)
        assert send.call_count == 1

    def test_primary_model_reaches_findings(self, tmp_path):
        with patch(
            "urllib.request.urlopen",
            return_value=self.response('[{"file": "app.py", "model": "untrusted"}]'),
        ):
            findings = self.review(tmp_path)
        assert findings[0].get("model") == "inkling-2-mini:26b-a5b-nvfp4"
        assert findings[0]["source"] == "gemma"

    def test_metadata_identifies_empty_findings_and_clears_after_failure(self):
        metadata = {"model": "stale"}
        with patch(
            "urllib.request.urlopen",
            side_effect=[TimeoutError("timed out"), self.response("[]")],
        ):
            assert reviewer.call_ollama("review", metadata=metadata)[0] == "[]"
        assert metadata == {"model": "gemma4:e4b"}
        with patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")):
            assert reviewer.call_ollama("review", metadata=metadata) == ("", 0)
        assert metadata == {}

    def test_response_parse_failure_uses_fallback(self):
        with patch(
            "urllib.request.urlopen",
            side_effect=[io.BytesIO(b"not JSON"), self.response("[]")],
        ) as send:
            assert reviewer.call_ollama("review")[0] == "[]"
        assert send.call_count == 2

    def test_elapsed_time_includes_failed_attempt(self):
        with (
            patch("dnm_audit.reviewer.time.monotonic", side_effect=[10.0, 12.0]),
            patch(
                "urllib.request.urlopen",
                side_effect=[TimeoutError("timed out"), self.response("[]")],
            ),
        ):
            assert reviewer.call_ollama("review") == ("[]", 2000)


class TestOllamaConfig:
    @pytest.mark.parametrize("filename", ["config.py", "config.example.py"])
    def test_environment_overrides(self, monkeypatch, filename):
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://ollama.test:11434")
        monkeypatch.setenv("OLLAMA_MODEL", "test-model")
        settings = runpy.run_path(str(Path(reviewer.__file__).parent / filename))
        assert settings.get("OLLAMA_BASE_URL") == "http://ollama.test:11434"
        assert settings.get("OLLAMA_MODEL") == "test-model"

    def test_template_defaults(self, monkeypatch):
        monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
        monkeypatch.delenv("OLLAMA_MODEL", raising=False)
        settings = runpy.run_path(
            str(Path(reviewer.__file__).parent / "config.example.py")
        )
        assert settings.get("OLLAMA_BASE_URL") == "http://localhost:11434"
        assert settings.get("OLLAMA_MODEL") == "gemma4:e4b"
        assert settings.get("OLLAMA_FALLBACK_MODEL") == "gemma4:e4b"
        assert settings.get("OLLAMA_THINK") is False
        assert settings.get("OLLAMA_TIMEOUT_READ") == 120
