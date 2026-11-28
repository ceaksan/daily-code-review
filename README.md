# dnm-audit

Local CLI tool that performs rotating code health audits on your projects using static analysis and dual-LLM review (Claude Code CLI + Gemini CLI).

Not a PR reviewer. Scans your **existing codebase** for accumulated technical debt: duplicated code, architecture violations, complexity, type safety gaps, and resilience issues.

## How It Works

1. **Static scan** (Ruff, radon) pre-filters files and scores complexity
2. **SQLite** tracks file state: hash, complexity, last review lens/date, clean/dirty status
3. **5-lens rotation** reviews code from a different angle each weekday
4. **Dual-LLM** sends selected files to Claude and/or Gemini via their headless CLI modes
5. **Reports** are written as markdown to any directory (Obsidian vault, local folder, etc.)

### Lens Schedule

| Day | Lens | Focus |
|---|---|---|
| Monday | Architecture | Layer violations, pattern compliance, coupling |
| Tuesday | Duplication | Semantic DRY violations, shotgun surgery candidates |
| Wednesday | Complexity | Long functions, deep nesting, SRP violations |
| Thursday | Interfaces | Naming consistency, type safety, API contract drift |
| Friday | Resilience | Error handling, race conditions, N+1 queries, auth gaps |

Files reviewed with one lens are still candidates for other lenses. Clean files (same hash, same lens, zero findings) are skipped. Changed files are always re-reviewed.

## Requirements

- Python 3.12+
- [Claude Code CLI](https://docs.anthropic.com/en/docs/claude-code) and/or [Gemini CLI](https://github.com/google-gemini/gemini-cli)
- [Ruff](https://docs.astral.sh/ruff/) (Python linting)
- [radon](https://radon.readthedocs.io/) (cyclomatic complexity)

No pip dependencies. Uses Python stdlib only.

## Setup

```bash
git clone https://github.com/ceaksan/daily-code-review.git
cd daily-code-review

# Create your config
cp dnm_audit/config.example.py dnm_audit/config.py

# Edit config: set your project paths, LLM CLI paths, output directory
$EDITOR dnm_audit/config.py

# Make executable
chmod +x dnm-audit

# Optional: add to PATH
ln -sf $(pwd)/dnm-audit ~/bin/dnm-audit
```

### Config

Edit `dnm_audit/config.py` to add your repos:

```python
REPOS = [
    {
        "name": "my-app",
        "path": PROJECTS_DIR / "my-app",
        "architecture": "docs/architecture.md",
        "languages": ["python", "typescript"],
        "source_dirs": ["src/", "apps/"],
        "ignore_dirs": ["node_modules/", "__pycache__/", ".venv/"],
    },
]
```

Each repo needs:
- **name**: identifier used in reports and DB
- **path**: absolute path to repo on disk
- **architecture**: path to architecture doc (relative to repo root)
- **languages**: which static tools to run
- **source_dirs**: directories to scan
- **ignore_dirs**: directories to skip

### Ollama review configuration

Set `OLLAMA_BASE_URL` and `OLLAMA_MODEL` in `dnm_audit/config.py`, or override them
with environment variables. The template defaults to `http://localhost:11434`
and `gemma4:e4b`. For a remote Ollama installation, use its reachable URL.

`OLLAMA_THINK = False` disables thinking. `OLLAMA_FALLBACK_MODEL = "gemma4:e4b"`
enables one fallback attempt after a failed, empty, truncated or invalid primary
response. Both attempts request a JSON array of objects; a valid `[]` succeeds.
Set the fallback to an empty string to disable it; an identical primary and
fallback also makes only one attempt. Each request retains the 4096-token output
cap and uses the sum of `OLLAMA_TIMEOUT_CONNECT` and `OLLAMA_TIMEOUT_READ` as its
urllib timeout. Files in failed local batches remain eligible for retry, reports
identify incomplete reviews, and the command exits nonzero.

Files that do not fit the remaining source budget are deferred while later files
that fit are still included. Deferred files remain eligible and do not make the
run fail. Files larger than `GEMMA_MAX_CHARS_PER_BATCH` are reviewed individually
after all normal batches when they fit `GEMMA_MAX_CHARS_SOLO`, default 200,000.
Older config files automatically use that default. Both budgets count source
characters only; architecture, lens, static context and other prompt text are
additional. These limits do not guarantee a token count or total context fit.

Successful solo reviews are identified by path in CLI output and repository
reports. They use the same schema and fallback; failed solo calls leave the file
eligible and make the run fail. Remaining-budget deferrals stay deferred. Files
larger than the solo limit are reported by name and character count as oversized,
never truncated or marked reviewed. They stay eligible and can consume a future
selection slot. Reports and CLI output disclose omitted coverage.

Use `--local-only` to force Ollama and prohibit Claude, Gemini and Opus calls,
regardless of `--llm`. An unreachable Ollama exits with code 1 before opening the
state database. This flag cannot be combined with `--security`. Without it, the
existing cloud fallback on an unreachable Ollama remains available.

Findings retain `source: "gemma"` for historical statistics and include the
answering model in `model`. Warning logs identify failures and the model that
answered, including with `--quiet`. The Markdown renderer still displays the source
label; it does not yet display the model field.

## Usage

```bash
# Auto: today's lens, all repos
./dnm-audit

# See what would be reviewed without calling LLMs
./dnm-audit --dry-run

# Specific repo
./dnm-audit --repo my-app

# Override lens
./dnm-audit --lens architecture

# Full scan (ignore skip logic, review all files)
./dnm-audit --full

# Use only one LLM
./dnm-audit --llm claude
./dnm-audit --llm gemini

# Local models only, including on weekends with an explicit lens
./dnm-audit --local-only --lens architecture

# Run in background
./dnm-audit --quiet &
```

## Output

Reports are written to the configured output directory as markdown:

```
code-reviews/
  2026-03-11/
    my-app.md       # Per-repo findings
    DIGEST.md       # Aggregated summary
```

### Report Format

```markdown
# my-app

- Lens: Architecture
- Date: 2026-03-11 09:30
- Files reviewed: 15 / 120
- Findings: 3

## P0 Critical (1)

### Direct ORM in view
**apps/auth/views.py:42** | architecture

View bypasses service layer, querying DB directly.

**Suggestion**: Move query to AuthService.get_user_by_email()
```

## Architecture

```
dnm-audit              # CLI entry point
lib/
  config.py            # Your paths and repo list (gitignored)
  config.example.py    # Template for config
  db.py                # SQLite state tracking
  scanner.py           # File discovery + static analysis
  reviewer.py          # Claude/Gemini CLI wrapper
  reporter.py          # Markdown report builder
prompts/
  system-base.md       # Base review instructions
  lens-*.md            # 5 lens-specific prompts
tests/                 # 29 tests
```

### State Tracking

SQLite database at `~/.dnm-audit/state.db` tracks:
- File content hashes (detect changes)
- Complexity scores from radon
- Static issue counts from ruff
- Last review lens and date
- Clean/dirty status

Priority queue selects files by `(static_issues * 10 + complexity)` descending, unreviewed files first.

### Customizing Prompts

Edit files in `prompts/` to adjust review criteria. `system-base.md` defines the output JSON format. Each `lens-*.md` defines what to look for in that lens.

## Manual runs with SwiftBar

The executable plugin at `tools/swiftbar/dnm-audit.1m.sh` runs reviews on demand
with `--llm gemma --local-only`. It uses Bash, macOS tools, `sqlite3` and the
application's existing Python 3.12+ runtime. No virtual environment or installed
console script is needed. Configure the repo normally, then select a plugin
folder in SwiftBar settings and symlink the script into that folder:

```bash
DNM_AUDIT_ROOT="$HOME/Documents/DNM_Projects/daily-code-review"
SWIFTBAR_PLUGIN_DIR="$HOME/Library/Application Support/SwiftBar/Plugins"
mkdir -p "$SWIFTBAR_PLUGIN_DIR"
ln -s "$DNM_AUDIT_ROOT/tools/swiftbar/dnm-audit.1m.sh" "$SWIFTBAR_PLUGIN_DIR/dnm-audit.1m.sh"
open -a SwiftBar
```

Use your actual checkout and selected plugin folder in those variables. The
plugin resolves symlinks to find the checkout. It offers all repositories with
today's lens, five explicit lenses, and individual configured repositories whose
paths exist. On weekends select an explicit lens. Start returns immediately;
another start is refused until the detached run finishes. Stop terminates the
owned process group. This lock covers plugin starts, not independent CLI runs.

The title shows idle, running with elapsed time, or the last result. The menu
includes the last finish time, findings count, deferred and oversized counts when
available, exit code, report and log. A macOS
notification reports completion or failure. Local-only exit codes are 0 for
success, 1 for failure, 2 for invalid arguments and 3 for skipped work; Stop records
143. State and the latest log live in
`${XDG_STATE_HOME:-$HOME/.local/state}/dnm-audit/`.

Use the plain symlink above, without a wrapper. Put optional settings in
`${XDG_CONFIG_HOME:-$HOME/.config}/dnm-audit/swiftbar.env`; create the directory if
needed. Every invocation reads this file, including menu actions and the detached
worker, so settings do not depend on exports from a wrapper. For example:

```text
DNM_AUDIT_SNAPSHOT_DIR=$HOME/Sync/dnm-audit snapshots
DNM_AUDIT_PYTHON=/opt/homebrew/bin/python3
```

Use your chosen snapshot destination. Lines must be plain `KEY=VALUE`, without
`export` or shell quotes. Spaces and additional equals signs belong to the literal
value. A leading `~` or `$HOME`, alone or followed by `/`, expands to the home
directory; other substitutions and shell commands are never evaluated. Blank
lines, comments and unrecognized keys are ignored. Only the first four variables
below are accepted from the file. An already-set environment variable wins,
including an empty value. A missing file preserves the default behavior.

| Variable | Purpose |
| --- | --- |
| `DNM_AUDIT_REPO` | Override checkout discovery. |
| `DNM_AUDIT_PYTHON` | Python executable, defaults to `python3`; Homebrew paths are included. |
| `DNM_AUDIT_SNAPSHOT_DIR` | Explicit destination for successful-run database snapshots. |
| `XDG_STATE_HOME` | Override the base directory for plugin state. |
| `DNM_AUDIT_COMMAND` | Environment-only executable override for dry tests; receives the fixed local-only flags. |

With a snapshot directory configured, the plugin uses SQLite `.backup`, verifies
the copy, then publishes `state-<UTC timestamp>-<pid>.db` and keeps the latest ten
files matching its naming pattern. Runs with only deferred or oversized files
are successful and still take a snapshot. Use a dedicated folder in your chosen sync
location. It records the path in `last_snapshot`; failed or skipped reviews do
not create snapshots. A snapshot failure makes the overall result failed and
leaves the review's own exit code in `last_review_exit`. When the variable is
unset, no snapshot is attempted. Plugin installation does not install a schedule.

## Scheduling

### Option 1: Cron

Best for fully automated daily runs. Works headless, no active session needed.

```bash
# Run every weekday at 09:00
0 9 * * 1-5 /path/to/dnm-audit --quiet >> /tmp/dnm-audit.log 2>&1
```

| Pros | Cons |
|------|------|
| Runs unattended, no open terminal needed | No real-time feedback during review |
| System-level scheduling, survives reboots | Log-only output, need to check reports manually |
| Predictable, fires exactly on schedule | Errors are silent unless you check logs |

### Option 2: Claude Code `/loop`

Best for monitoring candidates during active development sessions. Requires Claude Code CLI.

```bash
# Check candidates every 30 minutes (dry-run, no LLM calls)
/loop 30m ./dnm-audit --dry-run --quiet

# Full review every 2 hours
/loop 2h ./dnm-audit --quiet
```

| Pros | Cons |
|------|------|
| Real-time feedback in your terminal | Only runs while Claude Code session is open |
| Easy to start/stop, no config files | Full review creates nested LLM calls (higher token cost) |
| Good for dry-run monitoring during dev | Not suitable for daily automation |

Both options can be combined: cron for the daily scheduled review, `/loop --dry-run` for candidate awareness during development.

## Local AI Pipeline

Captures every Claude Code edit as structured training data, runs local code reviews with Gemma 4 (via Ollama), and prepares a curated dataset for QLoRA fine-tuning. Goal: reduce cloud API cost by 50-70% while keeping review quality high.

### Phases

| Phase | Status | Description |
|-------|--------|-------------|
| 1. Dataset Collection | Active | PostToolUse hooks capture Edit/Write operations to JSONL |
| 2. Gemma Code Review | Implemented | Gemma 4 reviews via Ollama, critical findings escalate to Opus |
| 3. QLoRA Fine-tuning | Deferred | MLX-Tune on Mac Mini M1 16GB, pending 2,000+ approved examples |

### Dataset

Collected automatically at `~/.claude/datasets/`:

| File | Description |
|------|-------------|
| `opus-interactions.jsonl` | Active dataset (Edit + Write operations with instructions) |
| `opus-interactions-v0.jsonl` | Legacy: 360 records, instruction field empty (pre-fix) |
| `opus-training-approved.jsonl` | Reviewed and approved entries in instruction-tuning format |

### Collection Hooks

| File | Hook | Purpose |
|------|------|---------|
| `~/.claude/hooks/capture-prompt.sh` | UserPromptSubmit | Caches user prompt to /tmp |
| `~/.claude/hooks/training-collector.py` | PostToolUse | Filters and appends Edit/Write to JSONL |
| `~/.claude/hooks/training-review.py` | Standalone CLI | Review, filter, and export collected data |

### Quick Commands

```bash
# Collection statistics
python3 ~/.claude/hooks/training-review.py --stats

# Filter by project or date
python3 ~/.claude/hooks/training-review.py --stats --project daily-code-review
python3 ~/.claude/hooks/training-review.py --stats --since 2026-04-05

# Interactive review (approve/reject pending entries)
python3 ~/.claude/hooks/training-review.py

# Export approved entries for fine-tuning
python3 ~/.claude/hooks/training-review.py --export
```

### References

- [Full spec](docs/superpowers/specs/2026-04-03-local-ai-pipeline-design.md): architecture, data flow, escalation logic, metrics, risk assessment
- [Dataset README](~/.claude/datasets/README.md): JSONL schema, quality filters, collection rate, projections

## Security Mode (`--security`)

Manual SAST scan, separate from the daily lens rotation. Runs recon (maps the attack
surface and picks applicable vuln classes), per-class detection, and a refute-verify pass.
Claude-only, sequential, on-demand, not for cron.

```bash
# Full security scan, all repos
./dnm-audit --security

# One repo
./dnm-audit --security --repo my-app

# Recon only (see which classes/files would be scanned, no detect/verify calls)
./dnm-audit --security --dry-run --repo my-app
```

Report: `code-reviews/<date>/<repo>-security.md` with P0/P1/P2, plus "Capped (unverified)",
"Refuted", and "Not scanned" sections. Extend coverage by adding a `sec-<class>.md` prompt
and a `SECURITY_CATALOG` entry.

**Data note:** detection sends raw source (including files that may contain secrets) to the
Claude CLI, which transmits it to Anthropic. This is the same trust boundary as the lens
path. Do not run it on repos whose secrets you will not send, and rotate anything it surfaces.

## Tests

```bash
python -m pytest tests/ -v
```

## License

MIT
