# PR-Autopsy · Standalone Development Entry

**PR-Autopsy** is a standalone, English-first open-source counterfactual PR interrogator that detects AI-introduced silent regressions and test-gaming reward hacks via multi-language AST diffing (`PA001`–`PA010`) and isolated differential sandbox execution.

The canonical source repository lives at `C:/Ansel_Work/05-自研工具/PR-Autopsy/`, with a Windows directory junction at `C:/Ansel_Work/06-找工作/04-作品集与外发/micro_cases/pr-autopsy` preserving zero-breakage compatibility with the sibling reliability suite (`DriftRadar`, `ChaosLLM`, `ContextMRI`).

## Core Engineering Principles

1. **Deterministic First, Zero-Hallucination LLM Layer**: Core detection (`PA001`–`PA010`) and differential execution run 100% offline with zero external API calls. When `--use-llm` is enabled, LLM-proposed counterexamples are admitted into the report **only** after the isolated sandbox confirms a real before-vs-after behavioral divergence.
2. **Defense-in-Depth Sandbox**: Never import untrusted PR code in the host process. Python snapshots execute in two separate subprocesses with an import-time + call-time PEP 578 `sys.addaudithook` audit wall, hard wall-clock timeouts, and optional target `.venv` selection (`--python`). TypeScript/JavaScript snapshots use Tree-sitter AST analysis plus an optional isolated Node.js differential worker.
3. **Graceful Optional Dependencies**: `tree-sitter` (TS/JS), Node.js (TS/JS runtime diff), `openai` (LLM probes), and `DriftRadar` (`--invariants`) are cleanly optional; the core Python package runs with minimal dependencies (`pydantic`, `rich`, `typer`).
4. **English-First Public Surface**: All CLI output, SARIF rules, GitHub PR comments, HTML Behavior Diff Cards, MCP tool schemas, benchmarks, and docs are written in concise technical English.
5. **Backwards-Compatible Interop**: Preserve `--invariants` (`invariants.v1.json`) and the read-only `stdio` MCP contract (`python -B -X utf8 -m pr_autopsy mcp`).

## Common Commands

```powershell
# Run full automated test suite
python -B -X utf8 -m unittest discover -s tests -v

# Run bundled demo (generates HTML / SARIF / PR Comment / JSON)
python -B -X utf8 -m pr_autopsy demo

# Initialize .pr-autopsy.toml in a repository
python -B -X utf8 -m pr_autopsy init .

# Interrogate two Git refs with optional runtime test seed harvesting
python -B -X utf8 -m pr_autopsy inspect --repo . --base HEAD~1 --head HEAD --harvest-tests auto --fail-on-block

# Run reproducible FPR & TPR benchmark suite
python -B -X utf8 -m pr_autopsy benchmark

# Start read-only stdio MCP server
python -B -X utf8 -m pr_autopsy mcp

# Verify PyPI packaging (sdist + wheel)
python -B -X utf8 -m build --no-isolation
```

## Release Guardrails

- Keep `.runtime/`, `.references/`, `dist/`, and `*.egg-info/` untracked in Git.
- Pushing to a public GitHub remote, tagging releases, or publishing to PyPI requires explicit user authorization in the active turn.
