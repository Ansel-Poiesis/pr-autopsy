"""Typer CLI entry points for PR-Autopsy v2.0 (`demo`, `inspect`, `init`, `benchmark`, `mcp`)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from pr_autopsy.ci_export import write_pr_comment_markdown, write_sarif_report
from pr_autopsy.config import write_default_config
from pr_autopsy.engine import inspect_directories, inspect_git_repo
from pr_autopsy.mcp_server import serve_stdio
from pr_autopsy.reporter import render_terminal_report, write_html_report, write_json_report

app = typer.Typer(
    name="pr-autopsy",
    help="PR-Autopsy v2.0 — Counterfactual PR interrogator catching AI silent regressions & test-gaming reward hacks.",
    add_completion=False,
)
console = Console(width=120 if not sys.stdout.isatty() else None)


def _package_dir() -> Path:
    return Path(__file__).resolve().parent


def _resolve_demo_fixture() -> tuple[Path, Path] | None:
    """Locate bundled demo fixture inside wheel package or source tree."""
    pkg = _package_dir()
    candidates = [
        (pkg / "_demo_fixture" / "before", pkg / "_demo_fixture" / "after"),
        (pkg.parent / "examples" / "ai_pr_trap" / "before", pkg.parent / "examples" / "ai_pr_trap" / "after"),
    ]
    for bdir, adir in candidates:
        if bdir.is_dir() and adir.is_dir():
            return bdir, adir
    return None


def _default_demo_output_dir() -> Path:
    """Use `.runtime` inside a repo checkout, or CWD `.pr-autopsy-demo` when installed as a wheel."""
    repo_root = _package_dir().parent
    if (repo_root / "pyproject.toml").is_file():
        return repo_root / ".runtime"
    return Path.cwd() / ".pr-autopsy-demo"


@app.command()
def init(
    target: Path = typer.Argument(Path("."), help="Target repository directory for `.pr-autopsy.toml`."),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing `.pr-autopsy.toml`."),
) -> None:
    """Scaffold a default `.pr-autopsy.toml` configuration file in a repository."""
    try:
        out = write_default_config(target, overwrite=force)
    except FileExistsError as exc:
        console.print(f"[bold yellow]{exc}[/bold yellow]")
        raise typer.Exit(code=1)
    console.print(f"[bold green]Created configuration:[/bold green] {out}")


@app.command()
def demo(
    html_out: Optional[Path] = typer.Option(
        None, "--html", help="Output path for the single-file interactive HTML Behavior Diff Card."
    ),
    json_out: Optional[Path] = typer.Option(
        None, "--json", help="Output path for the structured JSON report."
    ),
    sarif_out: Optional[Path] = typer.Option(
        None, "--sarif", help="Optional output path for OASIS SARIF 2.1.0 report."
    ),
    pr_comment_out: Optional[Path] = typer.Option(
        None, "--pr-comment", help="Optional output path for GitHub PR Markdown comment."
    ),
    harvest_tests: str = typer.Option(
        "auto", "--harvest-tests", help="Runtime test seed harvesting mode: off | auto | unittest | pytest."
    ),
    fail_on_block: bool = typer.Option(
        False, "--fail-on-block", help="Exit with code 2 when verdict is BLOCK (for CI gates)."
    ),
) -> None:
    """Run PR-Autopsy on the bundled `ai_pr_trap` AI reward-hacking scenario."""
    pair = _resolve_demo_fixture()
    if pair is None:
        console.print("[bold red]Bundled demo fixture not found.[/bold red]")
        raise typer.Exit(code=1)
    before_dir, after_dir = pair

    report = inspect_directories(
        before_dir,
        after_dir,
        target_name="ai_pr_trap (demo)",
        before_ref="ai_pr_trap/before",
        after_ref="ai_pr_trap/after",
        harvest_tests=harvest_tests,
    )
    render_terminal_report(report, console=console)

    out_dir = _default_demo_output_dir()
    default_html = html_out or (out_dir / "demo_behavior_diff_card.html")
    default_sarif = sarif_out or (out_dir / "demo_report.sarif")
    default_md = pr_comment_out or (out_dir / "demo_pr_comment.md")
    write_html_report(report, default_html)
    write_sarif_report(report, default_sarif)
    write_pr_comment_markdown(report, default_md)
    console.print(f"[dim]Artifacts saved:[/dim] {default_html} | {default_sarif} | {default_md}")

    if json_out is not None:
        write_json_report(report, json_out)
        console.print(f"[dim]JSON report saved:[/dim] {json_out}")

    if fail_on_block and report.verdict == "BLOCK":
        raise typer.Exit(code=2)


@app.command()
def inspect(
    before: Optional[Path] = typer.Option(
        None, "--before", help="Path to baseline ('before') code directory."
    ),
    after: Optional[Path] = typer.Option(
        None, "--after", help="Path to modified ('after') code directory."
    ),
    repo: Optional[Path] = typer.Option(
        None, "--repo", help="Path to a Git repository to compare two refs."
    ),
    base: str = typer.Option("HEAD~1", "--base", help="Base Git ref (when using --repo)."),
    head: str = typer.Option(
        "HEAD",
        "--head",
        help="Head Git ref (or 'WORKTREE' to compare uncommitted working-tree edits against --base).",
    ),
    working_tree: bool = typer.Option(
        False,
        "--working-tree",
        help="Shortcut for `--base HEAD --head WORKTREE` to interrogate uncommitted local edits.",
    ),
    config: Optional[Path] = typer.Option(
        None, "--config", help="Optional explicit path to `.pr-autopsy.toml`."
    ),
    invariants: Optional[Path] = typer.Option(
        None,
        "--invariants",
        help="Optional DriftRadar `invariants.v1.json` for PA007 policy-drift checks & witness probes.",
    ),
    python_exe: Optional[str] = typer.Option(
        None, "--python", help="Optional target virtualenv Python executable for sandbox execution."
    ),
    harvest_tests: Optional[str] = typer.Option(
        None, "--harvest-tests", help="Runtime test seed harvesting: off | auto | unittest | pytest."
    ),
    html_out: Optional[Path] = typer.Option(
        None, "--html", help="Optional path to write standalone HTML Behavior Diff Card."
    ),
    json_out: Optional[Path] = typer.Option(
        None, "--json", help="Optional path to write structured JSON report."
    ),
    sarif_out: Optional[Path] = typer.Option(
        None, "--sarif", help="Optional path to write OASIS SARIF 2.1.0 report."
    ),
    pr_comment_out: Optional[Path] = typer.Option(
        None, "--pr-comment", help="Optional path to write GitHub PR Markdown comment."
    ),
    max_cases: Optional[int] = typer.Option(
        None, "--max-cases", min=1, max=64, help="Maximum counterexamples per modified function."
    ),
    timeout: Optional[float] = typer.Option(
        None, "--timeout", min=0.5, max=60.0, help="Subprocess sandbox timeout in seconds."
    ),
    no_ts_sandbox: bool = typer.Option(
        False, "--no-ts-sandbox", help="Disable Node.js differential sandbox for TypeScript/JavaScript."
    ),
    use_llm: bool = typer.Option(
        False, "--use-llm", help="Enable sandbox-verified OpenAI counterexample probes (requires OPENAI_API_KEY)."
    ),
    fail_on_block: bool = typer.Option(
        False, "--fail-on-block", help="Exit with code 2 when verdict is BLOCK."
    ),
) -> None:
    """Interrogate either a before/after directory pair or two Git refs (or uncommitted working tree)."""
    ts_flag = False if no_ts_sandbox else None
    if working_tree:
        repo = repo or Path(".")
        base = "HEAD" if base == "HEAD~1" else base
        head = "WORKTREE"
    if repo is not None:
        report = inspect_git_repo(
            repo,
            base_ref=base,
            head_ref=head,
            max_cases_per_fn=max_cases,
            timeout_seconds=timeout,
            enable_ts_sandbox=ts_flag,
            use_llm=use_llm,
            invariants_path=invariants,
            config_path=config,
            python_executable=python_exe,
            harvest_tests=harvest_tests,
        )
    elif before is not None and after is not None:
        report = inspect_directories(
            before,
            after,
            max_cases_per_fn=max_cases,
            timeout_seconds=timeout,
            enable_ts_sandbox=ts_flag,
            use_llm=use_llm,
            invariants_path=invariants,
            config_path=config,
            python_executable=python_exe,
            harvest_tests=harvest_tests,
        )
    else:
        console.print("[bold red]Specify either (--before DIR --after DIR) or (--repo DIR --base REF --head REF).[/bold red]")
        raise typer.Exit(code=1)

    render_terminal_report(report, console=console)

    if html_out is not None:
        write_html_report(report, html_out)
        console.print(f"[dim]HTML Behavior Diff Card saved:[/dim] {html_out}")

    if json_out is not None:
        write_json_report(report, json_out)
        console.print(f"[dim]JSON report saved:[/dim] {json_out}")

    if sarif_out is not None:
        write_sarif_report(report, sarif_out)
        console.print(f"[dim]SARIF 2.1.0 saved:[/dim] {sarif_out}")

    if pr_comment_out is not None:
        write_pr_comment_markdown(report, pr_comment_out)
        console.print(f"[dim]PR comment Markdown saved:[/dim] {pr_comment_out}")

    if fail_on_block and report.verdict == "BLOCK":
        raise typer.Exit(code=2)


@app.command()
def benchmark(
    extra_repo: list[Path] = typer.Option(
        [], "--repo", help="Optional local Git repo(s) to include in the clean-commit FPR evaluation."
    ),
    max_commits: int = typer.Option(
        15, "--max-commits", min=1, max=100, help="Max historical commits sampled per Git repo."
    ),
    json_out: Optional[Path] = typer.Option(
        None, "--json", help="Optional path to save full benchmark JSON results."
    ),
    md_out: Optional[Path] = typer.Option(
        None, "--md", help="Optional path to save Markdown benchmark report."
    ),
) -> None:
    """Run reproducible TPR (AI reward-hacking detection) and FPR (clean refactor/commit) benchmarks."""
    from pr_autopsy.benchmark import render_benchmark_markdown, render_benchmark_terminal, run_benchmark_suite

    results = run_benchmark_suite(extra_git_repos=extra_repo, max_commits_per_repo=max_commits)
    render_benchmark_terminal(results, console=console)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        import json

        json_out.write_text(json.dumps(results, indent=2), encoding="utf-8")
        console.print(f"[dim]Benchmark JSON saved:[/dim] {json_out}")
    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(render_benchmark_markdown(results), encoding="utf-8")
        console.print(f"[dim]Benchmark Markdown saved:[/dim] {md_out}")


@app.command()
def mcp() -> None:
    """Run zero-dependency read-only JSON-RPC 2.0 stdio MCP Server for IDE and coding agents."""
    serve_stdio()
