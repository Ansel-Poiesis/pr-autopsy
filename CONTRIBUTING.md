# Contributing to PR-Autopsy

Thank you for your interest in **PR-Autopsy**! Contributions that improve detection accuracy, lower false-positive rates on real-world repositories, or expand multi-language differential sandboxes are especially welcome.

## Development Setup

```bash
git clone https://github.com/Ansel-Poiesis/pr-autopsy.git
cd pr-autopsy
python -m pip install -e ".[all,dev]"
```

Optional: install Node.js `>= 22.6` (or `24+`) to enable the TypeScript/JavaScript differential sandbox.

## Running Tests & Benchmarks

```bash
# Run full unit & integration test suite
python -B -X utf8 -m unittest discover -s tests -v

# Run bundled demo and inspect generated HTML/SARIF/Markdown artifacts
python -B -X utf8 -m pr_autopsy demo

# Run reproducible TPR + Clean-Refactor FPR benchmark
python -B -X utf8 -m pr_autopsy benchmark

# Verify sdist + wheel packaging
python -B -X utf8 -m build --no-isolation
```

## Guidelines for New Rules (`PA0xx`)

1. **Diff-Scoped Only**: Every static rule must evaluate *net-new* risk introduced on modified lines (`changed_lines`), never historical debt in untouched code.
2. **Low False-Positive Bar**: Accompany every new rule with both a positive reward-hacking test and at least one clean-refactor negative test in `tests/` and `pr_autopsy/benchmark.py`.
3. **Never Execute Untrusted Code in Host**: Any dynamic verification must run inside isolated subprocess workers with explicit side-effect blocking and hard timeouts.
4. **English-First Public Surface**: Keep CLI messages, rule descriptions, SARIF metadata, PR comments, and docs in concise technical English.
