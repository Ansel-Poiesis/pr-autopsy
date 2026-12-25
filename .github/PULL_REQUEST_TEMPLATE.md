## Summary

<!-- Describe what changed and why. -->

## Type of Change

- [ ] New detection rule or language backend
- [ ] Sandbox / counterexample engine improvement
- [ ] False-positive / false-negative fix
- [ ] HTML Behavior Diff Card / CLI / CI integration
- [ ] Documentation or benchmark update

## Verification

- [ ] `python -B -X utf8 -m unittest discover -s tests -v` passes locally
- [ ] `python -B -X utf8 -m pr_autopsy benchmark` maintains 0% Clean-Refactor FPR
- [ ] Updated `docs/RULES_REFERENCE.md` or user manuals if rules/flags changed
