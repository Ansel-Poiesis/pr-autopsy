# Security Policy

## Scope & Sandbox Security Model

PR-Autopsy executes modified target functions inside isolated child processes guarded by:

- **Python**: Import-time and call-time PEP 578 `sys.addaudithook` Audit Wall blocking filesystem writes/deletions, subprocess launches, network sockets, and mutating registry operations, paired with strict wall-clock timeouts and a temporary working directory.
- **TypeScript / JavaScript**: Node.js `--permission` with read-only filesystem scoping (`--allow-fs-read`) and blocked `globalThis.fetch`.

These controls protect against accidental side effects and common reward-hacking hazards in developer workstations and trusted CI pipelines. **They are not a hard OS-level container boundary** against actively malicious native extensions, C-level exploits, or hostile untrusted code. When running PR-Autopsy against untrusted third-party pull requests, execute it inside a network-disabled container or ephemeral CI runner with minimal credentials.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.4.x` | Yes |
| `< 2.4` | Please upgrade to the latest `2.4.x` release |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (such as Audit Wall escapes, command injection in Git ref handling, or XSS in generated HTML cards).

Instead, use **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab) so we can reproduce, patch, and coordinate disclosure responsibly.
