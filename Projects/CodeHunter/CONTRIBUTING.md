# Contributing to CodeHunter

Mithril is worker-owned and welcomes contributions from security researchers,
developers, and privacy advocates who share our values.

## Reporting Vulnerabilities

Found a security issue in CodeHunter itself?  
**Do NOT** open a public GitHub issue.  
Email: security@mithril.security (PGP available on request)

## Code Style

- Python: PEP 8, max line length 88 (Black compatible)
- TypeScript: Prettier defaults, strict null checks
- Commit messages: Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`)

## Pull Request Checklist

- [ ] Tests pass: `pytest tests/` (or `npm test`)
- [ ] TypeScript compiles: `npm run compile`
- [ ] Python compiles: `python3 -m py_compile src/`
- [ ] No new `print()` statements in production code
- [ ] AGPL license header on new files
- [ ] Scanner adapters normalize to `Finding` canonical schema

## AGPL Compliance

If modifying the backend server code, your modified version must be
distributable under AGPLv3. For proprietary modifications, contact
Mithril for a commercial license.

## Community Finding Contributions

Researchers can contribute findings via the `/community/contribute` API
endpoint. All contributions are anonymized. Trust scoring determines when
findings enter the shared intel database.

See SPEC.md §8 for the full trust scoring pipeline.
