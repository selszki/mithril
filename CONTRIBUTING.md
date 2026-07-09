# Contributing to Mithril

Mithril is a **worker-owned security cooperative**. Every person who builds Mithril products is an owner. This document explains how to contribute code, docs, or community work — and how contribution leads to membership.

---

## Mission

> **Security. Privacy. Sovereignty.**

We build tools that put individuals back in control of their data, devices, and identity. The incentives of ownership shape the products that get built.

---

## What we believe

1. **Sovereignty first** — users own their data, infrastructure, and identity
2. **AI as amplifier** — augments human judgment, never replaces it
3. **Defense in depth** — multiple layers, no single point of failure
4. **Open by default** — why would we NOT open source this?
5. **Self-hostable** — privacy-respecting approaches before cloud-dependent ones

These aren't marketing. They're the filter for every PR. Before opening a PR, run your proposal through the [MITHRIL Design Checklist](MithrilDesign.md#3-mithril-design-checklist).

---

## How to contribute

### 1. Find a good first issue

Look for issues tagged:
- `good first issue` — small, well-scoped, beginner-friendly
- `help wanted` — we need help but it may take longer
- `security` — security-sensitive; please coordinate before opening a PR (see below)

### 2. Fork and create a branch

```bash
git fork
git checkout -b feat/short-descriptive-name
```

Branch name conventions:
- `feat/<thing>` — new feature
- `fix/<thing>` — bug fix
- `docs/<thing>` — documentation only
- `sec/<thing>` — security fix (see security-disclosure section below)
- `refactor/<thing>` — code cleanup, no behavior change

### 3. Make your changes

- Write code that matches the existing patterns of the product you're touching
- Add tests — every product has a `tests/` directory; new code should come with new tests
- Update docs if you change a public API
- Keep commits small and focused; use [Conventional Commits](https://www.conventionalcommits.org/) style

### 4. Run the verification checklist

Before opening a PR, every product should pass:

```bash
# Code compiles clean
python3 -m py_compile $(find src/ -name "*.py")

# Tests pass
pytest tests/ -v

# No TODOs in core paths
grep -rE "TODO|FIXME|XXX" src/ --include="*.py" | grep -v test_

# No hardcoded secrets (gitleaks if available)
gitleaks detect --no-git
```

### 5. Open a Pull Request

PRs should include:
- **What** changed (1–3 sentence summary)
- **Why** (link to the issue; explain the motivation)
- **How** (any non-obvious implementation decisions)
- **Testing** (what you ran; what you didn't run and why)
- **Security implications** (if any — even "none" is fine)

---

## Security vulnerability disclosure

**Please do not open a public GitHub issue for security vulnerabilities.**

Email **security@mithrilsecurity.coop** with:
- Description of the vulnerability
- Reproduction steps
- Affected versions / product
- Your name / handle for credit (optional)

We commit to:
- Acknowledge within **72 hours**
- Triage and provide a fix timeline within **7 days** for high/critical issues
- Public disclosure after a fix is released (we'll coordinate timing with you)
- Credit you in the security advisory (unless you prefer to remain anonymous)

A formal bug bounty program is planned once the cooperative is fully operational. In the meantime, significant security contributions earn fast-tracked membership.

---

## Community norms

- Be kind. Assume good faith. Disagree on ideas, not on people.
- No harassment, discrimination, or personal attacks. This includes but is not limited to: racism, sexism, homophobia, transphobia, ableism, casteism.
- We welcome people from all backgrounds, especially those most often excluded from the security industry.
- We do not tolerate doxxing, threats, or stalking of any community member.

Violations → private warning → public warning → ban. Decisions can be appealed to the worker-owners collectively.

---

## Path to membership

Mithril is a **cooperative**, not a corporation. You don't get "equity" — you get **membership** and a voice.

| Stage | What it means | How to get there |
|-------|---------------|------------------|
| **Contributor** | Submit PRs, issues, community help | Sign the CLA on your first PR |
| **Sustained contributor** | Multiple merged PRs, helps review others | After ~6 months of consistent contribution |
| **Member** | Voice in product direction + governance | Voted in by existing worker-owners |

Members have a voice. Members do not have equity stakes. This is by design — see [MithrilDesign.md § 5](MithrilDesign.md#5-cooperative-governance).

---

## Code of Conduct enforcement

Reports of violations go to **conduct@mithrilsecurity.coop**. All reports are reviewed by at least two worker-owners and kept confidential. We do not require a perfect victim; we require a good-faith process.

---

## License

By contributing, you agree your contributions are licensed under the **AGPL v3** (the same license as the rest of the project). If you need a different license for a specific contribution, discuss it in the PR — we'll work something out.

See [LICENSE](LICENSE) for the full AGPL text and the dual-licensing notice.

---

## Communication

- **GitHub Issues** — bug reports, feature requests
- **GitHub Discussions** — design questions, ideas, help
- **Email** — security@, conduct@, license@ (see above)
- **Monthly community call** — time TBD, recorded, public

Welcome. We're glad you're here. 🛡️
