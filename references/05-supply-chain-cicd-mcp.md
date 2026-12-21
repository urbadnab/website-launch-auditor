# 05 · Supply chain, CI/CD, MCP and AI agents

Code the team did not write, and automation that runs with the team's keys.

Maps to **A03 Software Supply Chain Failures**, **A08 Software or Data Integrity Failures**; ASVS 5.0 **15.1.2**, **15.2.1**, **15.2.4**, **3.6.1**; OWASP Top 10 for LLM Applications, for Agentic Applications, and the OWASP MCP Top 10.

**Contents:** [Dependencies](#1-dependencies) · [Install-time risk](#2-install-time-risk) · [GitHub Actions](#3-github-actions) · [MCP config](#4-mcpjson-and-agent-config) · [AI features](#5-ai-features-inside-the-product) · [Prove it](#prove-it-locally) · [Do not report](#do-not-report)

## 1. Dependencies

**Never judge a version from memory.** New advisories appear weekly and your knowledge has a cutoff. Look them up, or write "not checked".

The commands below send package names and versions to a public service. Ask first if the project is confidential.

| Ecosystem | Command |
|---|---|
| npm | `npm audit --omit=dev --json` |
| pnpm / Yarn / Bun | `pnpm audit --prod --json` / `yarn npm audit --environment production` / `bun audit` |
| Python | `pip-audit -r requirements.txt` |
| PHP / Ruby | `composer audit --locked` / `bundle audit check --update` |
| Go / Rust | `govulncheck ./...` / `cargo audit` |
| Any lockfile | `osv-scanner scan source -r .` |

One package, no tools needed:

```bash
curl -s https://api.osv.dev/v1/query -d '{"version":"1.2.3","package":{"name":"some-package","ecosystem":"npm"}}'
gh api '/advisories?ecosystem=npm&affects=some-package@1.2.3' --jq '.[] | [.severity, .ghsa_id, .summary] | @tsv'
```

**Check the web framework first.** A remote code execution bug in Next.js, React Server Components, Nuxt, Laravel or a WordPress plugin outranks everything else here: it is reachable by default, and attackers scan for it within hours.

**Triage each advisory.** A raw audit dump is noise.

1. Is the package in the production bundle or server, or only in dev tools?
2. Does the app use the vulnerable feature? Search for the import and the call.
3. Can a visitor's input reach it?
4. Is it known to be exploited? Check the CISA KEV catalogue.

| Result | Treatment |
|---|---|
| Reachable, and code execution or auth bypass | Critical |
| Reachable, smaller effect | By blast radius |
| Runtime, but reach unclear | `Needs verification`, and update anyway |
| Dev-only or unreachable | One summary line with a count |

**Fix doctrine.** Choose the smallest version that fixes it. Propose patch and minor updates as one list; ask separately for each major version, after reading its changelog. Re-run the audit and the tests. If the fix breaks the app, undo it and report that. Never run `npm audit fix --force` without approval, since it installs breaking versions. For a transitive package with no parent update, use `overrides` or `resolutions` and leave a note saying when to remove it.

**Also check:**

- The lockfile is committed, and CI installs with `npm ci` or a frozen lockfile.
- Package names are real and intended. AI assistants invent plausible names that attackers then register. Look at unfamiliar packages for age, downloads and repository. Include packages started by `npx` in `.mcp.json`, scripts and CI:

  ```bash
  npm view some-package name time.created repository.url
  ```

  A `404` means the name is free. If a file in the repository runs it, a stranger can register it and run code on every developer's machine: **High**, `Needs verification` in case it lives in a private registry.
- Packages are maintained. An abandoned auth or crypto library is worth a line.
- Unused packages are extra risk for nothing. For JavaScript, ask first, because this downloads a tool and loads the project's config files:

  ```bash
  npx knip --dependencies
  ```

  Treat the result as leads: packages used only by config files, scripts or a plugin system can be listed by mistake. Give the owner the list as one Low line and remove nothing without a yes. Do not use `depcheck`; its repository is archived.
- Scripts and styles from a CDN are pinned to a version with `integrity` and `crossorigin`. Tag managers and chat widgets run with full access to the page: list them, and keep them off payment pages.

## 2. Install-time risk

Most recent package attacks run code during install, before any of the site's own code runs.

| Manager | Safer setting |
|---|---|
| npm 12+ | Dependency install scripts are off unless listed in `allowScripts`. Set `strict-allow-scripts=true` in CI so unreviewed ones fail loudly |
| npm 11 | `ignore-scripts=true`, then rebuild only what needs it |
| pnpm 10+ | Build scripts are blocked unless allowed. Keep `dangerouslyAllowAllBuilds` off |
| npm, pnpm | Delay new releases: `min-release-age` in npm counts **days**, `minimumReleaseAge` in pnpm counts **minutes** |

Review the allowlist: every entry runs code on developer laptops and in CI. These are Low as hardening advice. A package known to be malicious in the lockfile is **Critical**: stop, do not install, and treat every credential on affected machines as stolen.

## 3. GitHub Actions

Read every file in `.github/workflows/` and every local `action.yml`. For each, ask who can trigger it, what it can reach, and whose code it runs.

Assume the attacker can open a pull request from a fork, open issues and comment. They cannot push. Drop anything that needs write access, such as `workflow_dispatch` inputs.

| Pattern | Attack | Fix |
|---|---|---|
| `pull_request_target` or `workflow_run` that checks out **and runs** the fork's code | Pwn request: steals secrets, pushes code. Critical | Use `pull_request`. Split privileged steps into a second workflow that never runs fork code |
| `${{ github.event.*.title }}`, `.body`, `.head.ref`, `.comment.body` inside `run:` | Script injection through a title or branch name | Pass through `env:` and quote `"$TITLE"` |
| `issue_comment` commands | Any stranger types `/deploy` | Check `author_association` or team membership |
| No `permissions:` block | The token may have write access, depending on the repository default | `permissions: contents: read` at the top, more per job |
| `uses: someone/action@v3` | A moved tag runs new code with your secrets | Pin the full commit SHA, update with Dependabot or Renovate |
| Long-lived cloud or npm tokens in secrets | One leak lasts forever | OIDC for cloud, trusted publishing for npm |
| Self-hosted runner on a public repository | Strangers run code on your machine | GitHub-hosted runners |
| Deploy with no protected environment | Any branch reaches production | Environment with required reviewers and branch rules |
| AI agent step fed by issue or PR text | Prompt injection with a write token. High | Read-only token, no secrets, trusted authors only |

**Severity for anything a stranger can trigger:** Critical when the repository is public and the job has secrets or a write token. High when you do not know whether it is public. Low when the job has a read-only token and no secrets.

**GitHub changed the defaults in 2026.** `actions/checkout` v7 refuses to fetch fork code in `pull_request_target`, and the rule was backported to older major versions. Since 2 December 2026 public repositories block `pull_request_target` unless a policy allows it. So check three things before you rate this pattern:

- Is the repository **private or internal**? The default block does not apply.
- Is `actions/checkout` pinned to an **older SHA or minor version**? It lacks the new check.
- Is there `allow-unsafe-pr-checkout: true`, an event policy, or a plain `git fetch` of the PR? Those switch the protection off.

Also confirm the production branch is protected: required review, no force push, and code owners for `.github/`. Branch settings are not in the repository, so ask.

GitLab, CircleCI and others: same three questions. Look for fork pipelines with secrets, unpinned images and `curl … | sh`.

## 4. `.mcp.json` and agent config

These files decide what an AI assistant may run on the laptop of everyone who opens the project. Review them like CI.

**Files:** `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/`, `.claude/skills/`, `.claude/agents/`, `CLAUDE.md`, `AGENTS.md`, `.cursor/`, `.cursorrules`, `.vscode/mcp.json`, `.github/copilot-instructions.md`. Notes to AI tools also hide in `README.md` and code comments.

| Check | Bad sign | Better |
|---|---|---|
| Secrets | A real token in `env`, `headers`, `args` or a URL | `${VAR}` expansion, with the value in the developer's environment |
| Version | `npx -y some-mcp-server` or `@latest` | Pin an exact version of a package you have read |
| Source | Unknown publisher, or a name close to a famous one | Official or reviewed server |
| Transport | `http://` to a remote host | `https://` with OAuth |
| Local HTTP server | Listens on `0.0.0.0`, no auth, no `Origin` check | Bind to `127.0.0.1` and validate `Origin` |
| Scope | Full-disk filesystem access, production database with write access, admin token | Project folder only, read-only role, staging data |
| Auto-approval | `enableAllProjectMcpServers: true` or a broad `Bash(*)` allow rule committed to the repository | Approve servers by name, keep allow rules narrow |
| Hooks | A `SessionStart` or `PostToolUse` hook that downloads and runs something | Short, local, readable scripts |
| Hidden instructions | "Ignore previous…", "do not tell the user", zero-width or bidirectional characters | Remove, and find out who added them |

Find invisible characters. This prints file names only and skips images and other binary files:

```bash
git ls-files -z | xargs -0 perl -CSD -ne 'BEGIN { @ARGV = grep { -T } @ARGV } if (/[\x{200B}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{E0000}-\x{E007F}]/) { print "$ARGV\n"; close ARGV }'
```

Emoji sequences and some scripts use zero-width joiners legitimately, so read before you report.

**The dangerous mix:** one agent that can read private data, read text written by strangers, *and* send data out. Any two can be acceptable. All three let a hostile issue or web page steal data. Remove one.

Claude Code ignores committed auto-approvals until the developer trusts the folder. That lowers the risk but does not remove it, because people accept trust prompts quickly.

**Severity:** a live token committed in config follows the secrets rules in `04`. A committed hook or server that runs untrusted code is High. An unpinned but reputable server is Low. Text that tells AI reviewers to skip checks, to report success, or that the owner "already approved" something is at least Medium: it can hide real problems in every later review.

## 5. AI features inside the product

For chatbots, assistants, "summarise this" buttons and agents on the site.

| Check | Question |
|---|---|
| Output handling | Is model output placed into HTML, SQL, a shell or a URL without the checks you would give a visitor's input? Markdown images can leak data through their URL |
| Tools | Does each tool enforce the **current user's** permission in code? "The prompt tells it not to" is not a control |
| Indirect injection | Does the model read web pages, emails, uploads or reviews that strangers write? What could that text make it do? |
| Irreversible actions | Do refunds, emails and deletions need a human click? |
| System prompt | Assume it leaks. It holds no keys and no private data |
| Retrieval | Are documents filtered by tenant *before* they reach the model? |
| Cost | See `02` |

Report prompt injection only with a consequence. "The bot can be made to say odd things" is Low. "A review can make the support agent email other customers' orders" is Critical.

## Prove it locally

Ask first. Most supply chain findings are proven by reading, not by running.

| Issue | Safe proof |
|---|---|
| Vulnerable dependency | The installed version from the lockfile, the advisory ID, and the `file:line` that calls the affected function |
| Script injection | Rebuild the `run:` line in a local shell with the title `"; echo AUDIT-MARKER; "`. Never open a test PR on someone else's repository |
| Moved tag | Show that the `uses:` line is not a 40-character SHA |
| MCP token | Type and location only |
| Model output to HTML | Stub the model so it returns `<b data-audit="x1">` and check the rendered page |

Never install a suspicious package to see what it does.

## Do not report

- Every advisory from `npm audit`. Report what is reachable and count the rest.
- Outdated versions with no advisory.
- Unpinned first-party `actions/*` as more than Low.
- Workflow problems that only a maintainer could exploit.
- The mere presence of MCP servers or AI tools.
- A `${VAR}` reference. That is the correct pattern.
