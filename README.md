# Website Launch Auditor

A skill for **Claude Code** and **Claude Desktop** that answers one question before you go live: *is this site ready, and what would an attacker do to it on day one?*

You get a short report with a `GO`, `CONDITIONAL` or `NO-GO` verdict, findings ranked by severity, and a fix order you can work through from top to bottom. If you ask for it, the skill also fixes the problems and tries to break into your app on `localhost` to check the fixes.

```text
> Audit this site before launch
```

```text
> We ship today. Audit and harden this app, then attack-test it locally
```

## What it checks

| Area | Examples |
|---|---|
| **Unfinished work** | Forms that say "sent" but send nothing, dead buttons, placeholder text, test keys, missing legal pages |
| **Spam and DoS** | Endpoints without working rate limits, CAPTCHAs never verified on the server, email relays, unlimited AI bills |
| **Access and login** | Other users' data, missing admin checks, every route to defacement, passkeys versus passwords, sessions, password reset, alerts for suspicious logins |
| **Web security** | OWASP Top 10:2025, server-side validation, injection, XSS, uploads, CORS, CSRF, headers, Supabase RLS and Firebase rules |
| **Payments** | Prices the buyer can change, coupons used twice, forged or repeated webhooks |
| **Secrets** | Keys in code, in Git history and in the browser bundle, with a safe rotation order |
| **Supply chain** | Reachable dependency CVEs, unused packages, GitHub Actions, `.mcp.json` and AI agent configuration |
| **Experience** | Error states, WCAG 2.2 AA, Core Web Vitals, SEO, social previews |

## Why the reports stay short

Most automated audits bury two real problems under fifty theoretical ones. Here, a security finding is reported only if it passes three gates:

1. **Input:** an attacker controls the value or the request.
2. **Reach:** there is a traced path to the dangerous code, with no control on the way.
3. **Blast radius:** someone gains something, and someone is hurt.

If one gate depends on something the code cannot show, such as a setting in your hosting dashboard, the finding is marked *Needs verification* with the exact question to answer. Everything else is dismissed, with a one-line reason so you can disagree.

For Critical and High findings the skill can write a small **local reproducer**: a script that proves the problem on `localhost` and later works as a regression test. It asks first.

## When you ask it to fix things

By default the skill only reads. If you ask for fixes or hardening, it works through one section at a time and runs your tests and build after each one. A finding counts as fixed only when the attack fails and the normal path still works.

It asks for a separate yes before it deletes files, runs a migration that is destructive or not local, upgrades a major version, adds a package, commits, pushes or deploys. For anything outside the code, such as rotating a key or changing DNS, you get numbered steps.

## Install

### Claude Code

For all your projects:

```bash
git clone https://github.com/urbadnab/website-launch-auditor.git ~/.claude/skills/website-launch-auditor
```

On Windows (PowerShell):

```powershell
git clone https://github.com/urbadnab/website-launch-auditor.git "$env:USERPROFILE\.claude\skills\website-launch-auditor"
```

For one project, shared with your team, copy the folder to `.claude/skills/website-launch-auditor/` in that repository (without its `.git` folder) and commit it.

Update later:

```bash
git -C ~/.claude/skills/website-launch-auditor pull
```

### Claude Desktop

**Code tab:** local sessions read `~/.claude/skills/`, so the command above is all you need.

**Chat and Cowork:** upload the skill as a ZIP. The folder inside the ZIP must be called `website-launch-auditor`, so build it like this:

```bash
git clone https://github.com/urbadnab/website-launch-auditor.git
```

```bash
git -C website-launch-auditor archive --format=zip --prefix=website-launch-auditor/ -o website-launch-auditor.zip HEAD
```

The ZIP appears inside the cloned folder. Then:

1. Turn on code execution and file creation in **Settings → Capabilities**.
2. Open **Customize → Skills**, choose **Add → Upload skill**, and pick the ZIP.
3. Switch the skill on.

> GitHub's **Download ZIP** button names the folder `website-launch-auditor-main`. If you use it, unpack it, rename the folder to `website-launch-auditor`, and zip it again.

Menu names change from time to time. If yours look different, see Anthropic's guide to [using skills](https://support.claude.com/en/articles/12512180-using-skills-in-claude).

## Use

Ask in your own words, or type `/website-launch-auditor` in Claude Code.

| You want | Say |
|---|---|
| The full audit | "Run a pre-launch audit of this project" |
| One area | "Audit only spam and DoS protection" |
| The attacker's view | "How could someone deface this site?" |
| Secrets | "Check this repo and its Git history for leaked secrets" |
| Proof | "Write a local reproducer for F-01" |
| Fixes | "Fix everything marked *Before launch*, then re-check" |
| Audit and fixes in one go | "Audit and harden this app before we ship today" |
| A local attack test | "Try to break into the app on localhost and tell me what got through" |

### What works where

| | Claude Code and Desktop Code tab | Desktop chat |
|---|---|---|
| Reads your project | Directly | From a ZIP you attach |
| Git history check for secrets | Yes | Only if the ZIP contains `.git` |
| Dependency advisories | Yes | Depends on network settings |
| Local reproducers and attack test | Yes, against your dev server | Usually written for you to run |
| Fixes | In your working folder, not committed | As changed files or a patch |

To attach a project in chat, send committed files only. This leaves out `node_modules` and your ignored `.env`:

```bash
git archive --format=zip -o ../my-site.zip HEAD
```

## How it is built

```text
website-launch-auditor/
├── SKILL.md                             # Workflow, ground rules, triage rubric
├── references/                          # Loaded only when the project needs them
│   ├── 01-unfinished-tasks.md
│   ├── 02-anti-spam-and-dos.md
│   ├── 03-access-control-and-auth.md
│   ├── 04-web-security-and-secrets.md
│   ├── 05-supply-chain-cicd-mcp.md
│   ├── 06-ux-perf-seo.md
│   └── 07-hardening-and-local-tests.md  # Only when you ask for fixes or an attack test
├── templates/
│   └── audit-report.md                  # Report, STRIDE summary, fix order
├── README.md
├── LICENSE
└── .gitignore
```

`SKILL.md` stays small so it costs little context. Claude opens a reference file only when it matches your stack.

**Before you trust any skill, read it.** This one is plain Markdown: no bundled scripts, no hooks, no MCP servers, and no pre-approved tools. Claude still asks for permission as usual.

## Responsible use

- Audit only sites you own or have written permission to test.
- The skill is read-only by default. It sends test requests only to `localhost`, or to a staging site you confirm is yours. It does not flood or touch production. To check a login limit it sends at most 20 wrong passwords, to a throwaway account on your own machine.
- It never prints, uses or validates secrets it finds. It reports the type, the location and at most a masked form such as `sk_live_…a1b2`.
- Reports describe real weaknesses. Keep them private until the problems are fixed, and do not commit them to a public repository.
- If you find a problem in someone else's site, stop and report it privately, for example through their `security.txt`.

You are responsible for how you use this skill and for following the law where you live.

## Limits

- It is a review by an AI model. It can miss problems and it can be wrong. It does not replace a professional penetration test, especially for payments, health data or large user bases.
- It cannot see hosting dashboards, DNS, live database settings or account security. Those go into the report's *Not checked* section.
- Dependency checks use live advisory databases, because any list written into a skill is soon out of date. Those lookups send package names and versions to the registry or to OSV.
- Notes on consent, privacy and accessibility law are prompts for the owner, not legal advice.

## Contributing

Issues and pull requests are welcome. Please:

- Keep `SKILL.md` under about 1,500 tokens and put detail in `references/`.
- Give every new check a "do not report" condition. Low noise is the point of this project.
- Link a primary source for facts that can change, such as defaults, limits and standards.
- Use made-up values in examples. Never include a real secret or a real target.

Found a security problem in the skill itself, such as an instruction that could cause harm? Please use GitHub's private vulnerability reporting instead of a public issue.

## Credits

The text here is original. The approach builds on ideas from these projects, all worth a look:

| Idea | Projects |
|---|---|
| Stack detection, launch readiness, expected pre-launch blocks | [bzsasson/pre-launch-audit-skill](https://github.com/bzsasson/pre-launch-audit-skill), [datamade/site-launch-checklist](https://github.com/datamade/site-launch-checklist), [squirrelscan/skills](https://github.com/squirrelscan/skills) |
| OWASP and ASVS mapping, confidence-based triage | [agamm/claude-code-owasp](https://github.com/agamm/claude-code-owasp), [TarkinLarson/asvs-auditor](https://github.com/TarkinLarson/asvs-auditor), [addyosmani/agent-skills](https://github.com/addyosmani/agent-skills), [getsentry/skills](https://github.com/getsentry/skills) |
| Threat model first, proof by reproducer, authorised testing | [PostHog/posthog](https://github.com/PostHog/posthog), [trilwu/secskills](https://github.com/trilwu/secskills), [alirezarezvani/claude-skills](https://github.com/alirezarezvani/claude-skills), [hassan-algo/open-sesame](https://github.com/hassan-algo/open-sesame), [Stickman230/claude-pentest](https://github.com/Stickman230/claude-pentest), [Eyadkelleh/awesome-skills-security](https://github.com/Eyadkelleh/awesome-skills-security) |
| Secrets, SAST, supply chain, CI and agent security | [trailofbits/skills](https://github.com/trailofbits/skills), [GitGuardian/agent-skills](https://github.com/GitGuardian/agent-skills), [snyk/studio-recipes](https://github.com/snyk/studio-recipes), [semgrep/skills](https://github.com/semgrep/skills), [dralgorhythm/claude-agentic-framework](https://github.com/dralgorhythm/claude-agentic-framework), [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) |

Standards: [OWASP Top 10:2025](https://owasp.org/Top10/2025/), [OWASP ASVS 5.0](https://github.com/OWASP/ASVS), [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), [WCAG 2.2](https://www.w3.org/TR/WCAG22/), [Core Web Vitals](https://web.dev/articles/vitals).

This is an independent project. It is not affiliated with or endorsed by Anthropic, OWASP or any project listed above.

## License

[MIT](LICENSE)
