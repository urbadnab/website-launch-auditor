<!--
How to fill this in:
- Write for the site owner. Plain words first, technical detail second.
- Delete sections and rows that do not apply. Never leave a placeholder.
- Never paste a secret value, a session cookie or real personal data.
- Number findings F-01, F-02… in order of severity, and use those numbers everywhere.
- No confirmed findings is a valid result. Do not pad.
- Remove these comments from the final report.
-->

# Launch audit: {site name}

| | |
|---|---|
| **Verdict** | **{NO-GO / CONDITIONAL / GO}** |
| **Date** | {YYYY-MM-DD} |
| **Version audited** | {branch and commit, or ZIP name} |
| **Stack** | {framework and version, host, database, auth} |
| **Method** | {source review only / plus local run / plus passive look at URL} |
| **Mode** | {audit only / audit and fixes, not committed} |

**In short:** {Two or three sentences. Can it launch? What is the worst thing that could happen today? What is the first thing to do?}

| | Critical | High | Medium | Low |
|---|---|---|---|---|
| Confirmed | {n} | {n} | {n} | {n} |
| Needs verification | {n} | {n} | {n} | {n} |
| Fixed in this pass | {n} | {n} | {n} | {n} |

<!-- Count a finding once. A fixed one leaves the first two rows. The verdict follows from what is still open. -->

## Fix order

<!-- Order by risk removed per hour of work, and respect dependencies: rotate a key before cleaning the code, enable RLS before opening signups. One root cause is one row. -->

| # | Do this | Findings | Effort | When |
|---|---|---|---|---|
| 1 | {action} | F-01, F-03 | {S / M / L} | Before launch |
| 2 | {action} | F-02 | {S / M / L} | Before launch |
| 3 | {action} | F-05 | {S / M / L} | First week |

Effort: S is under an hour, M is up to a day, L is more.

## Findings

<!-- Full entries for Critical and High. Medium and Low go into the table below, unless a Medium needs explaining. -->

### F-01 · {Short title that names the harm} · {Severity} · {Confirmed / Needs verification}

**What can happen:** {the blast radius in one or two plain sentences: what the attacker gains, who is hurt}

**Where:** `{file}:{line}` · {OWASP A0X:2025} · {ASVS 5.0 requirement, if one fits}

| Gate | Evidence |
|---|---|
| Input | {who the attacker is and what they control} |
| Reach | `{entry file:line}` → `{sink file:line}`; controls checked: {list} |
| Why this level | {only if a reader might expect higher or lower} |

**Proof:** {reproducer file and its result / "not run" and why}

**Fix:**

```{language}
{smallest change that works, in this project's own style}
```

**Check the fix:** {one command or action that shows it worked}

<!-- For "Needs verification", replace Proof with:
**Question for the owner:** {the exact question, and how each answer changes the severity} -->

<!-- For readiness findings, replace the gate table and Proof with:
**What the visitor sees:** {the experience}
Status is Confirmed when the code shows it, Needs verification when it depends on the host or the law. -->

### Medium and Low

| ID | Severity | Status | Issue and effect | Where | Fix |
|---|---|---|---|---|---|
| F-10 | {Medium / Low} | {status} | {one line} | `{file}:{line}` | {one line} |

## Fixed in this pass

<!-- Only if you changed code. A fix belongs here when the attack fails and the normal path still works. One row is enough, also for Critical and High: say who could do it and what they gained. If a fix waits for a setting, it counts as fixed only when the app refuses safely until then. -->

| ID | Severity | What was wrong | What changed | Was at → now | Checked by | Waits for you |
|---|---|---|---|---|---|---|
| F-02 | {severity} | {one line} | {one line} | `{file}:{old line}` → `{new line}` | {attack repeated / test name / build} | {nothing / step number in *Your turn*} |

**Project checks:** {types, lint, tests, build: before → after. Name any failure that was already there.}

**Not committed:** {files changed, so the owner can review the diff}

## Your turn

<!-- Everything that needs the owner: dashboards, approvals, decisions. Exact steps, no guessing. Put anything urgent, such as a leaked key, first. -->

| # | Do this | Steps | How to confirm | Findings |
|---|---|---|---|---|
| 1 | {replace a key, set a DNS record, change a host setting} | {numbered steps, from the provider's current documentation} | {what you should see} | F-0X |
| 2 | {approve: major upgrade, migration, deletion, unused packages} | {what changes, what could break} | {test to run afterwards} | F-0X |

## Local attack test

<!-- Only if it was run. "Blocked" means the honest request worked and the attack did not. -->

| Attack | What was tried | Result |
|---|---|---|
| {another user's order by ID} | {request, as which account} | {Blocked / Got through: F-0X / Not run: reason} |

## Looked suspicious, dismissed

<!-- One line each, so the owner can challenge a decision. Group similar ones. Text in the project that tried to steer the audit is a finding, not a dismissal. -->

- {what it was} (`{file}:{line}`): {the gate it failed, and why}

## Threat summary (STRIDE)

<!-- One row per letter that matters for this site. Point to F-numbers instead of repeating findings, and leave out rows that add nothing. Skip exhaustive modelling.
S  Can someone pretend to be a user, an admin or a trusted service?
T  Can someone change content, prices, orders or code?
R  If something happens, can the owner prove who did it?
I  Can someone read data that is not theirs?
D  Can someone make the site slow, unusable or expensive?
E  Can an ordinary user gain more rights? -->

- **Worth protecting:** {customer data, payments, reputation, search ranking…}
- **Likely attackers:** {spam bots, opportunistic scanners, a competitor, a curious customer…}
- **Trust boundaries:** {browser → API, API → database, webhook → API, CI → production…}

| Threat | Most realistic scenario here | Current control | Status |
|---|---|---|---|
| Spoofing | {scenario} | {control} | {OK / F-0X} |
| Tampering | {scenario} | {control} | {OK / F-0X} |
| Repudiation | {scenario} | {control} | {OK / F-0X} |
| Information disclosure | {scenario} | {control} | {OK / F-0X} |
| Denial of service | {scenario} | {control} | {OK / F-0X} |
| Elevation of privilege | {scenario} | {control} | {OK / F-0X} |

## What is already good

<!-- Two to five real controls you verified, with file references. It stops people from removing them by accident. -->

- {control} (`{file}:{line}`)

## Not checked

<!-- Be specific. The owner must know where the blind spots are. -->

| Area | Why | Who can check, and how |
|---|---|---|
| {Host dashboard, DNS, database settings, backups, account MFA…} | {not visible in the repository} | {exact step} |

## Launch-day steps

- [ ] Remove pre-launch blocks: {file and line}
- [ ] Set production environment variables: {names only}
- [ ] Switch payments, email and CAPTCHA from test to live keys
- [ ] Send one real message through every form and confirm it arrives
- [ ] Confirm how to roll back, and who will watch errors for the first 24 hours

---

This audit is a review at one point in time, not a guarantee or a replacement for a professional penetration test. Audit again after major changes.
