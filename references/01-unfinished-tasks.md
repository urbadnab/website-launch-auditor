# 01 · Unfinished work and launch readiness

Find what the team meant to finish. These are readiness findings: they skip the security gates, but each needs `file:line` and one sentence on what a visitor experiences.

**Contents:** [Detect the stack](#detect-the-stack) · [Stubs and fake success](#stubs-and-fake-success) · [Dead UI](#dead-ui) · [Placeholder content](#placeholder-content) · [Test-mode leftovers](#test-mode-leftovers) · [Launch files](#launch-files) · [Pre-launch blocks](#pre-launch-blocks) · [Operations](#operations) · [Do not report](#do-not-report)

Patterns are ripgrep regular expressions: run them case-insensitively. Skip `node_modules`, `vendor`, `dist`, `build`, `.next`, `.git`, lockfiles and minified files.

## Detect the stack

| Evidence | Stack | Check first |
|---|---|---|
| `next.config.*`, `app/` or `pages/` | Next.js | Server Actions, route handlers, `proxy.*` / `middleware.*`, `NEXT_PUBLIC_*` |
| `nuxt.config.*`, `server/api/` | Nuxt | `runtimeConfig.public`, server routes |
| `svelte.config.*`, `+server.*` | SvelteKit | `+page.server.*` actions, `$env/static/public` |
| `astro.config.*` | Astro | API routes, `PUBLIC_*`, islands that never hydrate |
| `vite.config.*` with no server | SPA | Where the API lives; everything in the bundle is public |
| `manage.py`, `settings.py` | Django | `DEBUG`, `ALLOWED_HOSTS`, `manage.py check --deploy` |
| `artisan`, `composer.json` | Laravel | `APP_DEBUG`, exposed `.env`, `$guarded = []` |
| `config/routes.rb` | Rails | `force_ssl`, strong parameters |
| `wp-content/` | WordPress | Plugins, `xmlrpc.php`, user enumeration |
| `supabase/`, `firebase.json`, `*.rules` | Backend-as-a-service | RLS or security rules are the *only* access control |
| `vercel.json`, `netlify.toml`, `wrangler.*`, `Dockerfile`, `fly.toml` | Host | Headers, redirects, env scopes, cron routes |

Record exact versions from the **lockfile**, not the range in the manifest.

## Stubs and fake success

```text
\b(TODO|FIXME|HACK|XXX|WIP|TBD)\b
not[ _-]?implemented|NotImplementedError|coming soon
return\s+(null|undefined|\[\]|\{\s*\})\s*;?\s*//
setTimeout\(.*(resolve|success|sent|submitted|thank)
thank(s| you)|message sent|successfully (sent|submitted)|subscribed|be in touch
catch\s*(\([^)]*\))?\s*\{\s*(//.*)?\s*\}
```

Add the site's own language to the success-message pattern, then trace each message back to what triggers it.

Judge each hit by what it does to the visitor. A `TODO: rename variable` is noise. A `TODO: send email` in a contact handler is a finding.

**The most expensive stub is fake success.** Trace every submit handler to its real effect:

1. Does the handler call a server, or only set local state?
2. Does the server persist or send something, or just return `{ ok: true }`?
3. Is the success message shown when the request fails?
4. Is anyone told? A message saved to a table nobody watches is **Medium** until the owner names who checks it.

A form that says "Thanks, we'll be in touch" while dropping the message is **High**: the owner loses leads and never learns why.

Follow the same trace for signup, checkout, booking, password reset and newsletter.

## Dead UI

```text
href=["'](#|javascript:void\(0\);?)?["']
on(Click|Press|Submit)=\{\s*\(\w*\)\s*=>\s*(\{\s*\}|console\.|alert\()
@click=["']\s*["']
```

Also check, because no regex finds them reliably:

- Buttons outside a form with no handler, and forms with no `action`, handler or submit button.
- Navigation links whose target route does not exist. Build the route list from the file tree, then compare every internal `href`, `Link`, `redirect` and `router.push`.
- Buttons that stay enabled while submitting, so one click sends two orders.
- Menus, tabs and modals that do nothing at mobile width.
- Download links to files that are not in the repository.
- Steps with no way in: a page that needs an account when the site has no sign-in.

## Placeholder content

```text
lorem ipsum|dolor sit amet
(john|jane)[ .]doe|foo@bar|test@test|@example\.(com|org)
(\+?1[ -]?)?\(?555\)?[ -]?\d{3}[ -]?\d{4}|123[ -]?456[ -]?789
https?://(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?
Create Next App|Vite \+ React|Vite App|React App|Welcome to (Nuxt|Astro|SvelteKit)
https?://(www\.)?(facebook|instagram|linkedin|x|twitter|youtube|tiktok)\.com/?["']
picsum\.photos|placehold\.(co|it)|via\.placeholder|source\.unsplash
```

Look for template leftovers: a default favicon, another brand's name, invented testimonials or statistics, an old copyright year, a missing company address. Invented reviews are a legal risk in many countries, so ask the owner to confirm they are real.

## Test-mode leftovers

| Look for | Why it matters |
|---|---|
| `pk_test_`, `sk_test_`, `sandbox` in production config | Customers "pay" and no money arrives |
| Test CAPTCHA keys (Turnstile `1x000…`, reCAPTCHA `6LeIxAcT…`) | The CAPTCHA passes everyone |
| `DEBUG = True`, `APP_DEBUG=true`, `NODE_ENV` forced to `development` | Stack traces and settings leak |
| Seed or demo accounts, `admin/admin`, `if (email === "test@…")` | Anyone can log in. Triage in `03` |
| `/test`, `/debug`, `/playground`, `/storybook`, `/api/seed` routes | Attackers guess these first |
| Feature flags defaulting to on for unfinished features | Half-built pages go public |
| `ignoreBuildErrors`, `ignoreDuringBuilds` | The build hides real errors |
| Development stand-ins in the production path: a mailer that only records, data kept in memory or a local JSON file | Messages and orders vanish on restart. High |
| Server bound to `127.0.0.1`, or a hardcoded port | The app may not start on the host. Ask which host first |
| `console.log` of user data | Personal data in logs |

## Launch files

Report a missing file only when the site needs it.

| File or page | Needed when | Severity if missing |
|---|---|---|
| Custom 404 and 500 pages | Public site | Low, or Medium if visitors get a blank page, raw JSON or a stack trace |
| Page title | Public site | Medium if it is still the template default, otherwise Low |
| Favicon, social image | Public site | Low |
| `robots.txt`, `sitemap.xml` | The site should be found in search | Low, or Medium for large sites |
| Privacy policy | Any personal data: forms, analytics, accounts | High where the law requires it |
| Terms, refund and withdrawal pages | Selling or accounts | High where the law requires it |
| Cookie consent | Non-essential cookies or trackers for visitors in regions that require opt-in | High where the law requires it |
| `.env.example` | The app reads environment variables | Low |
| Committed lockfile | Any package manager | Medium |
| `/.well-known/security.txt` (RFC 9116) | Optional, useful for larger sites | Do not report; mention once |
| Web manifest, `llms.txt`, `humans.txt` | Optional | Do not report |

**Consent check:** confirm that analytics and ad tags wait for consent. A banner that appears after the scripts already ran does nothing. Look for tag snippets in the root layout that sit outside the consent gate.

You are not giving legal advice. Describe the gap and tell the owner to confirm the rule for their country.

**Clean build:** would a fresh clone build? Compare imports with the manifest, and check that the lockfile matches it and that type packages are listed. A production build that cannot succeed is High. Without running it, mark it `Needs verification`.

**Environment parity:** collect every `process.env.X`, `import.meta.env.X`, `os.environ` and `env()` name, then compare with `.env.example` and the docs. Report variables the code needs but nobody documented. You cannot see the host's dashboard, so list them as a pre-deploy check.

## Pre-launch blocks

A site that is not live yet *should* be hidden. Do not report that as a bug.

| Block | Treatment |
|---|---|
| Sitewide `Disallow: /`, staging password, or `noindex` on every page (including the only page of a one-page site) | Launch-day step: "remove on launch", with the exact file and line |
| `/admin`, `/api` disallowed | Fine. But `robots.txt` is public and protects nothing |
| `noindex` on some public pages but not others, or on a page in the sitemap | Finding, Medium: probably an accident |
| Canonical or `metadataBase` pointing at localhost or a preview URL | Finding, Medium |

## Operations

Ask the owner what the code cannot show. Put unanswered items in the report's "Not checked" section.

- **Rollback:** can they return to the previous version in minutes? Are database migrations reversible?
- **Backups:** do they exist, and has anyone restored one?
- **Monitoring:** will someone learn about an outage or an error spike before customers complain?
- **Domain:** does it auto-renew, is the registrar account protected with MFA, do `www` and the bare domain resolve to one address over HTTPS?
- **Email:** do messages from the live domain arrive, not only in test mode?
- **Spend:** are budget alerts or hard caps set on the host, AI, SMS and email providers?

## Do not report

- TODO comments with no effect on visitors or operators.
- Placeholder text in tests, stories, fixtures, seed files, or an input's `placeholder` attribute.
- Missing README, changelog or license in a private project.
- Code style, missing tests or refactoring ideas.
- `localhost` in development-only config or as a fallback that production overrides.
