# 04 · Web security and secrets

Every pattern here is a lead, not a finding. Run patterns case-insensitively. Open the file, trace the value back to a request, and pass the three gates in `SKILL.md`.

**Contents:** [OWASP map](#owasp-top-102025-map) · [Injection](#injection) · [XSS](#cross-site-scripting) · [SSRF, paths, uploads](#ssrf-paths-and-uploads) · [RLS and rules](#row-level-security-and-backend-rules) · [CORS, CSRF, headers](#cors-csrf-and-headers) · [Webhooks](#webhooks) · [Errors and logs](#errors-and-logs) · [Secrets](#secrets) · [Optional scanners](#optional-scanners) · [Prove it](#prove-it-locally) · [Do not report](#do-not-report)

## OWASP Top 10:2025 map

Use these labels in the report. Walk the list once at the end to find categories you never looked at.

| ID | Category | Covered in | ASVS 5.0 |
|---|---|---|---|
| A01 | Broken Access Control (includes SSRF) | `03`, here | V8, 1.3.6 |
| A02 | Security Misconfiguration | here | V3.4, V13.4 |
| A03 | Software Supply Chain Failures | `05` | V15.2 |
| A04 | Cryptographic Failures | here, `03` | V11, V12, V14 |
| A05 | Injection (includes XSS) | here | V1.2, V1.3 |
| A06 | Insecure Design | `02`, `03` | V2 |
| A07 | Authentication Failures | `03` | V6, V7, V9, V10 |
| A08 | Software or Data Integrity Failures | `05`, webhooks here | V1.5, V3.6 |
| A09 | Security Logging and Alerting Failures | here | V16 |
| A10 | Mishandling of Exceptional Conditions | here, `02` | V16.5 |

## Injection

| Type | Dangerous | Usually safe |
|---|---|---|
| SQL | String building: `` `... ${id}` ``, `"..." + id`, f-strings, `$queryRawUnsafe`, `sql.raw`, `.extra()`, `whereRaw` with concatenation | ORM methods, `?` or `$1` placeholders, tagged templates that bind (Prisma `$queryRaw`, Drizzle `sql`) |
| NoSQL | `find(req.body)`, so `{"password": {"$ne": null}}` logs in | Values cast to string or checked by a schema |
| Command | `exec`, `execSync`, `shell: true`, `os.system` with input | `execFile` or `spawn` with an argument array and a fixed program |
| Template | Input *is* the template: `render_template_string(input)`, `ejs.render(input)` | Input passed as a variable |
| Code | `eval`, `new Function`, `vm.runInContext`, `pickle.loads`, `yaml.load`, PHP `unserialize` | `JSON.parse`, `yaml.safe_load` |

```text
\b(select|insert into|update|delete from)\b.*(\$\{|["']\s*\+|["']\s*%\s*\w|\.format\()
\bf["'].*\b(select|insert into|update|delete from)\b.*\{
(queryRawUnsafe|executeRawUnsafe|whereRaw|sql\.raw|\.extra)\(
\b(exec|execSync)\(\s*[`"'].*(\$\{|["']\s*\+)|shell\s*=\s*True|shell:\s*true
\beval\(|new Function\(|pickle\.loads?\(|yaml\.load\(
```

The first pattern also matches safe tagged templates such as `` $queryRaw`…${id}` ``, so read each hit. Multi-line queries need `rg -U` or a look at every file that talks to the database.

Column names and sort order cannot be bound as parameters. `ORDER BY ${sort}` needs an allowlist even in code that binds everything else.

## Cross-site scripting

Frameworks escape text by default, so hunt where code opts out. Servers that build HTML from strings escape nothing, so there read every place a value enters the page.

```text
dangerouslySetInnerHTML|v-html|\{@html|\[innerHTML\]|bypassSecurityTrust
\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write\(
\|\s*safe\b|mark_safe\(|autoescape\s+(off|false)|\{!!|<%-|raw\s*\(|html_safe
\b(res|response|reply)\.(end|send|write)\(.*(\$\{|["'`]\s*\+)
\.replace\(\s*["'`/]\{\{
```

| Check | Detail |
|---|---|
| Who writes the HTML? | A visitor: likely High, or Critical if admins view it. An editor you trust: usually fine. The codebase itself: not a finding |
| Sanitiser | DOMPurify or similar, applied on *output*, with no later string editing |
| Markdown | Raw HTML disabled or sanitised |
| Links | `href={user.website}` accepts `javascript:`. Allow `https:` and `http:` only |
| JSON in a script tag | `<script>… = ${JSON.stringify(data)}` needs `<` escaped as `\u003c` |
| SVG | Uploaded SVG opened directly runs script. Serve it as a download or from another domain |
| `postMessage` | The listener checks `event.origin` |

Stored XSS that reaches an admin session is full site takeover. Rate it by that path.

## SSRF, paths and uploads

**SSRF.** A server-side fetch of a user-supplied URL can reach cloud metadata or internal services. Typical sources: link previews, image proxies, webhook testers, PDF renderers, "import from URL". Gate 2 needs control of the **host**. Control of the path on a fixed host is rarely a finding.

Fix: allowlist hosts. If any host must work, resolve DNS first, refuse private, loopback and link-local addresses, connect to the address you checked, and re-check each redirect.

**Path traversal.** `readFile(join(dir, req.params.name))` with `../`. Resolve the path and confirm it still starts with the base directory plus a separator, or look files up by ID.

**Open redirect.** `redirect(searchParams.next)`. Low alone. High when it carries an OAuth code or token. Accept only paths that start with a single `/`, and reject `//` and `/\`.

**Uploads.** Check size, type by content rather than extension, and a filename generated by you. Store outside the web root or on a separate domain, never where the server would execute the file.

## Row-level security and backend rules

With Supabase, Firebase or PocketBase the browser talks to the database directly. The public key is public by design, so **the rules are the whole access control layer**.

**Supabase / Postgres.** Read the migrations in order and work out the final state of each table in an exposed schema (usually `public`).

```text
create table (if not exists )?("?public"?\.)?"?\w+
enable row level security|disable row level security
using\s*\(\s*true\s*\)|with check\s*\(\s*true\s*\)
security definer|security_invoker
```

| Check | Result |
|---|---|
| Table in an exposed schema, RLS never enabled, `anon` or `authenticated` holds a grant | Anyone with the public key reads or writes it. Critical for personal data. Newer projects may not grant access automatically, so look for grants or mark `Needs verification` |
| `using (true)` for `select` | Fine for public content, Critical for orders, messages or profiles with emails |
| `using (true)` for `insert`, `update` or `delete` | Anonymous defacement |
| `update` policy that lets users change `role`, `user_id` or `price` | Privilege escalation. Policies are per row, so protect columns with grants or a trigger |
| View over a protected table | Skips RLS unless created with `security_invoker = true` |
| `security definer` function | Runs as its owner. Needs an inner permission check and a fixed `search_path` |
| Storage buckets | Policies on `storage.objects` limit who writes and to which folder |
| `sb_secret_…` or `service_role` key in client code | Skips every policy. Critical |
| Policy depends on `user_metadata` | Users can edit it. Use `app_metadata` |

**Status.** If the migrations are complete and grant access without RLS, the finding is `Confirmed`, even when no client code uses the table yet: the API is open as soon as the migration runs. Tables created in the dashboard do not appear in migrations. For those, ask for this read-only query, or mark it `Needs verification`:

```sql
select schemaname, tablename, rowsecurity from pg_tables where schemaname = 'public' order by rowsecurity;
```

Check the opposite too: a role the app uses that has no grant or policy makes the feature fail for everyone. That is a readiness finding.

**Firebase.** `allow read, write: if true`, `if request.auth != null` on other people's documents, and expired test-mode rules. Check Firestore, Realtime Database *and* Storage.

## CORS, CSRF and headers

**CORS** only relaxes the browser's protection. It is a finding when a hostile site can read private data:

- The `Origin` header is reflected **with** `Access-Control-Allow-Credentials: true` on a response that depends on cookies. High.
- The allowlist uses `startsWith`, `endsWith` or `includes`, so `example.com.evil.net` passes.
- `null` is allowed with credentials.

`Access-Control-Allow-Origin: *` on public data without credentials is fine.

**CSRF** applies when the browser attaches the credential by itself, as with cookies. Bearer tokens in a header are not affected.

- State changes never happen on `GET`.
- Session cookies set `SameSite=Lax` or stricter, *plus* a token, an `Origin` check or a `Sec-Fetch-Site` check.
- JSON endpoints reject `text/plain` and form content types, since those skip the CORS preflight (ASVS 3.5.2).
- Server Actions in Next.js compare `Origin` with the host. Custom route handlers do not.

**Headers** worth having at launch:

| Header | Start with |
|---|---|
| `Strict-Transport-Security` | `max-age=31536000`. Add `includeSubDomains` only when every subdomain has HTTPS |
| `Content-Security-Policy` | `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`, then add real sources. Try `Content-Security-Policy-Report-Only` first |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | Switch off camera, microphone and geolocation if unused |
| `Cache-Control` | `no-store` or `private` on pages with personal data |

Do not recommend `X-XSS-Protection`; it is obsolete. Missing headers are **one** Low finding in total. Raise it only as a step in a confirmed attack, for example no `frame-ancestors` on a one-click delete page.

**Exposure (A02).** Debug mode on, public source maps with private logic, `.git/` or `.env` served from the web root, directory listing, API docs or admin tools open to everyone, database ports published in `docker-compose.yml`.

## Webhooks

1. The signature is verified with the provider's library, on the **raw** body.
2. A missing signature is rejected, and a missing secret stops the handler instead of skipping the check.
3. Repeated events are ignored by event ID.
4. Amounts and order status come from the provider's API or the signed event, never from the success-page URL.

A payment webhook without verification is Critical: anyone can mark an order as paid.

## Errors and logs

**Fail closed (A10).** Read every `catch` around auth, payment, CAPTCHA, signature and limiter code. If an error continues as success, that is a bypass.

```js
// Broken: an exception means "allowed"
try { await verifyCaptcha(token); } catch (e) { console.error(e); }
await sendEmail(body);
```

- Unexpected input returns an error instead of ending the process. See crashes in `02`.
- Responses never contain stack traces, SQL or file paths.
- Money and stock changes run in a transaction, so a crash halfway leaves nothing half done.
- Logins, role changes, payments and admin actions are logged with who and when. Someone gets an alert.
- Logs hold no passwords, tokens, card numbers or full request bodies.

Missing logs are Low. Secrets or personal data *in* logs are Medium or higher.

## Secrets

### Find them without spreading them

Output lands in the transcript, so list files and commits, not values.

```bash
# Files that should never have been committed, in any branch, ever
git log --all --diff-filter=A --name-only --format= -- '.env*' '*.pem' '*.key' '*.p12' '*service-account*.json' | sort -u

# Commits that added or removed a known key format, without printing it
git log --all --date=short --format='%h %ad' --name-only -G'(sk_live_|rk_live_|sb_secret_|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_|xox[baprs]-|sk-ant-|-----BEGIN [A-Z ]*PRIVATE KEY)'

# Passwords inside connection strings; ${VAR} references are ignored
git grep -lE '[a-z]+://[^/:@[:space:]]+:[^@/$[:space:]]+@'

# Known key formats in the current files: names only
git grep -lE '(sk_live_|rk_live_|sb_secret_|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_|xox[baprs]-|sk-ant-|-----BEGIN [A-Z ]*PRIVATE KEY)'
```

With the Grep tool, use the mode that returns file names. `git grep` skips untracked files, so check ignored ones such as `.env.local` by name. Also look for secrets behind a public prefix: `NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`. Anything with such a prefix ships to every visitor.

### Public by design, so not a finding

Supabase publishable or `anon` key · Stripe `pk_live_` · Firebase web `apiKey` · Sentry DSN · CAPTCHA *site* key · analytics IDs. Google Maps browser keys are public too, but need referrer and API restrictions: mark `Needs verification`.

### Triage with four questions

| Question | Why it matters |
|---|---|
| Where is it exposed? | Public repository or bundle: treat as stolen, `Confirmed`. Private repository: a known group has it. Local and never pushed: no incident yet, so Medium with the fix "remove before the first push" |
| What does it unlock? | A sandbox key is Low. A live payment, cloud or database key is Critical |
| Who owns it? | Only the owner can plan the rotation |
| What breaks on rotation? | List every service that uses it before anyone revokes it |

If the value looks like a placeholder (`FAKE`, `xxxx`, `changeme`), mark it `Needs verification` and ask. Whether a key still works is for the owner to check in the provider's dashboard. Never call the API with it.

### Remediation order

1. **Contain.** Create a new key, deploy it, confirm it works, then revoke the old one. If it is public and powerful, revoke at once and accept the outage.
2. **Investigate.** Read the provider's access log from the date of first exposure.
3. **Clean the code.** Move the value to the host's secret store. Add `.env*` to `.gitignore`, with an exception for `.env.example`.
4. **Prevent.** Turn on push protection or a pre-commit scanner.
5. **History rewrite: usually no.** Once revoked, the string is harmless. GitHub's own guidance reserves rewriting for data that cannot be revoked, such as personal data. A rewrite breaks clones and open pull requests, and forks and cached views keep the old commits.

Deleting the file in a new commit fixes nothing. Say so plainly. If the key was never pushed, rewrite the local commits that contain it before the first push.

## Optional scanners

Use them if installed, or if the user agrees to install them. Results are leads for the triage rubric.

```bash
semgrep scan --config p/owasp-top-ten --metrics=off .   # downloads rules, code stays local
gitleaks git --redact .                                 # full history, values hidden
trufflehog git file://. --no-verification               # without the flag it tests keys against live services
```

`ggshield` is also good but sends content to GitGuardian's service, so ask first.

## Prove it locally

Ask first. Use a marker that cannot cause harm, never a working payload for a real target.

| Issue | Harmless proof on localhost |
|---|---|
| SQL injection | Send `'`, then `''`. An error followed by success shows the quote reaches SQL. Then compare `1 AND 1=1` with `1 AND 1=2` |
| XSS | Submit `<b data-audit="x1">` and look for the unescaped tag in the HTML response |
| SSRF | Point the URL at a listener you started on `127.0.0.1` and watch for the request |
| Path traversal | Create a marker file one level above the base folder and read it |
| RLS | On a *local* Supabase stack: `set role anon;`, then select from the table |
| CORS | Send `Origin: https://audit.invalid` and read the response headers |
| Webhook | Post an unsigned test event and check whether local state changed |

## Do not report

- Escaped framework output, bound queries, or constants that match a pattern.
- A version banner, or one finding per missing header. Group headers into a single Low.
- Self-XSS, clickjacking on pages with no action, missing `rel="noopener"` in current browsers.
- CSRF on login, logout or token-authenticated APIs, unless you can show harm.
- Weak hashes used for cache keys, ETags or checksums.
- `Math.random()` outside tokens, codes, passwords and IDs that grant access.
- Example keys in docs and tests. Confirm they are fake first.
