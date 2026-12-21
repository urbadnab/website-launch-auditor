# 03 · Access control, defacement and authentication

Broken access control is number one in the OWASP Top 10:2025, and scanners rarely find it because the code looks normal. What is wrong is the check that is not there.

Maps to **A01 Broken Access Control**, **A07 Authentication Failures**; ASVS 5.0 **V6** to **V10**, chiefly **8.2.1**, **8.2.2**, **8.2.3**, **8.3.1**, **8.4.1**.

**Contents:** [Access matrix](#1-build-the-access-matrix) · [IDOR, BFLA, BOPLA](#2-the-three-missing-checks) · [Defacement](#3-defacement-who-can-change-what-visitors-see) · [Framework traps](#4-framework-traps) · [Login method](#5-passkeys-keys-or-passwords) · [Auth checks](#6-authentication-checks) · [Sessions and tokens](#7-sessions-and-tokens) · [Login monitoring](#8-login-monitoring) · [Prove it](#prove-it-locally) · [Do not report](#do-not-report)

## 1. Build the access matrix

Do this before hunting. It turns "the check is missing" into something you can see.

1. List every route, server action, RPC, GraphQL resolver and webhook with its method.
2. For each, note where identity is established, where permission is checked, and which tenant or owner filter the query uses.
3. Compare siblings. If nine admin handlers call `requireAdmin()` and one does not, start there.

| Entry point | Anonymous | User | Other user | Admin | Check at |
|---|---|---|---|---|---|
| `GET /api/orders/:id` | 401 | own | **leaks** | all | none |

Authorization must run on the server, for every request, next to the data. Hidden buttons, client-side redirects and `disabled` attributes are UX, not security.

## 2. The three missing checks

**IDOR / BOLA: someone else's object.** An ID comes from the request and the query does not mention the caller. Search in multiline mode (`rg -U`), because these calls usually span lines.

```text
find(Unique|First)\(\{\s*where:\s*\{\s*id
(findById|get_object_or_404|find_by_id|Model\.find)\(
\.eq\(\s*["']\w*id["'],\s*[^"'\s)]
```

```js
// Broken: any logged-in user reads any invoice
await db.invoice.findUnique({ where: { id: params.id } });
// Fixed: ownership is part of the query
await db.invoice.findFirst({ where: { id: params.id, userId: session.user.id } });
```

Check update and delete as well as read. A random UUID makes guessing hard but is not permission: IDs leak through URLs, emails, logs and API lists. Report UUID cases one level lower unless you can show where the ID leaks.

**BFLA: someone else's function.** An ordinary user calls an admin action directly. Check that role is verified, not just login, and that `PUT`, `PATCH` and `DELETE` carry the same guard as `GET`.

**BOPLA / mass assignment: someone else's field.** The request body goes straight into the write, so the caller sets `role`, `price`, `verified`, `tenantId`, or `id` and `email`, which turns one account into another.

```text
data:\s*(body|req\.body|await req(uest)?\.json\(\)|input)\b
\.\.\.(body|req\.body|input|data)\b
(create|update)\(\s*(req\.body|request\.(data|POST|all\(\)))
fields\s*=\s*["']__all__["']|\$guarded\s*=\s*\[\]|permit!
```

Fix with an allowlist schema. Check the response side too: returning a whole user row leaks password hashes and internal notes (ASVS 15.3.1).

**Business logic.** Multi-step flows cannot be entered at the last step (ASVS 2.3.1). For prices, discounts and quantities, see *Payments and webhooks* in `04`.

## 3. Defacement: who can change what visitors see?

Walk every path that ends in public HTML, images or redirects.

| Path | Check |
|---|---|
| Admin panel or CMS | Server-side role check, MFA, no default account, not just an obscure URL |
| Stored content | Comments, profiles and CMS rich text are sanitised before rendering. See XSS in `04` |
| Database with a public API | Supabase or Firebase tables that anonymous visitors can write. See RLS in `04` |
| Storage buckets | Public *read* may be fine. Public *write* or overwrite is Critical |
| Cache and preview endpoints | `/api/revalidate`, `/api/draft`, `/api/preview` need a secret compared in constant time |
| CMS and payment webhooks | Signature verified on the raw body before anything is written |
| Redirects and embeds | Targets come from an allowlist |
| DNS | Records that point at deleted apps or buckets can be claimed by a stranger. Ask for the record list |
| Deployment | Who can push to the production branch, and who holds deploy tokens? See CI in `05` |
| Accounts behind the site | Registrar, DNS, host, GitHub, CMS and email accounts use MFA, preferably passkeys or hardware keys |

The last row is outside the code and is how many small sites are actually lost. Ask about it every time, and list it under "Not checked" if nobody answers.

## 4. Framework traps

| Stack | Trap | Right place for the check |
|---|---|---|
| Next.js | Auth only in `proxy.ts` / `middleware.ts`. A matcher change or a framework bypass bug removes it silently | Inside each Server Action, route handler and data-access function |
| Next.js | A Server Action on a protected page is still a public POST endpoint | Re-check the session *and* ownership inside the action. If only server code calls it and the browser never gets a usable ID, rate one level lower |
| Supabase | `getSession()` trusted on the server. It reads the cookie without verifying it | `getClaims()` or `getUser()` |
| Supabase | Policies that read `user_metadata`, which users can edit | `app_metadata` or a roles table |
| Express | A router mounted before the auth middleware | Read the order of `app.use` |
| Django | `@login_required` without an object check; `queryset = Model.objects.all()` in a ViewSet | Filter in `get_queryset()` |
| Laravel | Route model binding without a policy | `authorize()` or scoped bindings |
| Rails | `Model.find(params[:id])` | `current_user.models.find(params[:id])` |
| WordPress | `wp_ajax_nopriv_*` or `permission_callback => __return_true` on a write | Capability check plus nonce |
| GraphQL | Authorization on the top query only | Per resolver, including nested types |
| WebSocket | Checked at connect, not per channel or message | Every subscribe and publish (ASVS 4.4.2 for `Origin`) |

If the framework had a recent authorization-bypass advisory, look it up as described in `05`. Do not rely on memory for affected versions.

## 5. Passkeys, keys or passwords?

Recommend the strongest option the audience will really use. Do not report passwords as a vulnerability in themselves.

| Who logs in | Prefer | Avoid |
|---|---|---|
| Site owner, editors, admins | Passkeys or hardware security keys; otherwise SSO with MFA | Password only, SMS codes, shared logins |
| Customers | Passkeys offered next to email link or social login | Forcing complex passwords |
| Servers | SSH keys, one per person, password login off | Root login, shared keys |
| CI and cloud | Short-lived OIDC tokens | Long-lived access keys |
| Service to service | Scoped, expiring API keys in a secret manager | One master key everywhere |

**Why passkeys win:** there is no shared secret to leak, and the browser ties the credential to your domain, so a fake login page gets nothing.

**When the site uses passkeys**, check on the server: the challenge is random, single-use and short-lived; `origin` and `rpId` match exactly; the signature is verified with a maintained library; users can register a second passkey. Then attack the **recovery** path. A passkey login with "email me a link" recovery is only as strong as that email flow.

**When the site uses passwords** (NIST SP 800-63B-4, ASVS 6.2):

- At least 15 characters when the password is the only factor, 8 when MFA is also required. Allow long ones and allow pasting.
- Check against a list of breached or common passwords.
- No forced symbols and no scheduled changes. NIST prohibits both.
- Hash with Argon2id (at least 19 MiB, 2 iterations, 1 lane). scrypt is the alternative (N=2^17, r=8, p=1). These hashes are slow on purpose, so check the rate limit *before* hashing. bcrypt, cost 10 or more, is for legacy systems and ignores everything past 72 bytes.
- MD5, SHA-1 or plain SHA-256 for passwords is **High**.

## 6. Authentication checks

| Area | Confirm |
|---|---|
| Default or hardcoded accounts, passwords or session tokens | None in code, seeds or docs (ASVS 6.3.2). One that works in production is Critical, even if it must be guessed |
| Session lookup | `sessions[token]` on a plain object accepts `constructor` and `__proto__` as valid keys. Use a `Map` or a database |
| Signup | The address is confirmed before the account can act in its name: join a company by domain, see earlier orders, link to a social login. Public signup is off if only staff need accounts |
| Login | Rate limited per account and IP; same message for wrong email and wrong password |
| Signup and reset messages | The same answer, in about the same time, whether or not the address has an account (ASVS 6.3.8) |
| Reset and magic links | Random token of 128 bits or more, stored hashed, single use, expires within an hour, other sessions end after reset, MFA is not skipped |
| Reset link host | Built from configuration, not from the `Host` header, or an attacker can make you email their link |
| Codes | Short codes have an attempt limit and expire in minutes |
| OAuth | Exact redirect URI match, `state` checked, PKCE used |
| Account linking | Automatic linking by email only when the provider says the email is verified |
| Email or password change | Current password or a recent login required. A new address is confirmed first, and the old one gets a notice (ASVS 6.3.7) |

**Levels.** A reset token that can be guessed is Critical. A reset link built from the attacker's `Host` header is High, because the victim still has to click. A token that is random but reusable or long-lived is Medium. Session fixation is Medium. A weak password rule is Low. An unverified signup is High when it opens someone else's data, otherwise Low. User enumeration alone is Low on most sites. Raise it where membership is sensitive, such as health, dating or politics.

## 7. Sessions and tokens

- Session cookies: `HttpOnly`, `Secure`, `SameSite=Lax` or stricter, ideally the `__Host-` prefix.
- A new session ID is issued at login, and the old one stops working. Otherwise an attacker who planted an ID before login shares the session (session fixation, ASVS 7.2.4).
- Logout ends the session on the server.
- JWTs: signature verified (`verify`, not `decode`), algorithm fixed by the server, `exp`, `aud` and `iss` checked, secret long and random.
- Role changes and bans take effect soon, not when a 30-day token expires.

```text
jwt\.decode\(|jwtDecode\(|verify_signature["']?\s*[:=]\s*False
algorithms?\s*[:=]\s*\[?\s*["']none["']
localStorage\.setItem\(\s*["'][^"']*(token|jwt|session)
```

`jwtDecode` in the browser to show a name is fine. The same call on the server to decide access is Critical. A token in `localStorage` is not a finding alone: it raises the severity of any XSS you confirm.

## 8. Login monitoring

Without a record of failed logins, nobody notices an attack until customers complain. Check the auth provider first: hosted services usually keep these logs, and then the only question is who reads them.

| Log | Never log |
|---|---|
| Event, time, account ID, IP address, browser, result and reason (ASVS 16.3.1) | Passwords, one-time codes, session or reset tokens, reset links |
| Login, failed login, reset, email or password change, MFA change, role change | The raw text of a failed login field. People type passwords into the email box |

**Alert someone** when a pattern appears. Starting points: 10 failures on one account in 15 minutes; failures on many accounts from one address; a success right after many failures; an admin login from a new device or country; a new admin or a disabled MFA. Limit the alerts themselves, or an attacker can flood the inbox. Tell the account holder about a login from a new device.

In a hardening pass, add one function that every login path calls, writes the event and triggers the alert. Leave the destination (email, chat, monitoring service) as a named setting for the owner to choose. Missing logs or alerts are Low; Medium when the site holds payments, health data or an admin panel that can change public pages.

## Prove it locally

Ask first. Use two throwaway local accounts. One request each way is enough. If the app calls outside services, block them with the preload in `02`.

```js
// Proves: user B can read user A's record.
// Run: BASE=http://localhost:3000 RECORD_PATH=/api/orders/<A's id> COOKIE_A='...' COOKIE_B='...' node idor.repro.mjs
const { BASE, RECORD_PATH, COOKIE_A, COOKIE_B } = process.env;
const base = new URL(BASE);
if (!['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)) {
  throw new Error('Refusing to run: localhost only');
}
const get = async (cookie) => {
  const res = await fetch(new URL(RECORD_PATH, base), {
    headers: cookie ? { cookie } : {},
    redirect: 'manual',
  });
  return { status: res.status, body: await res.text() };
};
const [owner, other, anon] = [await get(COOKIE_A), await get(COOKIE_B), await get()];
if (owner.status !== 200) throw new Error(`Setup problem: the owner got ${owner.status}`);
const leaks = (r) => r.status === 200 && r.body === owner.body;
console.log({ owner: owner.status, other: other.status, anonymous: anon.status });
console.log(leaks(other) || leaks(anon) ? 'FAIL: record readable by someone else' : 'PASS: access denied');
process.exit(leaks(other) || leaks(anon) ? 1 : 0);
```

For every attack in one run, including admin routes and tampered fields, see `07`. For a write, test on a record you created and compare it before and after. Never prove a delete on data you cannot restore.

## Do not report

- Missing checks in client components when the server enforces them.
- Public endpoints that are meant to be public: product lists, published posts.
- An admin page that renders an empty shell while its API returns 401.
- "Uses JWT" or "uses passwords" with no concrete flaw.
- An action only an admin can take, unless it crosses a tenant boundary.
