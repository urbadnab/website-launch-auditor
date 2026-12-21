# 02 · Spam, abuse and denial of service

Think like someone with a script and a free afternoon. They do not need a vulnerability. They need an endpoint that does something expensive, visible or annoying and never says no.

Maps to OWASP Top 10:2025 **A06 Insecure Design**, **A10 Mishandling of Exceptional Conditions**; ASVS 5.0 **2.4.1**, **4.3.1**, **5.2.1**, **6.3.1**, **15.2.2**, **15.3.4**.

**Contents:** [Inventory](#1-inventory-the-abusable-endpoints) · [Rate limits](#2-is-there-a-rate-limit-and-does-it-work) · [CAPTCHA](#3-captcha) · [Email abuse](#4-email-and-sms-abuse) · [AI and paid APIs](#5-ai-and-paid-api-abuse) · [DoS](#6-application-level-dos) · [Edge](#7-edge-and-waf) · [Prove it](#prove-it-locally) · [Do not report](#do-not-report)

## 1. Inventory the abusable endpoints

List every endpoint an anonymous visitor or a free account can call, and what one call costs.

| Endpoint | What a script does with it | Typical severity if unlimited |
|---|---|---|
| Contact, quote, booking form | Floods the inbox, fills the calendar, burns the email quota | High if it sends email or blocks real bookings |
| "Email me a copy", invite, share | Sends spam to strangers from your domain | High |
| Signup | Mass fake accounts, free-tier farming | Medium |
| Login | Credential stuffing | High |
| Password reset, magic link | Bombs a victim's inbox | Medium |
| SMS or voice code | Toll fraud to premium numbers | High |
| Code entry (OTP, coupon, gift card) | Guesses short codes | High for login codes |
| Checkout, saved cards | Card testing with stolen numbers | High |
| AI chat or generation | Your bill, their usage | High |
| Upload, image resize, PDF or export | CPU, storage, bandwidth | Medium to High |
| Search, filter, report | Slow queries in parallel | Medium |
| Comments, reviews, profiles | Link spam and defacement | Medium |

Hidden paths matter most: the same action through a Server Action, a GraphQL mutation, an old `/v1` route or a locale prefix, where the limiter was never attached.

## 2. Is there a rate limit, and does it work?

Check every layer before you say there is none, and name each one in the finding:

1. **Edge:** Cloudflare, Vercel, AWS or Fastly rules, if they are in the repository (`wrangler.*`, Terraform, `vercel.json`).
2. **Proxy:** `limit_req` in nginx, Caddy or Traefik config.
3. **Framework middleware:** `proxy.*`, `middleware.*`, `express-rate-limit`, `@upstash/ratelimit`, `slowapi`, `django-ratelimit`, `rack-attack`, Laravel `throttle`.
4. **Handler:** a counter in Redis or the database.
5. **Provider:** limits built into the auth, email or payment service.

Dashboard rules are invisible in code. Choose the status like this:

- **`Confirmed`:** the code has no working limit, and either the owner says there is no edge rule or the project shows no sign of a host that offers one.
- **`Needs verification`:** the host offers such rules and nobody has answered yet. Ask: *"Is there a rate-limit rule on `/api/contact` in the dashboard?"*

A CAPTCHA that fails open is a separate, confirmed bug. An edge rule does not change that.

**A limiter that exists can still fail.** Look for:

| Flaw | Why it fails |
|---|---|
| `new Map()` or a module variable as the store, on serverless or several instances | Each instance counts separately and forgets on restart |
| Key taken from the raw `X-Forwarded-For` header | The client writes that header. Use the address your trusted proxy sets |
| The proxy passes no address | Behind a default nginx the app sees `127.0.0.1` for everyone, so one attacker locks out all visitors. Set the header in the proxy first, and trust it only from there |
| Login limited by IP only | Stuffing uses thousands of addresses. Limit per account *and* per IP |
| Limit checked after the email, query or AI call | The cost is already paid |
| `catch { return next() }` around the limiter | Redis goes down and the limit disappears. Decide on purpose whether each route fails open or closed |
| Limiter imported but not applied, or the matcher misses the route | Read the matcher, not just the import |
| GraphQL batching or aliases | One request, 500 login attempts |

**Reasonable starting points**, to tune with real traffic: contact form 5 per hour per IP; login 5 failures per 15 minutes per account with growing delays; reset 3 per hour per address; AI a daily budget per user. Return `429` with `Retry-After`. Do not lock accounts forever after failures: that hands attackers a way to lock out your users.

## 3. CAPTCHA

A widget on the page protects nothing by itself. The server must verify the token.

- The handler calls the provider's verify endpoint and rejects when `success` is not true.
- It rejects a *missing* token. `if (token) verify(token)` lets everyone through.
- Verification happens before any work or email.
- Failure of the provider is handled on purpose, not swallowed by an empty `catch`.
- Tokens are not reused. Turnstile tokens, for example, work once and expire after 5 minutes.
- The secret key is server-only, and production does not use the published test keys.
- Check the returned hostname or action when the same key serves several sites.

For a small contact form, try cheaper layers first: a honeypot field, a minimum fill time, server-side validation and a rate limit. They are invisible to visitors and cause no accessibility trouble. Add a CAPTCHA where money, messages or accounts are at stake.

## 4. Email and SMS abuse

| Check | Bad sign | Fix |
|---|---|---|
| Who picks the recipient? | `to: body.email` with text the sender controls | Fixed recipient. Confirmation mails contain only your own text |
| Header injection | User input joined into `Subject:` or `From:` by hand | Use the mail library's fields and reject `\r` and `\n` |
| HTML injection | `html: \`<p>${message}</p>\`` | Escape, or send plain text |
| Sender identity | `from: body.email` | Send from your domain and put the visitor in `replyTo` |
| Newsletter | Any address is subscribed at once | Double opt-in |
| SMS | Any country, no cap | Allow only the countries you serve, cap per number and per day |

**Domain authentication:** SPF, DKIM and DMARC stop others from sending as you and keep your mail out of spam. DNS is outside the repository, so ask, or check the public records if the user gave you the domain:

```bash
dig +short TXT example.com
dig +short TXT _dmarc.example.com
```

Gmail requires SPF or DKIM from every sender. Above 5,000 messages a day to Gmail it requires SPF, DKIM *and* DMARC, plus one-click unsubscribe on marketing mail. Start DMARC at `p=none` with reports, then move to `quarantine` or `reject`.

## 5. AI and paid API abuse

Report as High when an anonymous visitor can spend the owner's money without a ceiling.

- Calls to AI, maps, SMS or enrichment APIs go through the server, never with a secret key in the browser.
- The route needs an account or a strict per-visitor quota.
- Input length, output tokens, tool-call loops and conversation length are capped.
- The client cannot choose the model, the system prompt or `max_tokens`.
- A hard spend limit exists at the provider. Alerts alone arrive after the bill.

For prompt injection and agent tools, see `05-supply-chain-cicd-mcp.md`.

## 6. Application-level DoS

One request, a lot of work. Report it when a cheap anonymous request causes expensive work and you can point at the unbounded line. Use High when one request, or a handful, makes the site unavailable for everyone; Medium when it only slows down.

**Crashes first.** In a long-running server, one unhandled exception can end the process. Follow each handler with a body of `null`, invalid JSON, a missing field and an odd path such as `//`. Look for `await` outside `try` in plain Node handlers, and for a global error handler.

```text
(limit|take|per_?page|page_?size)\s*[:=].*(query|params|searchParams|body|req\.)
findMany\(\s*\)|\.find\(\s*\{\s*\}\s*\)|SELECT \* FROM \w+\s*["'`;]
(readFileSync|execSync|pbkdf2Sync|scryptSync|bcrypt\.hashSync)
new RegExp\([^)]*(req|query|params|body|input)
```

| Cause | Check | Fix |
|---|---|---|
| Unbounded list | `?limit=1000000` accepted, or no pagination | Clamp on the server: `Math.min(limit, 100)` |
| Body size | No cap on JSON, forms or uploads | Set framework and proxy limits |
| Archives and images | Unpacked size, file count or pixel count unchecked | Check before decoding |
| Regular expressions | Nested quantifiers such as `(a+)+$` on user input | Simplify, cap the length, or use a linear-time engine |
| GraphQL | No depth, cost or alias limit | Add depth and cost limits, disable batching |
| Outbound fetch | No timeout, size cap or redirect limit | `AbortSignal.timeout(5000)` and a byte cap |
| Blocking work in a request | Sync crypto, PDF rendering, video processing | Move to a queue |
| Cache bypass | Random query strings always reach the database | Normalise the cache key |
| Races | Coupon, stock or balance checked, then updated separately | One atomic update or a unique constraint |

Races are often an **integrity** bug, not DoS: ten parallel requests redeem one coupon ten times.

## 7. Edge and WAF

- The site sits behind a CDN or WAF, and the origin refuses traffic that skips it. A known origin IP defeats the WAF.
- Static pages are cached, so a traffic spike does not reach the server.
- Auto-scaling has a ceiling. Without one, an attack becomes a bill.
- Cron and webhook routes need a secret or signature, because a public URL is a free trigger.

A WAF slows attackers and buys time. It does not fix a broken endpoint, so never downgrade a finding only because a WAF exists.

## Prove it locally

Only against `localhost`, and 20 requests at most. That proves a limit is missing without creating load. Ask before writing the files, and keep them outside the project unless the user wants them as tests.

**First, stop the app from calling anyone.** A contact form may reach a CAPTCHA, email or AI provider on every request. For Node apps, this preload blocks all outbound connections, including SMTP:

```js
// local-only.mjs
// Run the app with: node --import ./local-only.mjs server.js
import net from 'node:net';
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const named = typeof first === 'object' ? first.host : args[1];
  const host = typeof named === 'string' ? named : 'localhost';
  if (first?.path || ['localhost', '127.0.0.1', '::1'].includes(host)) return connect.apply(this, args);
  console.error(`blocked outbound connection to ${host}`);
  process.nextTick(() => this.destroy(new Error(`blocked: ${host}`)));
  return this;
};
```

For `next start` and other wrappers, set `NODE_OPTIONS="--import=/full/path/local-only.mjs"`. A remote database is blocked too, so use a local one. To read reset links and confirmation mails, point the mail setting at a local catcher such as Mailpit; `localhost` stays open. For other languages, use the provider's test mode or dummy keys, and say which you used.

```js
// Proves: the endpoint accepts repeated submissions with no limit.
// Run: node rate-limit.repro.mjs http://localhost:3000/api/contact
// Login: EXPECT=401 BODY='{"email":"a@example.com","password":"wrong-#"}' node rate-limit.repro.mjs <url>
// EXPECT is the status of one normal wrong attempt. # becomes the request number.
const { EXPECT, BODY = '{"name":"audit","email":"audit@example.com","message":"probe #"}' } = process.env;
const url = new URL(process.argv[2]);
if (!['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) {
  throw new Error('Refusing to run: localhost only');
}
const codes = [];
for (let i = 0; i < 20; i++) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: BODY.replaceAll('#', i),
    redirect: 'manual',
  });
  codes.push(res.status);
}
console.log(codes.join(' '));
const processed = (c) => (EXPECT ? c === Number(EXPECT) : c >= 200 && c < 300);
const accepted = codes.filter(processed).length;
if (codes.includes(429)) {
  console.log(`PASS: limited after ${accepted} processed requests`);
} else if (accepted === codes.length) {
  console.log('FAIL: 20 of 20 processed, no limit');
  process.exitCode = 1;
} else {
  console.log('INCONCLUSIVE: fix the URL, payload or login, then run again');
  process.exitCode = 2;
}
```

Adapt the body to the endpoint's real fields. For login and reset, use a throwaway local account. `INCONCLUSIVE` proves nothing either way, so fix the request before you report. The script becomes a regression test once the limit is in.

## Do not report

- "No rate limiting" on static pages, health checks or cached reads.
- Volumetric attacks. No application code stops those. Mention the CDN once.
- Missing CAPTCHA when a working limit and honeypot already cover the form.
- Theoretical ReDoS on input that is short, fixed or admin-only.
- Limits already enforced by the auth or payment provider, once you have confirmed the app uses that flow.
