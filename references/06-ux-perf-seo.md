# 06 · Error states, accessibility, speed and SEO

What a real visitor meets on a slow phone, with a screen reader, or arriving from a search result. These are readiness findings: evidence is `file:line` plus the visitor's experience.

**Contents:** [What can be judged](#what-can-be-judged-from-code) · [Error states](#error-and-empty-states) · [Accessibility](#accessibility) · [Speed](#speed) · [SEO](#seo) · [Sharing and AI search](#sharing-and-ai-search) · [Do not report](#do-not-report)

## What can be judged from code

| Evidence | You may say |
|---|---|
| Source only | "The hero image has no dimensions, so the layout will shift" |
| Site running locally, with a browser tool | "At 375 px the menu covers the form" |
| Lighthouse or field data | "LCP is 4.1 s" |

Never invent a score. Local Lighthouse numbers on a dev server are not production numbers. If the tool is available, measure a production build.

## Error and empty states

Walk the main journey (land, act, confirm) and break each step.

| Situation | Good | Bad sign in code |
|---|---|---|
| Request fails | Clear message, input kept, retry possible | `catch` that only logs; success state set before the response |
| Slow response | Button disabled, progress shown | No pending state, so people click twice |
| Validation | Message next to the field, says how to fix it | A generic `alert("Error")` |
| Empty list | Explains and offers a next step | `items.map(...)` with no empty branch |
| Not found | Custom 404 with a way back and a real 404 status | Catch-all route that returns 200 |
| Crash | Error boundary or 500 page | No `error.*` file or boundary |
| Session ends mid-form | Work is kept through login | Redirect that discards input |
| Time passes | Past events drop off, dates use the venue's time zone | Oldest-first query with a `limit`; `toLocaleString` on the server without `timeZone` |
| JavaScript fails | Core content is in the HTML | Empty `<div id="root">` on a content site |

Broken feedback in checkout, booking or contact is **High**. Elsewhere it is Medium or Low.

## Accessibility

Target WCAG 2.2 level AA. The European Accessibility Act has applied since 28 June 2025 to many consumer services sold in the EU, including online shops. Small-business exemptions and details vary by country, so tell the owner to check rather than deciding for them.

```text
<(img|Image)\b
<(input|select|textarea)\b
<html\b
<(div|span)[^>]*\bon(Click|click)=
outline:\s*(none|0)|outline-none
user-scalable\s*=\s*no|maximum-scale\s*=\s*1
tabIndex=\{?["']?[1-9]
```

The first three patterns list tags. Read each tag for a missing `alt`, label or `lang`, because attributes often sit on the next line.

| Check | Confirm |
|---|---|
| Keyboard | Everything clickable is a real `button` or `a`, focus is visible, modals trap focus and close with Escape |
| Names | Icon-only buttons have an accessible name; inputs have labels, not just placeholders |
| Images | Meaningful images have useful `alt`; decorative ones have `alt=""` |
| Structure | One `h1`, headings in order, landmarks present, `lang` matches the page |
| Contrast | 4.5:1 for text, 3:1 for large text and controls. Compute it from the colour tokens |
| Errors | Announced (`role="alert"` or `aria-live`) and linked to the field |
| Motion | `prefers-reduced-motion` respected; nothing flashes; auto-playing media can be paused |
| Touch | Targets at least 24 by 24 CSS px |

`outline: none` is fine when a `:focus-visible` style replaces it. Look before reporting.

Severity: High if someone using a keyboard or screen reader cannot complete the main journey. Otherwise Medium or Low. Group repeated issues into one finding with a count.

Automated tools find only part of the problems. Say that a manual keyboard and screen-reader pass is still needed.

## Speed

Core Web Vitals, measured at the 75th percentile of real visits:

| Metric | Good | Usual causes visible in code |
|---|---|---|
| LCP (loading) | 2.5 s or less | Huge hero image, hero loaded lazily, render-blocking fonts or CSS, slow server response |
| INP (response) | 200 ms or less | Heavy client bundles, long handlers, too many third-party scripts |
| CLS (stability) | 0.1 or less | Images and embeds without dimensions, banners pushed in from the top, late fonts |

Check:

- Images: modern format, sized for the layout, `width` and `height` set. The LCP image is **not** `loading="lazy"`.
- Find heavy files: `find public static assets -type f -size +500k 2>/dev/null`.
- Video backgrounds have a poster and do not download in full on mobile.
- Fonts: few families, `font-display: swap` or the framework's font loader.
- JavaScript: large libraries imported whole, client rendering where static HTML would do (`"use client"` at the top of entire pages).
- Third-party tags: count them, load them late, and remove unused ones.
- Static assets have long cache lifetimes with hashed names; HTML does not.

These are Medium when the main page is clearly affected, otherwise Low.

## SEO

| Check | Detail |
|---|---|
| Title and description | Unique on each page and written for people. A template default is Medium, see `01` |
| Indexing | No accidental `noindex`. See pre-launch blocks in `01` |
| Canonical | Absolute, production domain, one version of `www` and trailing slash |
| Sitemap | Lists only indexable, live URLs, and `robots.txt` links to it |
| Status codes | Missing pages return 404, and moved pages 301 or 308 without chains |
| Migration | If this replaces an old site, old URLs redirect one to one. Losing them loses rankings on day one |
| Languages | `hreflang` pairs point at each other, and `lang` is right on each version |
| Structured data | Valid JSON-LD that matches visible content. No invented ratings |
| Rendering | Main text and links are in the server HTML |

`robots.txt` controls crawling, not indexing. To keep a page out of Google use `noindex` or a login, and do not block that page in `robots.txt`, or the crawler never sees the `noindex`.

Previews and staging need a login or `noindex`, so they do not compete with the real site.

## Sharing and AI search

- `og:title`, `og:description`, `og:image` (1200 by 630, absolute URL) and `twitter:card` on pages people share.
- AI crawlers are the owner's choice. Report only a mismatch: the owner wants to appear in AI answers, but `robots.txt` or the CDN blocks those crawlers, or the reverse.
- `llms.txt` is optional. Never report it as missing.

## Do not report

- Guessed Lighthouse scores or speed claims without a measurement or a visible cause.
- Keyword ideas, copywriting opinions or design taste.
- `alt=""` on decorative images.
- SEO gaps on pages behind a login.
- Every image one by one. One finding, one count, the worst examples.
