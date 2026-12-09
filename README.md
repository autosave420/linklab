# LinkLab

Paste a link, see where it actually goes.

LinkLab is a local link parser with one job: show the difference between what a
link *looks like* and what a browser will *do* with it. It never fetches the page,
never calls a reputation service, and never sends the link anywhere.

Live demo: <https://autosave420.github.io/linklab/>

## The problem

Most advice about suspicious links is "hover and read the domain". That advice
fails on exactly the links that matter:

- `apple.com` spelled with a Cyrillic **а** looks identical in every UI font.
- `xn--80ak6aa92e.com` is rendered as punycode in some browsers and as
  `аррӏе.com` in others, and neither view tells you it is not `apple.com`.
- `https://apple.com@login-check.co/` reads left to right as "apple.com". The
  host is `login-check.co`.
- `paypal.com.security-update.evil.co` has the brand in a subdomain, which the
  domain owner controls completely.
- `apple.com。evil.co` uses an ideographic full stop: it looks like a dot, so the
  label boundary a reader sees is not the label boundary the parser uses.

Each of these is a parsing fact, not a reputation judgement. A tool can settle
them offline, immediately, and without guessing.

## What it does

For one link, LinkLab reports:

1. **Where it goes** — the registrable domain (public-suffix aware), the host as
   typed, and the username if the link has one.
2. **The name, letter by letter** — every host character classified by script
   (Latin, Cyrillic, Greek, …), plus a Latin-folded skeleton for comparison with
   a brand.
3. **What is doing the work** — ranked findings with a one-line explanation each:
   userinfo, punycode, mixed scripts, confusables, digit substitution, brand in a
   subdomain, brand buried in the registrable name, lookalike dots, backslashes,
   invisible characters, IP literals, missing TLS, deep nesting, unusual ports.
4. **Raw parse** — the fields the parser actually produced, so the conclusion can
   be checked rather than trusted.

A batch mode takes a list of links and prints one row per link.

## How it works

No dependencies, no build step, no network. Three pieces carry the weight:

- **Punycode decoder (RFC 3492).** Written from the specification: bias
  adaptation, digit decoding, insertion into the output at the right index. This
  is what turns `xn--80ak6aa92e` into `аррӏе`.
- **Script classifier and confusable table.** A codepoint-to-script map for the
  scripts that appear in homographs, and a curated table of letters from Cyrillic,
  Greek, Armenian and fullwidth Latin that share a shape with a Latin letter.
  Folding them produces a skeleton (`аррӏе` → `apple`).
- **Public suffix handling.** A built-in list of common multi-label suffixes
  (`co.uk`, `com.cn`, `co.jp`, …) and single-label TLDs, with an explicit
  fallback: an unknown suffix is treated as one label and the output says so.

Brand comparison uses Damerau-Levenshtein distance against a hand-written list of
commonly impersonated names, applied to the registrable label after folding.

## Tests

```bash
node --test test/linklab.test.cjs
```

17 tests cover the decoder, suffix handling, userinfo parsing, punycode hosts,
mixed scripts, digit substitution, subdomain sandwiches, brand-in-label,
scheme assumptions, TLS, IP literals, lookalike dots, backslash normalisation,
invisible characters and batch parsing.

## Limits

- It judges the **string**, not the site. A clean result means the link is spelled
  plainly; it says nothing about whether the destination is honest.
- The suffix list is a subset. Unknown suffixes fall back to one label, and the
  result says the suffix is unlisted.
- The brand list is curated, not complete. A name that is not on it gets no brand
  comparison.
- It does not follow redirects, inspect certificates, or use any reputation data.
  Those require the network, which this tool deliberately does not use.
- It does not attempt to reproduce every browser's IDN display rules; it shows
  the decoded form and the ASCII form side by side instead.

## Credits

- No third-party libraries, fonts, or datasets are bundled.
- The public-suffix subset and the confusable table were written for this project
  from the IANA suffix list and the Unicode confusables concept; they are
  deliberately partial and documented above.
- Sample links are synthetic. No real credentials, live sites, or private data are
  included.
- Built with extensive AI assistance for implementation, copy, and tests.

## Run it

Open `index.html` directly, or serve the folder:

```bash
python -m http.server 8791
```

Then visit `http://127.0.0.1:8791/`.

Deep link: `index.html?u=https://example.com` analyses that value on load.
