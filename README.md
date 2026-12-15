# WordPress IONOS & Cloudflare SSL Loop Debugger

A zero-dependency Python CLI built by **Blaise Pascual** ([Paladin Front](https://www.paladinfront.com)) to diagnose **WordPress `ERR_TOO_MANY_REDIRECTS` loops** and **`Not Secure` SSL warnings** after IONOS DNS or Cloudflare proxy changes.

## What It Checks

- Single-hop redirect behavior across all 4 permutations (`http://apex`, `https://apex`, `http://www`, `https://www`) plus `/wp-login.php`.
- Detects self-redirect loops caused by **Cloudflare `Flexible` SSL** talking HTTP to an IONOS/WordPress origin that enforces HTTPS.
- Surfaces `X-Redirect-By` (spotting WordPress / Really Simple SSL plugin conflicts) and `CF-RAY` headers.
- Validates live TLS certificate Subject Alternative Names (SANs) and expiration for both apex and `www`.

## Quick Start

```bash
python3 debug_wp_ssl.py example.com
```

## Production Context & Related Engineering Guides

I use this diagnostic checklist on WordPress rescue and IONOS domain cutover engagements, including eliminating legacy SSL/redirect errors for **AAA Leak Finders, Inc.** (`leakprofinders.com`).

- **Interactive Web Scanner:** [Free Website Lead Leak Check](https://www.paladinfront.com/tools/website-lead-leak-check)
- **Redirect Loop Guide:** [Fix WordPress ERR_TOO_MANY_REDIRECTS on IONOS & Cloudflare](https://www.paladinfront.com/answers/wordpress-err-too-many-redirects-ionos-ssl-cloudflare-fix)
- **IONOS SSL Guide:** [WordPress Says Not Secure After IONOS DNS Change](https://www.paladinfront.com/answers/wordpress-site-says-not-secure-after-ionos-dns-change)
