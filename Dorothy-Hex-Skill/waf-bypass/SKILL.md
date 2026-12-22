---
name: waf-bypass
description: WAF bypass techniques for Cloudflare, AWS WAF, Akamai, Imperva. Origin IP discovery, protocol wrapper bypass, encoding tricks, HTTP/2 desync. Use when exploit payloads are blocked by WAF.
---

# WAF Bypass

Bypass Web Application Firewalls to reach vulnerable origin servers. Focus on Cloudflare (most common in bug bounty).

## When to use

- Exploit payloads return 403/406 or Cloudflare "Sorry, you have been blocked" page
- SQL injection / RCE / LFI payloads blocked by WAF rules
- Need to find origin IP behind CDN/WAF
- php://, phar://, data: wrappers blocked
- POST body inspection blocking exploit chains

## Workflow

1. **Fingerprint WAF** — `curl -sI` → look for `cf-ray`, `server: cloudflare`, `x-amz-cf-id`, `x-akamai`
2. **Find origin IP** — CT logs, DNS history, email headers, subdomain bypass
3. **Try encoding bypasses** — URL encode, double encode, Unicode, mixed case
4. **Try protocol-level** — HTTP/2, chunked encoding, header smuggling
5. **Try parser confusion** — Content-Type mismatch, boundary tricks, null bytes

## References

- [origin-discovery.md](reference/origin-discovery.md) — Find real IP behind Cloudflare
- [cloudflare-bypass.md](reference/cloudflare-bypass.md) — Cloudflare-specific bypass techniques
- [encoding-tricks.md](reference/encoding-tricks.md) — Encoding and obfuscation payloads
- [protocol-bypass.md](reference/protocol-bypass.md) — HTTP/2, chunked, smuggling tricks

## Anti-Patterns

- Brute-forcing WAF rules without observing response patterns
- Trying all payloads blindly without fingerprinting the WAF first
- Using outdated bypass techniques that modern WAFs have patched
