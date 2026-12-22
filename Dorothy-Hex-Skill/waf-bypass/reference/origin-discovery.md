# Origin IP Discovery

Find the real server IP behind Cloudflare/CDN.

## Method 1: Certificate Transparency Logs

```bash
# crt.sh — search for certs issued to the domain
curl -s "https://crt.sh/?q=%25.msu.ac.th&output=json" | jq -r '.[].name_value' | sort -u

# Look for subdomains that might not be behind Cloudflare
# Common patterns: direct-access, staging, dev, api-origin, mail, ftp
```

## Method 2: DNS History

```bash
# SecurityTrails — historical DNS records
# https://securitytrails.com/domain/msu.ac.th/dns

# ViewDNS.info — IP history
# https://viewdns.info/iphistory/?domain=msu.ac.th

# PassiveTotal / RiskIQ — passive DNS
# https://community.riskiq.com/search/msu.ac.th
```

## Method 3: Email Headers

```bash
# Send an email to the target domain, check received headers
# The mail server IP is often the origin
dig +short MX msu.ac.th
# → ASPMX.L.GOOGLE.COM (Google Workspace, not useful)

# But if they have on-prem mail:
dig +short mail.msu.ac.th
# Check if this IP is NOT in Cloudflare range
```

## Method 4: Subdomain Enumeration

```bash
# Find subdomains not behind Cloudflare
# Filter out 104.18.x.x (Cloudflare IPs)
cat subdomains.txt | while read sub; do
  ip=$(dig +short $sub | head -1)
  if [[ "$ip" != 104.18.* ]] && [[ "$ip" != 172.67.* ]] && [[ -n "$ip" ]]; then
    echo "$sub -> $ip"
  fi
done
```

## Method 5: Leaked Headers

```bash
# Check if origin leaks IP in response headers
curl -sI https://target.com | grep -i "x-origin\|x-real\|x-forwarded\|server\|via"

# Check error pages — they sometimes reveal origin IP
curl -s https://target.com/nonexistent | grep -i "server\|ip\|address"
```

## Method 6: SPF Records

```bash
dig +short TXT msu.ac.th | grep spf
# If SPF includes other domains, check those domains' IPs
```

## Method 7: Wayback Machine

```bash
# Historical IPs from wayback
curl -s "http://web.archive.org/cdx/search/cdx?url=msu.ac.th&output=json&fl=timestamp,original,statuscode,mimetype" | head -20
```

## Method 8: Shodan/Censys

```bash
# Search by SSL cert hash
# Find the cert on Cloudflare, then search Shodan for same cert on different IP
shodan search "ssl.cert.hash:<HASH> hostname:msu.ac.th"
```

## Method 9: Direct IP Access

```bash
# Try accessing the site directly via IP with Host header
curl -k -H "Host: meeting.msu.ac.th" http://<SUSPECTED_IP>/meetingmsu/index.php

# If it serves the Joomla page → found the origin
```

## Validation

```bash
# After finding a candidate IP, verify it serves the target
curl -sI -H "Host: target.com" http://<CANDIDATE_IP> | head -5

# Check if response matches the Cloudflare-fronted version
# Compare: headers, page size, response time
```
