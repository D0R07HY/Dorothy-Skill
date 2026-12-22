# OSINT Tradecraft Playbooks

Structured OSINT workflows distilled from public methodology guides and
`osint-*` tool playbooks. OSINT in CTFs is usually about finding a person,
domain, infrastructure, leaked document, or hidden metadata from public sources.
Always respect scope, privacy, and platform terms; never interact with private
accounts or systems.

## OSINT Tradecraft: Workflow and Collection Discipline

- Define the question and success criteria first (who/what/where/when), not
  just "find everything".
- Plan collection by source class: search engines, social media, technical
  records (DNS/WHOIS/CT), archives, leaks, maps/imagery, and public datasets.
- Keep an evidence log: URL, capture time (UTC), screenshot/hash, query, and
  what it proves. Archive pages with Wayback/archive.today.
- Use a sock-puppet/browser profile only where allowed; avoid logging into
  personal accounts while investigating; watch for platform notification leaks.
- Follow the cycle: collect → corroborate → pivot → assess → report; loop when
  a new identifier appears.

## OSINT Tradecraft: Confidence and Verification

- Grade each claim: confirmed (primary source or multiple independent
  corroborations), probable (consistent secondary sources), possible
  (single/unverified), or unverified.
- Prefer primary artifacts (certificates, DNS records, official registries,
  raw metadata) over aggregator summaries and screenshots.
- Check timestamps and timezones; distinguish first-seen from current state.
- For identity matches, require at least two independent identifiers (handle
  reused across profiles, email/photo/location overlap), and exclude common
  names/coincidental usernames.
- Document contradictions and negative results; absence of evidence is not
  proof.
- defang indicators in reports (`hxxp://`, `[.]`) and keep raw values in a
  controlled appendix.

## OSINT Tradecraft: Search Engine and Query Operators

- Google/Bing dorks: `site:`, `inurl:`, `intitle:`, `filetype:` (`pdf`, `xlsx`,
  `env`, `log`), `intext:`, `cache:`, `related:`, and date ranges.
- Credential/config hunting within scope: `filetype:env intext:DB_PASSWORD`,
  `site:pastebin.com "API_KEY"`, `intitle:"index of" "backup"`.
- Exclude noise with `-inurl:`, quotes for exact phrases, and `OR`/parentheses
  for structured queries.
- Use multiple engines (Google, Bing, Yandex, DuckDuckGo, Brave) and regional
  engines; results differ significantly.
- Check specialized search: GitHub code search, GitLab, grep.app,
  Sourcegraph, Stack Overflow, and public paste sites.

## OSINT Tradecraft: Username and Email Pivots

- Username enumeration: Sherlock, Maigret, WhatsMyName; validate hits manually
  (many false positives on generic profiles).
- Pivot from username to other handles, personal sites, profile IDs, and
  linked accounts; check old usernames and reuse across platforms.
- Email: Gravatar, Have I Been Pwned (authorized/ethical use), breach
  directories, public code commits, mail headers, and calendar/meeting
  artifacts that leak identity.
- GitHub: commits, gists, package metadata (`npm`, PyPI), CI configs, and
  issues often leak author emails and internal hostnames.
- Gravatar avatar URLs sometimes expose hashed emails; do not attempt to
  reverse hashes against private targets outside authorized scope.

## OSINT Tradecraft: Domain, DNS, and Registration

- WHOIS/RDAP: registrar, creation/expiry dates, name servers, registrant
  organization (often redacted for privacy). Use RDAP for structured data.
- DNS records: A/AAAA, MX, TXT (SPF, verification tokens), NS, CNAME, SOA,
  CAA, DMARC; pivots across shared hosting/verification tokens can reveal
  related domains.
- Passive DNS: SecurityTrails, VirusTotal, AlienVault OTX, viewdns; look for
  historical IPs and subdomains.
- Subdomain enumeration: `subfinder`, `amass`, `crt.sh` (CT logs), DNS brute
  force; verify with DNS/HTTP and avoid aggressive scanning.
- Certificate Transparency: `crt.sh/?q=%25.example.com&output=json`, SAN
  entries, wildcard certs, and newly issued certs for forgotten hosts.
- Email security: check SPF/DKIM/DMARC policy, but remember policy presence is
  not proof of sender authenticity.

## OSINT Tradecraft: IP, Infrastructure, and Scanning Databases

- Shodan: `hostname:`, `org:`, `net:`, `product:`, `http.title:`, `ssl.cert.subject.CN:`;
  query the host/domain's exposed services without active scanning.
- Censys: certificate, ASN, service banners, and historical observations.
- FOFA/ZoomEye for regional coverage; BinaryEdge and Hunter for cert/domain
  pivots.
- Pivot on favicon hash (Shodan `http.favicon.hash`), TLS cert/JA3, ASN, and
  shared tracking IDs/analytics keys.
- Use `dig`, `whois`, `host`, `nslookup`, and `curl -I` for lightweight
  confirmation; do not port-scan third-party infrastructure outside scope.
- Map infrastructure: CDN vs origin, shared hosting, and certificate reuse.

## OSINT Tradecraft: Archives and Historical Web

- Wayback Machine (`web.archive.org/web/*/domain`) and CDX API for historical
  URLs, parameters, old JS, and removed pages; archive your key findings.
- Google cache, Bing cache, Common Crawl indexes, and Search Engine
  transparency archives.
- Old versions of JS bundles or HTML can reveal API keys, endpoints, and
  names removed from the current site.
- Check social platforms and forums for deleted posts via archive/search
  snapshots; verify dates.
- Use `waybackurls`, `gau`, and `katana` to gather archived URLs at scale
  within authorized scope.

## OSINT Tradecraft: Geolocation and Image Analysis

- Extract metadata with `exiftool` (GPS, camera model, timestamps, software,
  author fields); strip/edit metadata for publishing.
- Image OSINT: reverse image search (Google Lens, Bing Visual Search, Yandex,
  TinEye), crop/rotate landmarks and text for better matches.
- Verify with multiple cues: signage/language, license plates, architecture,
  vegetation, sun/shadow direction, and map/street-view comparison.
- Check for image manipulation (ELA, JPEG quantization, metadata, reverse
  search duplicates).
- Report coordinates/location with confidence and supporting visual evidence;
  avoid exposing private individuals' addresses.

## OSINT Tradecraft: Social Media and People

- Map platform profiles with consistent handles/photos/bio links; check
  followers/following for workplace/school clues.
- Cross-check profile creation dates and posting history; look for old
  accounts and reused content.
- Use public records/news/local media for professional context; avoid
  impersonation, pretexting, or contacting targets outside scope.
- Employer/education clues often lead to public PDFs, conference bios, and
  code repositories; pivot there.
- For CTF personas, look for hidden fields in profile HTML, EXIF, and post
  metadata rather than doxxing real people.

## OSINT Tradecraft: Threat Intelligence and Leak Sources

- MISP/OpenCTI: browse events/indicators, relationships, and tags; export IOCs
  for enrichment.
- Paste sites, ransomware leak sites, and dark-web monitors: use only public,
  lawful sources; record retrieval time and site.
- Breach data: handle carefully, never query beyond authorized scope, and never
  redistribute PII.
- Check malware/config leak reports for domains, hashes, and aliases; correlate
  with your target infrastructure.
- For CTF challenges, flags are often embedded in metadata, deleted pages,
  DNS TXT records, historical certs, or public code repositories—search those
  before broad web sweeps.

## OSINT Tradecraft: Domain Typo-Squatting and Brand Monitoring

- `dnstwist` generates lookalike domains (bitflip, homoglyph, TLD swap,
  hyphenation, addition/omission); resolve and filter live candidates.
- Check DNS/HTTP/CT for newly registered lookalikes; compare page similarity
  for phishing clones.
- Monitor brand keywords/domains across certificate transparency and social
  platforms.
- Avoid registering/triggering lookalike domains not owned by your engagement;
  report findings to the brand owner.
- Distinguish defensive registrations from malicious infrastructure using
  historical data and hosting/registrar patterns.

## OSINT Tradecraft: Tool Notes and Rate Limits

- Prefer passive tools first (`subfinder`, `amass -passive`, `whois`, `dig`,
  archive APIs) before active requests; respect rate limits and terms.
- Use API keys in environment variables; cache results locally to avoid
  re-querying paid sources.
- Record tool versions and queries in the evidence log.
- Validate tool output (many tools emit stale/guessed data) against primary
  sources before reporting.

## OSINT Tradecraft: Reporting

- Structure: question, key findings with confidence grades, evidence table
  (URL/capture/hash), timeline, infrastructure/identity map, and gaps.
- Separate fact from inference; cite each claim with a public source and
  access time.
- Include a methodology section (tools, queries, limits) so the work is
  reproducible.
- Defang IOCs and redact unnecessary PII; note legal/ethical boundaries.
