# GHDB-Inspired Google Dork Patterns

Google dork category map derived from the Exploit-DB Google Hacking Database
(GHDB) for CTF OSINT and web reconnaissance. The live GHDB contained about
7,944 categorized queries at the time of collection; this reference keeps the
useful category patterns compact. Use only against authorized CTF/lab domains.

## Query-building rules

- Scope with `site:`. Keep prompts specific: quote exact phrases, combine
  operators, and exclude noise with `-inurl:`.
- Useful operators: `site:`, `intitle:`, `inurl:`, `intext:`, `filetype:`,
  `ext:`, `after:YYYY-MM-DD`, `before:YYYY-MM-DD`, and `OR` / parentheses.
- Try Google, Bing, and DuckDuckGo; index coverage differs.
- Do not automate high-volume queries. Verify the result manually and archive
  the URL, timestamp, and screenshot/notes.

## Category map

### Footholds

- `inurl:".php?id="`
- `inurl:"/upload"`
- `intitle:"index of"`
- `inurl:"cgi-bin"`

Use for: finding parameterized entry points, upload pages, exposed directories,
and legacy CGI handlers.

### Files Containing Usernames

- `filetype:xls intext:username`
- `filetype:csv intext:user`
- `filetype:log intext:username`

Use for: discovering leaked username lists, audit exports, or CSV dumps before
pivoting to password and session artifacts.

### Sensitive Directories

- `intitle:"index of" "backup"`
- `intitle:"index of" ".git"`
- `intitle:"index of" "db"`
- `intitle:"index of" "config"`

Use for: exposed backups, source repositories, database dumps, and configuration
directories.

### Web Server Detection

- `intext:"Powered by"`
- `intitle:"Apache2 Ubuntu Default Page"`
- `intext:"X-Powered-By: PHP"`
- `intext:"Server: nginx"`

Use for: fingerprinting the web stack before selecting a category-specific
technique.

### Vulnerable Files

- `inurl:phpinfo.php`
- `inurl:"/config.php"`
- `filetype:env "DB_PASSWORD"`
- `filetype:env "APP_KEY"`

Use for: misconfiguration disclosure, source/config exposure, and Laravel-style
`.env` leaks.

### Vulnerable Servers

- `inurl:"/cgi-bin/"`
- `inurl:"/server-status"`
- `intitle:"Webmin"`
- `inurl:"/phpmyadmin"`

Use for: exposed diagnostics, administration panels, and legacy CGI servers.

### Error Messages

- `"Fatal error:" intext:"on line"`
- `"Warning: mysql_connect()"`
- `"SQL syntax" intext:"MySQL"`
- `"Uncaught exception"`

Use for: error-based recon; responses often reveal paths, database/client
libraries, frameworks, and occasional query fragments.

### Files Containing Juicy Info

- `filetype:pdf "confidential"`
- `filetype:xlsx "password"`
- `filetype:txt "api_key"`
- `filetype:json "token"`

Use for: documents, exported tables, configuration notes, and API metadata left
on public sites.

### Files Containing Passwords

- `inurl:passwords.txt`
- `filetype:txt intext:password`
- `filetype:sql "INSERT INTO" "password"`

Use for: locating credential dumps or SQL exports in authorized challenge
infrastructure. Treat real third-party data as sensitive and do not collect it.

### Sensitive Online Shopping Info

- `filetype:csv "order" "email"`
- `filetype:xlsx "customer" "phone"`
- `intext:"customer list"`

Use for: understanding data-exposure challenge shapes; never store real PII.

### Network or Vulnerability Data

- `filetype:xml "nmap"`
- `filetype:json "open_ports"`
- `intext:"vulnerability scan"`
- `filetype:log "scan report"`

Use for: exposed scan artifacts, asset inventories, and service maps.

### Pages Containing Login Portals

- `intitle:"Login" inurl:admin`
- `intitle:"phpMyAdmin"`
- `inurl:"/login"`
- `intitle:"Sign in" inurl:portal`

Use for: identifying authentication surfaces and default admin panels.

### Various Online Devices

- `intitle:"webcamXP"`
- `intitle:"RouterOS"`
- `inurl:"/login.cgi"`
- `intitle:"Network Camera"`

Use for: device-panel CTF targets and IoT/web-interface challenges. Only query
devices within the declared challenge scope.

### Advisories and Vulnerabilities

- `intext:"CVE-2025-"`
- `inurl:"security.txt"`
- `intext:"vulnerable" inurl:changelog`
- `intitle:"advisory"`

Use for: changelog/version research, public advisories, and matching a challenge
banner to a CVE.

## CTF workflow

1. Define the allowed domain/scope and target identity.
2. Pick two or three categories above and run focused queries.
3. Verify the page manually; save the URL, time, and artifact.
4. Pivot to DNS/WHOIS, Wayback, GitHub, or the relevant technique file:
   [web-and-dns.md](web-and-dns.md), [social-media.md](social-media.md), or
   [osint-tradecraft-playbooks.md](osint-tradecraft-playbooks.md).
5. Report the evidence and flag; do not dump unrelated personal data into the
   challenge folder or write-up.
