# Data Sources: Network View (`modules/network_module.py`)

The Network view enriches the target's public IPs from two keyless third-party
datasets. The only traffic sent to the target's own infrastructure is DNS (A record)
resolution. Every record stores its `source` and `retrieved_at` (UTC, ISO-8601).

| | Shodan InternetDB | RIPEstat prefix-overview |
|---|---|---|
| Endpoint | `https://internetdb.shodan.io/<ip>` | `https://stat.ripe.net/data/prefix-overview/data.json?resource=<ip>&sourceapp=sankofaeye` |
| `source` value | `shodan_internetdb` | `ripestat_prefix_overview` |
| Data used | `ports`, `vulns` (CVE ids), `tags`, `hostnames` | `asns[0].asn`, `asns[0].holder`, `resource` (prefix) |
| API key | None | None |
| Published rate limit | TODO: not verified. Check the provider's current docs | TODO: not verified. Check the provider's current docs (`sourceapp` is sent to identify us) |
| Our pacing | 0.3 s between calls, max 40 IPs per scan | 0.3 s between calls; cached per announced prefix, so each prefix is fetched once per scan |
| Timeout / retry | `timeouts.network` (default 8 s), 1 retry on network error / 429 / 5xx | same |
| 404 | Treated as "no data", not an error | n/a (missing `resource` = no data) |

## Safety controls
- Hostnames are resolved first, and only the resulting IPs are queried.
- Non-public addresses (private, loopback, link-local, CGNAT, reserved, multicast,
  non-IPv4) are skipped and listed in `findings.network.skipped_ips`.
- URLs are built from the canonical IP string on hard-coded hosts. Redirects are
  never followed (`allow_redirects=False`).
- A network failure never fails the scan. Errors are counted in `findings.network.stats`.
- Ports and CVEs merged into `findings.exposed_services` carry `source: "network"`
  (hosts / high_risk_ports). For CVEs and ports, see `exposed_services.network_contributed`.
- Toggle: `modules.network` in `config.yaml`.

## Commercial use: verify before charging

> **TODO (owner):** InternetDB: verify terms before including in paid reports.
> RIPEstat: verify terms of use / attribution requirements before including in paid reports.

These terms have not been checked: the current terms pages were not fetched while
writing this document, so nothing here describes what they say.

# Data Sources: Domain History (`modules/history_module.py`)

Passive domain history from keyless third-party datasets. These sources send **no
requests to the target's own servers**. Every record stores its `source` and
`retrieved_at` (UTC, ISO-8601). Toggles: `modules.rdap`, `modules.crtsh` and
`modules.wayback`. Timeouts: `timeouts.rdap|crtsh|wayback`. Cap and expiry
thresholds: `history.*` in `config.yaml`.

| | RDAP | crt.sh | Wayback CDX |
|---|---|---|---|
| Endpoint | `https://rdap.org/domain/<domain>`, which redirects to the registry's RDAP server. The redirect is checked against `https://data.iana.org/rdap/dns.json` | `https://crt.sh/?q=%25.<domain>&output=json` | `https://web.archive.org/cdx/search/cdx?url=*.<domain>/*&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=2000` |
| `source` value | `rdap` | `crt.sh` | `wayback_cdx` |
| Data used | Registrar `fn`; registrant vCard `org` (only if published unredacted); `registration` / `last changed` / `expiration` events; nameserver `ldhName`; `status` | `name_value`, `id`, `not_before`, `issuer_name` (`O=`) | `original`, `timestamp`, `statuscode` |
| API key | None | None | None |
| Published rate limit | TODO: not verified | TODO: not verified | TODO: not verified |
| Timeout / retry | 15 s; 1 retry on network error / 429 / 5xx | 20 s; 2 retries with backoff (2 s, 4 s) | 30 s; 1 retry |
| 404 | From rdap.org: "Not checked: no RDAP service for this TLD" (not an error). From the registry: the domain is not found | Treated as no data | Treated as no data |

## Safety controls
- **Redirects:** never followed automatically. A redirect from rdap.org is followed only if it
  is `https` and points under a registry RDAP base URL listed for that TLD in the IANA bootstrap
  file, with at most 2 hops.
- **Personal data (RDAP):** contact names, emails, phone numbers and addresses are never read or
  stored. Only allowlisted fields are kept, and the raw response is discarded.
- **crt.sh names:** wildcards, emails, invalid hostnames and names outside the target domain are
  dropped.
- **crt.sh contact cap:** at most `history.crtsh_contact_cap` (default 30) new names per scan are
  passed to the SSL and network modules. The cap is logged.
- **crt.sh scoring:** a new crt.sh name counts toward subdomain scoring only if the network module
  sees it resolve now (A/AAAA/CNAME). Names that no longer resolve are shown as historical and are
  not scored.
- **Wayback:** only the CDX index is queried; archived pages and live URLs are never fetched.
  Query-string values are stripped (parameter names are kept), and token- or email-like path
  segments are replaced with `{redacted}`.
- **Wayback matching:** patterns match whole path segments or filenames, never substrings.
  - Static assets (.jpg .jpeg .png .gif .svg .ico .css .js .woff .woff2 .ttf .map) and
    `/.well-known/` are excluded.
  - "upload" counts only document or data files (.pdf .doc .docx .xls .xlsx .csv .sql .zip .bak
    .tar .gz .7z .txt .json .xml).
  - Results are deduped per (pattern, host, normalised path), keeping the latest year. The report
    shows 15 rows in risk order, plus "+N more".
- **Wayback scoring:** historical sensitive paths are informational and are never scored.
- **Failures:** a failure in any source never fails the scan. It appears in the Data coverage box
  as Failed or Not checked.

## Commercial use: verify before charging

> **TODO (owner): verify terms** before including in paid reports for each of:
> rdap.org; the IANA RDAP bootstrap file; registry RDAP services (per TLD); crt.sh (Sectigo);
> and the Internet Archive Wayback Machine CDX API.

These terms have not been checked: the terms pages were not fetched while writing this
document, so nothing here describes what they say.

# Data Sources: Threat Context (`modules/threatintel_module.py`)

Third-party threat-intelligence lookups. These sources send **no requests to the target's own
servers**. Every record stores its `source` and `retrieved_at` (UTC, ISO-8601). API keys are read
from the environment only.

| | AlienVault OTX | abuse.ch URLhaus | abuse.ch ThreatFox | ransomware.live (PRO) |
|---|---|---|---|---|
| Endpoint | `GET https://otx.alienvault.com/api/v1/indicators/domain/<domain>/general`, `/passive_dns`, `/url_list` | `POST https://urlhaus-api.abuse.ch/v1/host/` (form `host=`) | `POST https://threatfox-api.abuse.ch/api/v1/` (JSON `{"query":"search_ioc","search_term":<domain>}`) | `GET https://api-pro.ransomware.live/victims/search?q=<registered domain>` |
| Auth | `X-OTX-API-KEY` from `OTX_API_KEY` (optional; a no-key `general` call returned 200 on 2026-11-27) | `Auth-Key` from `ABUSECH_AUTH_KEY` (**required**; not run without it) | `Auth-Key` from `ABUSECH_AUTH_KEY` (**required**; not run without it) | `X-API-KEY` from `RANSOMWARE_LIVE_API_KEY` (**required**) |
| `source` value | `alienvault_otx` | `abusech_urlhaus` | `abusech_threatfox` | `ransomware_live` |
| Data used | `pulse_info.count`; pulse `name`, `tags`, `created`, `modified` (max 10); passive-DNS and URL-list **counts only** | `urls[].url` (sanitised), `url_status`, `date_added`, `threat`, `tags` | `ioc` (host only), `ioc_type`, `threat_type`, `malware_printable`, `first_seen`, `last_seen`, `confidence_level` | `group`, `attackdate` / `discovered`, `website` (v2: `domain`). Nothing else is stored |
| Scoring | Never scored (informational) | `url_status: online` on the target or its subdomains: HIGH. Offline/unknown: informational | Informational | Website match: HIGH, carefully worded |
| Toggle | `modules.otx` (on) | `modules.urlhaus` (on) | `modules.threatfox` (on) | `modules.ransomware_live` (**off**) |
| Timeout / retry | `timeouts.otx` (15 s), 1 retry on network error / 429 / 5xx | `timeouts.urlhaus` (15 s per host), max `threatintel.urlhaus_max_hosts` (10) hosts, 0.3 s apart | `timeouts.threatfox` (15 s) | `timeouts.ransomware_live` (20 s) |
| Published rate limit | Not confirmed | Not published; accounts with unusually high volumes may be limited | Same as URLhaus | 60/min, 500k/month per key (PRO spec, 2026-11-27) |

## Safety controls
- **Redirects:** never followed. A 3xx response is an error.
- **Scope:** only results whose host is the target or one of its subdomains are kept.
- **Coverage box:** a missing key shows "Not checked: key not configured". ransomware.live while
  disabled shows "Not checked: disabled (licence approval pending)".
- **ransomware.live matching:** a record matches **only** on its website/domain field: the exact
  domain, or the same registered domain (via `tldextract` with its bundled public-suffix list,
  `suffix_list_urls=()`, so nothing is fetched at runtime). It never matches on organisation name.
- **Leaked content:** a matched record is reduced to group, date and matched website. Descriptions,
  screenshots, infostealer data, press links, claim URLs, data sizes and ransom amounts are never
  stored or rendered.
- **Report wording:** "<domain> appears as a claimed victim of <group> on <date> per ransomware.live.
  Leak-site claims are made by criminal groups and have not been independently verified." A
  registered-domain match names "<registered domain> (the registered domain of <target>)".
  Attribution "Source: Ransomware.live" is shown with every result.
- **Threat-actor evidence:** a ransomware claim and an online URLhaus listing are added as evidence
  text ("Observed in this scan"). They never create a new actor.
- **Failures:** a failure in any source never fails the scan.

## Commercial use: verify before charging

> **TODO (owner): verify terms before charging** for each source:
> - **AlienVault OTX:** terms were not found on the API pages read. Rate limits are not confirmed.
> - **abuse.ch (URLhaus, ThreatFox):** free use is for not-for-profit purposes; commercial use may
>   require a Spamhaus subscription. Confirm before paid launch.
>   (https://abuse.ch/terms-of-use/)
> - **ransomware.live:** commercial use requires prior written approval. Relaying customers' queries
>   is prohibited, and attribution is required (https://www.ransomware.live/t&c). Disabled by
>   default; do not enable in the web app without written approval.

---

# Data Sources: Censys (`modules/censys_module.py`): disabled

**Status:** off by default (`modules.censys: false`). With the toggle off, no Censys request is
made and the coverage box shows "Not checked: disabled in config". On 2026-11-28,
`scripts/check_setup.py` reported "Censys API: auth failed" for the configured Platform token.

**Why it is off:** `censys_module.py` targets the **legacy Search API v2**
(`POST https://search.censys.io/api/v2/hosts/search` with a `Censys-Org-Id` header). Censys
Platform Personal Access Tokens are for the **Platform API v3**, not the legacy API. The module
must be rewritten for v3 before it is re-enabled.

## Findings from the official docs (fetched 2026-11-28)

| | Platform API v3 |
|---|---|
| Credentials | Personal Access Token (`CENSYS_API_TOKEN`) + Organization ID (`CENSYS_ORG_ID`). "The Censys Platform API uses Personal Access Tokens to authenticate requests." |
| Base URL | `https://api.platform.censys.io` (Global Data `/v3/global/`, Account Management `/v3/accounts/`) |
| Auth headers | `Authorization: Bearer <PAT>`; org ID as `X-Organization-ID` header **or** `?organization_id=` query parameter ("If values are provided for both, the query parameter takes precedence."). `Accept` optional |
| Host lookup | `GET /v3/global/asset/host/{ip}`. Response `result.resource` has `services[]` with `port`, `protocol` and `transport_protocol` |
| Search | `POST /v3/global/search/query` (request body fields not verified) |
| Credits check | `GET /v3/accounts/organizations/{organization_id}/credits`: "This endpoint does not cost any credits to execute." Needs an org ID |
| Errors | 401 "Your request doesn't contain a valid Authorization token."; 403 "User does not have permission to access this data" (needs the API Access role, or data outside your tier); 422 missing/invalid organization ID; 429 concurrency limit exceeded |

**Plans:**
- **Free:** API access is "Yes - lookup endpoints only" (host, web property and certificate
  lookups; **no search**). "Every Censys Free user receives 100 credits per month at no cost"
  at 1 credit per lookup or search, with 1 concurrent request and "1 page of 100 results".
  "Free users do not have an organization ID."
- **Starter:** "access to all Global Data and Collections endpoints except the Live Rescan
  endpoint". This is the minimum plan for the domain search this module needs.
- **Core:** required for host CVE / risk data. Without Core, `cves` would stay empty.

Sources (fetched 2026-11-28; "updated" dates as shown on each page):
- https://docs.censys.com/reference/get-started (updated 2026-11-06)
- https://docs.censys.com/reference/v3-globaldata-asset-host (updated 2026-04-23)
- https://docs.censys.com/reference/v3-globaldata-search-query (updated 2026-04-23)
- https://docs.censys.com/reference/v3-accountmanagement-org-credits (updated 2026-04-21)
- https://docs.censys.com/docs/platform-credits-free-starter (updated 2026-10-28)
- https://docs.censys.com/docs/data-access-tiers-entitlements (updated 2026-10-28)

## Before re-enabling
1. Get a **Starter** (or higher) plan and a token with the API Access role. `check_setup.py`
   must show "Censys API: OK".
2. Rewrite the module for v3. Keep the output shape (`hosts` / `open_ports` /
   `high_risk_ports` / `cves`), no redirects, retries, and 401 → "auth failed" /
   403 → "plan has no API access". Mock all HTTP in tests.
3. Set `modules.censys: true`.

> **TODO (owner): verify terms before charging.** Check Censys's terms of service for
> commercial use of Platform data in client reports.

---

# Data Sources: Optional keyed OSINT (`modules/hunter_module.py`, `modules/github_module.py`, `modules/securitytrails_module.py`)

Each source runs only when its key is set. Without the key it makes no request, and the
coverage box shows "Not checked: key not configured". Third-party lookups only: nothing is
sent to the target. The shared HTTP helper is `modules/keyed_http.py`. It uses fixed hosts,
never follows redirects (a 3xx is an error), sends keys **in headers only** (never in a
URL), retries once with backoff on network errors and 5xx (SecurityTrails also on 429),
and never fails the scan.

| | Hunter.io | GitHub code search | SecurityTrails |
|---|---|---|---|
| Endpoint | `GET https://api.hunter.io/v2/email-count?domain=<d>`; `GET https://api.hunter.io/v2/domain-search?domain=<d>&type=generic&limit=<n>` | `GET https://api.github.com/search/code?q="<d>"&per_page=<n>` (Accept `application/vnd.github.text-match+json`) | `GET https://api.securitytrails.com/v1/domain/<d>/subdomains`; `GET https://api.securitytrails.com/v1/history/<d>/dns/a` |
| Auth | `X-API-KEY` from `HUNTER_API_KEY` | `Authorization: Bearer` from `GITHUB_TOKEN` (code search requires auth) | `APIKEY` header from `SECURITYTRAILS_API_KEY` |
| `source` value | `hunter_io` | `github_code_search` | `securitytrails` |
| Data kept | Address **pattern**; total / personal / role **counts**; per-department counts; role addresses counted by local part (`info@`, `finance@`). **No personal address is requested or stored** (`type=generic`; any personal entry is dropped unread) | Repository name + URL, file path + URL (github.com links only), and the **type** of secret if a credential pattern matched. **Code fragments and secret values are never stored**: they are inspected in memory and discarded | Subdomain **count** (labels not stored); first page of A-record history: IPs, organisations, first/last seen (max 20) |
| Scoring | Informational | A credential pattern in a match: **HIGH** ("Possible credential in public code…", value redacted). Otherwise an informational note | Informational |
| Toggle | `modules.hunter` (on; needs key) | `modules.github` (on; needs key) | `modules.securitytrails` (on; needs key) |
| Limits / timeout | `external_osint.hunter_max_role_results` (10); `timeouts.hunter` (15 s) | 1 request/scan, `external_osint.github_max_results` (30); `timeouts.github` (20 s) | 2 requests/scan, `external_osint.securitytrails_max_history` (20); `timeouts.securitytrails` (15 s) |
| Errors mapped | 401 authentication failed; 403 rate limit; 429 usage limit reached | 401 authentication failed; 403/429 rate limit; 422 query rejected | 401/403 authentication failed; 429 rate limit |

**Provider facts (official docs, fetched 2026-11-29):**
- **Hunter.io** (https://hunter.io/api-documentation/v2, https://hunter.io/pricing):
  - Auth via `api_key` parameter, `X-API-KEY` header or `Authorization: Bearer`.
  - Domain Search: "15 requests per second and 500 requests per minute". "1 credit = 1 email
    found via Domain Search"; "If no emails are found, no credits are used". Free plan: "50
    credits per month", and limit + offset may not exceed 10.
  - Email Count: rate limited to 15/s. Its credit cost is not stated.
  - Errors: 401 "No valid API key was provided", 403 "You have reached the rate limit",
    429 "You have reached your usage limit".
- **GitHub** (https://docs.github.com/en/rest/search/search):
  - "This endpoint requires you to authenticate and limits you to 10 requests per minute."
  - "Only the default branch is considered", for files "smaller than 384 KB".
  - Queries are limited to 256 characters.
- **SecurityTrails** (https://docs.securitytrails.com/reference/list-subdomains-old-1,
  https://docs.securitytrails.com/reference/dns-history-by-record-type-old-1; pages updated
  2025-06-05):
  - Base `https://api.securitytrails.com/v1/` ("`https` is mandatory"), `APIKEY` header.
  - Errors: 401 "Invalid API key", 429 "API rate limit exceeded".
  - The quota and requests-per-second limit are not stated on the pages read.

## Safety controls
- **Personal data:** Hunter results are reduced to the pattern and counts. Personal addresses
  never reach the findings, JSON or report.
- **Secrets:** GitHub fragments are pattern-checked and discarded. Only the secret type is
  kept, and the report says "value redacted". Patterns cover: private key, AWS access key,
  GitHub token, Slack token, Google API key, Stripe live key, connection string with password,
  and quoted password/secret/API-key assignments. A match may be a placeholder or a revoked
  key, so the finding asks for verification.
- **Scope:** Hunter role addresses are kept only for the domain or its subdomains, and GitHub
  links only for `https://github.com/`.

## Commercial use: verify before charging

> **TODO (owner): verify terms before charging** for each source:
> - **Hunter.io:** check the Terms of Service on reuse of Hunter data in client reports. Credits
>   are consumed per address found.
> - **GitHub:** the API Terms and Acceptable Use Policies apply to automated searching of
>   public code. Do not republish matched code.
> - **SecurityTrails:** check plan terms (the free tier may be non-commercial) and the monthly
>   quota for your plan.

# Data Sources: Executive exposure check (`utils/exec_sources.py`, Phase D3)

These checks cover **one consented work address per executive** and run only after that
executive says Yes. Nothing else is sent: no name, company data or scan results. Fetched
and verified on 2026-12-01.

| | Hudson Rock Cavalier (free OSINT) | Have I Been Pwned v3 |
|---|---|---|
| Endpoint | `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=<address>` | `https://haveibeenpwned.com/api/v3/breachedaccount/<address>?truncateResponse=false` and `/api/v3/pasteaccount/<address>` |
| API key | None | `HIBP_API_KEY` (env), paid Core plan or higher, sent as `hibp-api-key`; an accurate `user-agent` is required |
| Enabled by | `exec_exposure.checks.hudsonrock_enabled` | `exec_exposure.checks.hibp_enabled` **and** the key set |
| Returned (examples) | `message`, `total_corporate_services`, `total_user_services`, and `stealers[]`, each with `date_compromised`, `computer_name`, `operating_system`, `ip`, `malware_path`, `antiviruses`, `top_passwords`, `top_logins` | Breaches: `Name`, `Title`, `BreachDate`, `DataClasses`, `Description`, `PwnCount`, `IsSensitive`, … Pastes: `Source`, `Id`, `Title`, `Date`, `EmailCount` |
| **Kept (allowlist, applied on receipt)** | Infection **count** and **dates** (`date_compromised`) only | Breaches: name, date, data classes. **Sensitive breaches: a count only** (never returned by this endpoint in practice). Pastes: source and date |
| **Dropped unread** | Passwords, logins, computer name, OS, IP, antivirus, file paths, message, service counts | Description, PwnCount, logo, flags, paste id and title, everything else |
| Rate limit | Not published; we pace with `hudsonrock_requests_per_minute` (default 10) | Per plan (Core 1 = 10/min); we pace with `hibp_requests_per_minute`. 429 waits for `retry-after` (default 6 s) once |
| Errors | Timeout or HTTP error: the check is **failed** and retryable | 401/403: "Not checked: HIBP key rejected". 404: none found ("not proof"). 429 or 5xx: failed and retryable |
| Storage | Encrypted with `EXEC_DATA_KEY`; details deleted after 30 days | same |

**Terms (⚖ legal review):**
- **Hudson Rock:**
  - Their ToS (https://www.hudsonrock.com/tos) has no clause for the free tools.
  - Using their content needs "prior written permission", and access can be ended at any
    time.
  - **Get written permission before production use**, or use the paid Cavalier API.
  - `exec_exposure.checks.hudsonrock_permission_confirmed` stays `false` until then; admin
    and `check_setup.py` show "test use only".
- **HIBP** (https://haveibeenpwned.com/TermsOfUse):
  - Data is CC BY 4.0, so results shown to others need visible attribution. The results page
    credits HIBP.
  - Prohibited: querying addresses not submitted by their owner, in order to contact or
    market to them; and reselling or sharing the key.
  - Consented checks for the executive's own account security are not named explicitly.
    Confirm in the legal review.

**Logging:** source errors go through `redact()` (addresses, tokens, IPs and the key
removed), and any embedded response body is cut off before storage or logging.

## XposedOrNot (executive check only; added 2026-12-01)

Used only in the consented executive check, **not** in the domain scan: harvested staff
addresses have no consent and are never sent to it.

| | XposedOrNot breach analytics |
|---|---|
| Endpoint | `https://api.xposedornot.com/v1/breach-analytics?email=<address>`. One call gives names, years and categories. The simpler `/v1/check-email/{email}` returns names only, as `{"breaches": [["A","B"]]}` |
| API key | None (free API). Paid plans (xonAPI+, from $9/month) use an `x-api-key` header |
| Enabled by | `exec_exposure.checks.xposedornot_enabled` (default true) |
| Returned | `ExposedBreaches.breaches_details[]` (breach, xposed_date (year), xposed_data (`;`-separated categories), details, domain, industry, logo, password_risk, references, searchable, verified, xposed_records), plus `BreachesSummary`, `BreachMetrics`, `PastesSummary` and `ExposedPastes`. **No leaked values**: only categories and a password-risk label |
| **Kept** | Breach name, year, data categories |
| **Dropped unread** | details, domain, industry, logo, references, record counts, password-risk labels, metrics, pastes |
| Not found | HTTP 200 with null fields, or `{"Error":"Not found"}` (the docs don't say whether that comes as 404). Both are handled as "none found" ("not proof") |
| Rate limit (free, per IP) | 2 requests per second across all endpoints; breach-analytics and check-email each 25 an hour and 100 a day; 429 when exceeded. We pace at most 1 per second (`xposedornot_requests_per_minute`, capped at 60). A 429 makes the check failed and retryable |
| Caching | Responses are cached at Cloudflare for about 8 days, so results can lag |
| Privacy | "processed in memory and never logged in any identifiable form". No retention period is stated. Hosted on Google Cloud (region not stated), with Cloudflare in front |

**Terms (https://xposedornot.com/terms, ⚖ legal review):**
- **Commercial use requires a licensing agreement** (§4). The free API is meant for
  "personal and low-volume use".
- `exec_exposure.checks.xposedornot_license_confirmed` stays `false` until a licence or paid
  plan is in place. Admin and `check_setup.py` show "test use only".
- **Attribution is required** wherever the data is shown (§5); no exact wording is given. The
  results page shows "Breach data: XposedOrNot" with a link.
- No reselling, redistribution, sublicensing or bulk scraping without written permission,
  and no getting around the rate limits.
- The data is claimed as XposedOrNot's IP, with no open data licence. You indemnify them for
  apps built on it (§11).

**Daily budget:** `source_budgets.daily.xposedornot: 90`, which leaves headroom under the
free limit of about 100 a day per IP. It is shared by the executive check and the
own-address e-mail check (both count as manual). When it is reached, the source shows
"Not checked: daily budget reached" (never clean), and the check completes as partial.
