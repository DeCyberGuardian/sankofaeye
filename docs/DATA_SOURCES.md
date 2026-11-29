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
