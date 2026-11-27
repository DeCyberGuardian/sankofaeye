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
