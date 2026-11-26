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
