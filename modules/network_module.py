"""
SankofaEye — Network View Module
AfriWealth Cyber Intelligence

Passive network/hosting enrichment for the target and its subdomains:
  1. Resolve A records (DNS only — the sole traffic to target infrastructure).
  2. Shodan InternetDB per public IP: ports, CVEs, tags, hostnames.
  3. RIPEstat prefix-overview per IP: ASN, holder, prefix (cached per prefix).

No API keys required. SSRF-safe: hostnames are resolved first, only
validated public IPv4 addresses are sent to the two fixed third-party
endpoints, and redirects are never followed.
"""

import ipaddress
import time
from datetime import datetime, timezone

import dns.resolver
import dns.exception
import requests

from utils.logger import SankofaLogger
from modules.censys_module import HIGH_RISK_PORTS

log = SankofaLogger("network")

INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
RIPESTAT_URL   = ("https://stat.ripe.net/data/prefix-overview/data.json"
                  "?resource={ip}&sourceapp=sankofaeye")
SRC_INTERNETDB = "shodan_internetdb"
SRC_RIPESTAT   = "ripestat_prefix_overview"

MAX_HOSTS     = 40      # subdomains resolved (plus the apex)
MAX_IPS       = 40      # public IPs enriched
CALL_DELAY    = 0.3     # seconds between third-party calls
RETRY_BACKOFF = 1.0     # seconds before the single retry
USER_AGENT    = "SankofaEye/1.0"

# Hosting classification (heuristic, matched against the RIPEstat holder)
CDN_HOLDERS = ("CLOUDFLARE", "AKAMAI", "FASTLY", "INCAPSULA", "IMPERVA", "SUCURI")
CLOUD_HOLDERS = ("AMAZON", "GOOGLE", "MICROSOFT", "ORACLE", "ALIBABA")
SHARED_HOLDERS = (
    "HOSTINGER", "NAMECHEAP", "GODADDY", "GO-DADDY", "UNIFIEDLAYER",
    "UNIFIED LAYER", "BLUEHOST", "HOSTGATOR", "CONTABO", "OVH", "HETZNER",
    "DIGITALOCEAN", "LINODE", "AKAMAI CONNECTED CLOUD", "VULTR", "CHOOPA",
    "IONOS", "1&1", "SITEGROUND", "DREAMHOST", "INMOTION", "A2HOSTING",
    "A2 HOSTING", "TRUEHOST", "WEB4AFRICA", "HOSTAFRICA", "XNEELO",
    "NEWFOLD", "ENDURANCE", "LIQUID WEB", "SERVERS.COM",
)
SHARED_HOSTNAME_THRESHOLD = 10   # >N co-hosted names outside the target = shared


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _resolve_a(host: str, timeout: int) -> list:
    try:
        answers = dns.resolver.resolve(host, "A", lifetime=timeout)
        return [r.to_text() for r in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception as e:
        log.debug(f"[Network] A lookup failed for {host}: {e}")
        return []


def _resolves(host: str, timeout: int):
    """
    True if the name has an A, AAAA or CNAME record, False if it does not
    exist or has none, None if the lookup itself failed (unknown).
    """
    failed = False
    for rtype in ("A", "AAAA", "CNAME"):
        try:
            if dns.resolver.resolve(host, rtype, lifetime=timeout):
                return True
        except dns.resolver.NXDOMAIN:
            return False
        except dns.resolver.NoAnswer:
            continue
        except Exception as e:
            log.debug(f"[Network] {rtype} lookup failed for {host}: {e}")
            failed = True
    return None if failed else False


def _public_ip(value: str):
    """Return an IPv4Address if value is a globally routable unicast IPv4, else None."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        return None
    if ip.version != 4 or not ip.is_global or ip.is_multicast:
        return None
    return ip


def _skip_reason(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        return "invalid"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_private:
        return "private"
    if ip.is_multicast:
        return "multicast"
    if ip.version != 4:
        return "not-ipv4"
    return "non-global"


def _get_json(url: str, timeout: int):
    """
    GET a fixed third-party URL. Never follows redirects; one retry on
    network error, 429 or 5xx. Returns (status, data, error) where status
    is "ok" | "no_data" | "error".
    """
    last_err = None
    for attempt in range(2):
        try:
            resp = requests.get(
                url, timeout=timeout, allow_redirects=False,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            )
            code = resp.status_code
            if code == 200:
                try:
                    return "ok", resp.json(), None
                except ValueError:
                    return "error", None, "invalid JSON"
            if code == 404:
                return "no_data", None, None
            if 300 <= code < 400:
                return "error", None, f"HTTP {code} redirect not followed"
            last_err = f"HTTP {code}"
            if code != 429 and code < 500:
                return "error", None, last_err
        except requests.RequestException as e:
            last_err = type(e).__name__
        if attempt == 0:
            time.sleep(RETRY_BACKOFF)
    return "error", None, last_err


def _query_internetdb(ip, timeout: int) -> dict:
    status, data, err = _get_json(INTERNETDB_URL.format(ip=str(ip)), timeout)
    data = data or {}
    return {
        "ports":        sorted(int(p) for p in data.get("ports", []) if str(p).isdigit()),
        "vulns":        [str(v) for v in data.get("vulns", [])],
        "tags":         [str(t) for t in data.get("tags", [])],
        "hostnames":    [str(h) for h in data.get("hostnames", [])],
        "status":       status,
        "error":        err,
        "source":       SRC_INTERNETDB,
        "retrieved_at": _now(),
    }


def _query_ripestat(ip, timeout: int) -> dict:
    status, data, err = _get_json(RIPESTAT_URL.format(ip=str(ip)), timeout)
    d = (data or {}).get("data", {}) or {}
    asns = d.get("asns") or []
    first = asns[0] if asns else {}
    if status == "ok" and not d.get("resource"):
        status = "no_data"
    return {
        "asn":          first.get("asn"),
        "holder":       first.get("holder", ""),
        "prefix":       d.get("resource", ""),
        "status":       status,
        "error":        err,
        "cached":       False,
        "source":       SRC_RIPESTAT,
        "retrieved_at": _now(),
    }


def _classify_hosting(holder: str, tags: list, hostnames: list, domain: str) -> str:
    h = (holder or "").upper()
    if "cdn" in [t.lower() for t in tags]:
        return "cdn"
    if any(k in h for k in SHARED_HOLDERS):
        return "shared"
    if any(k in h for k in CDN_HOLDERS):
        return "cdn"
    foreign = [n for n in hostnames
               if not (n == domain or n.endswith("." + domain))]
    if len(foreign) > SHARED_HOSTNAME_THRESHOLD:
        return "shared"
    if any(k in h for k in CLOUD_HOLDERS):
        return "cloud"
    if not h:
        return "unknown"
    return "dedicated"


def run(domain: str, subdomains: list = None, timeout: int = 8,
        max_hosts: int = MAX_HOSTS, max_ips: int = MAX_IPS,
        resolve_names: list = None) -> dict:
    """
    resolve_names: extra names (e.g. crt.sh) whose current resolution
    (A/AAAA/CNAME) is reported in result["name_resolution"] as
    {name: True | False | None}; None = lookup failed (unknown).
    """
    result = {
        "module":      "network",
        "target":      domain,
        "records":     [],
        "name_resolution": {},
        "skipped_ips": [],
        "ports":       [],
        "vulns":       [],
        "stats": {
            "hosts_resolved":    0,
            "public_ips":        0,
            "internetdb_ok":     0,
            "internetdb_no_data": 0,
            "internetdb_errors": 0,
            "ripe_ok":           0,
            "ripe_cached":       0,
            "ripe_errors":       0,
        },
        "sources":     [SRC_INTERNETDB, SRC_RIPESTAT],
        "started_at":  _now(),
        "status":      "ok",
        "error":       None,
    }

    try:
        hosts = list(dict.fromkeys(
            [domain] + [s for s in (subdomains or []) if s and s != domain][:max_hosts]
        ))
        log.info(f"[Network] Resolving A records for {len(hosts)} host(s)...")

        ip_hosts = {}      # public ip str -> [hostnames]
        ip_objs  = {}
        skipped  = {}
        has_a = set()
        for host in hosts:
            addrs = _resolve_a(host, timeout)
            if addrs:
                result["stats"]["hosts_resolved"] += 1
                has_a.add(host)
            for a in addrs:
                ip = _public_ip(a)
                if ip is None:
                    skipped.setdefault(a, {"ip": a, "reason": _skip_reason(a), "hostnames": []})
                    skipped[a]["hostnames"].append(host)
                    continue
                key = str(ip)
                ip_objs[key] = ip
                ip_hosts.setdefault(key, []).append(host)

        for name in dict.fromkeys(resolve_names or []):
            result["name_resolution"][name] = (True if name in has_a
                                               else _resolves(name, timeout))

        result["skipped_ips"] = list(skipped.values())
        ips = list(ip_hosts)[:max_ips]
        result["stats"]["public_ips"] = len(ips)
        log.info(f"[Network] {len(ips)} public IP(s) to enrich "
                 f"({len(skipped)} non-public skipped)")

        prefix_cache = {}  # prefix str -> (ip_network, ripe record)
        all_ports, all_vulns = set(), []
        first_call = True

        for key in ips:
            ip = ip_objs[key]

            if not first_call:
                time.sleep(CALL_DELAY)
            first_call = False
            idb = _query_internetdb(ip, timeout)
            st = result["stats"]
            if idb["status"] == "ok":
                st["internetdb_ok"] += 1
            elif idb["status"] == "no_data":
                st["internetdb_no_data"] += 1
            else:
                st["internetdb_errors"] += 1

            cached = next((rec for net, rec in prefix_cache.values() if ip in net), None)
            if cached is not None:
                ripe = dict(cached, cached=True)
                st["ripe_cached"] += 1
            else:
                time.sleep(CALL_DELAY)
                ripe = _query_ripestat(ip, timeout)
                if ripe["status"] == "ok":
                    st["ripe_ok"] += 1
                    try:
                        net = ipaddress.ip_network(ripe["prefix"], strict=False)
                        prefix_cache[ripe["prefix"]] = (net, ripe)
                    except ValueError:
                        pass
                elif ripe["status"] == "error":
                    st["ripe_errors"] += 1

            all_ports.update(idb["ports"])
            for v in idb["vulns"]:
                if v not in all_vulns:
                    all_vulns.append(v)

            result["records"].append({
                "ip":         key,
                "hostnames":  ip_hosts[key],
                "internetdb": idb,
                "asn":        ripe,
                "hosting":    _classify_hosting(ripe.get("holder", ""), idb["tags"],
                                                idb["hostnames"], domain),
            })

        result["ports"] = sorted(all_ports)
        result["vulns"] = all_vulns

    except Exception as e:  # never fail the scan
        log.error(f"[Network] Unexpected error: {e}")
        result["status"] = "error"
        result["error"]  = str(e)[:200]

    s = result["stats"]
    log.info(
        f"[Network] IPs: {s['public_ips']} | InternetDB ok/no-data/err: "
        f"{s['internetdb_ok']}/{s['internetdb_no_data']}/{s['internetdb_errors']} | "
        f"RIPE ok/cached/err: {s['ripe_ok']}/{s['ripe_cached']}/{s['ripe_errors']} | "
        f"Ports: {result['ports']} | CVEs: {len(result['vulns'])}"
    )
    return result


WEB_PORTS = {80, 443}


def exposed_host_stats(exposed: dict) -> tuple:
    """
    (unique public IPs, unique ip:port services) counting only non-web ports.
    Ports 80/443 are expected on any web host and are not "exposed services".
    """
    services = {
        (h.get("ip"), h.get("port"))
        for h in (exposed or {}).get("hosts", []) or []
        if h.get("ip") and h.get("port") not in WEB_PORTS
    }
    return len({ip for ip, _ in services}), len(services)


def merge_exposed_services(exposed: dict, network: dict) -> dict:
    """
    Merge network-module ports/CVEs into an exposed_services dict without
    altering existing (Censys) entries. Every host / high_risk_ports dict
    contributed here carries source="network"; CVE ids and ports (plain
    values) added only by this module are listed under
    exposed["network_contributed"] so they can be dropped later.
    """
    exposed = dict(exposed or {})
    hosts = list(exposed.get("hosts", []))
    risky = list(exposed.get("high_risk_ports", []))
    cves  = list(dict.fromkeys(exposed.get("cves", [])))
    ports = set(exposed.get("open_ports", []))

    seen_hosts = {(h.get("ip"), h.get("port")) for h in hosts}
    seen_risky = {(r.get("ip"), r.get("port")) for r in risky}
    added_cves, added_ports = [], set()

    for rec in (network or {}).get("records", []):
        ip  = rec.get("ip")
        idb = rec.get("internetdb", {}) or {}
        org = (rec.get("asn", {}) or {}).get("holder", "")
        for port in idb.get("ports", []):
            if port not in ports:
                added_ports.add(port)
            ports.add(port)
            if (ip, port) not in seen_hosts:
                seen_hosts.add((ip, port))
                hosts.append({
                    "ip": ip, "port": port, "transport": "TCP",
                    "product": "", "version": "", "org": org, "country": "",
                    "source": "network",
                })
            if port in HIGH_RISK_PORTS and (ip, port) not in seen_risky:
                seen_risky.add((ip, port))
                risky.append({"ip": ip, "port": port,
                              "reason": HIGH_RISK_PORTS[port], "source": "network"})
        for v in idb.get("vulns", []):
            if v not in cves:
                cves.append(v)
                added_cves.append(v)

    exposed["network_contributed"] = {
        "source":     "network",
        "cves":       added_cves,
        "open_ports": sorted(added_ports),
    }
    exposed["hosts"]           = hosts
    exposed["open_ports"]      = sorted(ports)
    exposed["high_risk_ports"] = risky
    exposed["cves"]            = cves
    exposed["total_hosts"], exposed["total_services"] = exposed_host_stats(exposed)
    return exposed
