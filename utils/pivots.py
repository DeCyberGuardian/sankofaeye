"""
SankofaEye — Analyst pivots

Ready-made links and search strings an analyst can open by hand to continue
the investigation. Nothing here makes a request: these are strings only, and
SankofaEye never runs the searches.
"""

from urllib.parse import quote

# (label, what it shows, URL template). {d} = URL-encoded domain.
PIVOT_LINKS = [
    ("crt.sh", "Certificate-transparency log entries",
     "https://crt.sh/?q=%25.{d}"),
    ("urlscan.io", "Public scans of the domain",
     "https://urlscan.io/search/#domain%3A{d}"),
    ("Wayback Machine", "Archived URLs",
     "https://web.archive.org/web/*/{d}/*"),
    ("VirusTotal", "Domain reputation, passive DNS, related files",
     "https://www.virustotal.com/gui/domain/{d}"),
    ("AlienVault OTX", "Threat pulses mentioning the domain",
     "https://otx.alienvault.com/indicator/domain/{d}"),
    ("Shodan", "Internet-facing hosts with this hostname",
     "https://www.shodan.io/search?query=hostname%3A{d}"),
    ("Censys", "Hosts and certificates mentioning the domain",
     "https://platform.censys.io/search?q=%22{d}%22"),
    ("Hunter.io", "Public e-mail addresses and pattern",
     "https://hunter.io/search/{d}"),
    ("GitHub code search", "Public code mentioning the domain",
     "https://github.com/search?q=%22{d}%22&type=code"),
    ("Intelligence X", "Leaks, pastes and archives",
     "https://intelx.io/?s={d}"),
]

# (purpose, dork template). {d} = the domain as typed into a search box.
DORKS = [
    ("Public PDF documents", "site:{d} filetype:pdf"),
    ("Admin pages", "site:{d} inurl:admin"),
    ("Open directory listings", 'site:{d} intitle:"index of"'),
    ("Exposed database / backup / env files", "site:{d} ext:sql | ext:bak | ext:env"),
]


def build_pivots(domain: str) -> dict:
    """{"links": [{"label", "purpose", "url"}], "dorks": [{"purpose", "query"}]}"""
    d = str(domain or "").strip().lower()
    enc = quote(d, safe="")
    return {
        "links": [{"label": label, "purpose": purpose, "url": tpl.format(d=enc)}
                  for label, purpose, tpl in PIVOT_LINKS],
        "dorks": [{"purpose": purpose, "query": tpl.format(d=d)} for purpose, tpl in DORKS],
    }
