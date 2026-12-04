"""Thin clients for public OSINT sources used by the Enrichment Engine.

Design rules:
  * public / keyless sources are used by default; keyed sources only run when the user saved a key;
  * NO request is ever sent to the suspect host from here (only to registries / third-party services);
  * credentials found on the target (Telegram tokens, webhooks, API keys) are never used or validated.
Every function returns plain dicts and never raises: errors come back as ``{"error": "..."}``.
"""
from __future__ import annotations

import hashlib
import socket
from urllib.parse import quote, quote_plus

import requests

from .config import VERSION
from .utils import is_ip

try:
    import dns.resolver
    import dns.reversename
    HAVE_DNS = True
except ImportError:  # pragma: no cover
    HAVE_DNS = False

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, number_type
except ImportError:  # optional
    phonenumbers = None

UA = {"User-Agent": f"SnakeEyes/{VERSION} (OSINT research tool)", "Accept": "application/json"}


def _get_json(url: str, headers: dict | None = None, params: dict | None = None, timeout: int = 12):
    try:
        r = requests.get(url, headers={**UA, **(headers or {})}, params=params, timeout=timeout)
    except requests.RequestException as exc:
        return None, f"{type(exc).__name__}: {str(exc)[:150]}", url
    if r.status_code == 404:
        return None, "not found (404)", r.url
    if r.status_code == 429:
        return None, "rate limited (429)", r.url
    if r.status_code >= 400:
        return None, f"HTTP {r.status_code}", r.url
    try:
        return r.json(), "", r.url
    except ValueError:
        return None, "response was not JSON", r.url


# ----------------------------------------------------------------------
# RDAP (registration data) - rdap.org bootstraps to the authoritative registry
# ----------------------------------------------------------------------
def _vcard_value(entity: dict, field: str) -> str:
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == field:
            val = item[3]
            return val if isinstance(val, str) else " ".join(x for x in val if x)
    return ""


def rdap_domain(domain: str) -> dict:
    data, err, url = _get_json(f"https://rdap.org/domain/{quote(domain)}")
    if err:
        return {"error": err, "url": url}
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    entities = {}
    for ent in data.get("entities", []):
        for role in ent.get("roles", []):
            entities[role] = {"name": _vcard_value(ent, "fn") or _vcard_value(ent, "org"),
                              "email": _vcard_value(ent, "email")}
    return {
        "url": url, "domain": data.get("ldhName"), "status": data.get("status", []),
        "registered": events.get("registration"), "last_changed": events.get("last changed"),
        "expires": events.get("expiration"),
        "nameservers": [n.get("ldhName", "").lower() for n in data.get("nameservers", [])],
        "registrar": entities.get("registrar", {}).get("name", ""),
        "registrant": entities.get("registrant", {}),
        "abuse_contact": entities.get("abuse", {}),
    }


def rdap_ip(ip: str) -> dict:
    data, err, url = _get_json(f"https://rdap.org/ip/{quote(ip)}")
    if err:
        return {"error": err, "url": url}
    return {"url": url, "name": data.get("name"), "handle": data.get("handle"), "country": data.get("country"),
            "type": data.get("type"), "range": f"{data.get('startAddress')} - {data.get('endAddress')}",
            "parent": data.get("parentHandle")}


# ----------------------------------------------------------------------
# Certificate Transparency (crt.sh)
# ----------------------------------------------------------------------
def _crt_names(rows: list, limit: int = 60) -> list[str]:
    names = set()
    for row in rows or []:
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n and " " not in n:
                names.add(n)
    return sorted(names)[:limit]


def crtsh_domain(domain: str) -> dict:
    data, err, url = _get_json(f"https://crt.sh/?q=%25.{quote(domain)}&output=json", timeout=20)
    if err:
        return {"error": err, "url": url}
    issuers = {}
    for row in data or []:
        issuers[row.get("issuer_name", "")] = issuers.get(row.get("issuer_name", ""), 0) + 1
    return {"url": url, "certificates": len(data or []), "names": _crt_names(data), "issuers": issuers}


def crtsh_fingerprint(sha256: str) -> dict:
    data, err, url = _get_json(f"https://crt.sh/?q={quote(sha256)}&output=json", timeout=20)
    if err:
        return {"error": err, "url": url}
    return {"url": url, "certificates": len(data or []), "names": _crt_names(data),
            "first_logged": min((r.get("entry_timestamp", "") for r in data or []), default="")}


# ----------------------------------------------------------------------
# ASN via Team Cymru DNS service (keyless) + reverse DNS
# ----------------------------------------------------------------------
def _txt(name: str) -> str:
    try:
        ans = dns.resolver.Resolver().resolve(name, "TXT", lifetime=6)
        return b"".join(next(iter(ans)).strings).decode("utf-8", "replace")
    except Exception:
        return ""


def cymru_asn(ip: str) -> dict:
    if not HAVE_DNS:
        return {"error": "dnspython not installed"}
    try:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        if addr.version == 4:
            q = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
        else:
            nibbles = ".".join(reversed(addr.exploded.replace(":", "")))
            q = nibbles + ".origin6.asn.cymru.com"
    except ValueError:
        return {"error": "invalid IP"}
    line = _txt(q)
    if not line:
        return {"error": "no ASN data"}
    parts = [p.strip() for p in line.split("|")]
    asn = parts[0].split()[0] if parts and parts[0] else ""
    name = ""
    if asn:
        info = _txt(f"AS{asn}.asn.cymru.com")
        name = info.split("|")[-1].strip() if info else ""
    return {"asn": asn, "prefix": parts[1] if len(parts) > 1 else "", "country": parts[2] if len(parts) > 2 else "",
            "registry": parts[3] if len(parts) > 3 else "", "name": name, "url": "dns://origin.asn.cymru.com"}


def reverse_dns(ip: str) -> dict:
    try:
        if HAVE_DNS:
            rev = dns.reversename.from_address(ip)
            ans = dns.resolver.Resolver().resolve(rev, "PTR", lifetime=6)
            names = sorted(str(r.target).rstrip(".").lower() for r in ans)
        else:
            names = [socket.gethostbyaddr(ip)[0].lower()]
        return {"names": names, "url": f"dns://ptr/{ip}"}
    except Exception as exc:
        return {"error": f"no PTR record ({type(exc).__name__})"}


# ----------------------------------------------------------------------
# Gravatar (public profile lookup by e-mail hash)
# ----------------------------------------------------------------------
def gravatar(email: str) -> dict:
    h = hashlib.md5(email.strip().lower().encode()).hexdigest()
    data, err, url = _get_json(f"https://en.gravatar.com/{h}.json")
    if err:
        return {"error": err, "url": url, "hash": h}
    entry = (data.get("entry") or [{}])[0]
    return {"url": url, "hash": h, "display_name": entry.get("displayName"), "username": entry.get("preferredUsername"),
            "about": (entry.get("aboutMe") or "")[:200], "location": entry.get("currentLocation"),
            "accounts": [{"domain": a.get("domain"), "url": a.get("url"), "username": a.get("username")}
                         for a in entry.get("accounts", [])][:10],
            "urls": [u.get("value") for u in entry.get("urls", [])][:10]}


# ----------------------------------------------------------------------
# Optional keyed / search sources
# ----------------------------------------------------------------------
def urlscan_search(query: str, api_key: str = "") -> dict:
    headers = {"API-Key": api_key} if api_key else {}
    data, err, url = _get_json("https://urlscan.io/api/v1/search/", headers=headers, params={"q": query, "size": 20})
    if err:
        return {"error": err, "url": url}
    results = []
    for r in data.get("results", []):
        page, task = r.get("page", {}), r.get("task", {})
        results.append({"url": page.get("url") or task.get("url"), "domain": page.get("domain"), "ip": page.get("ip"),
                        "server": page.get("server"), "country": page.get("country"), "time": task.get("time"),
                        "result": r.get("result")})
    return {"url": url, "total": data.get("total", len(results)), "results": results}


def virustotal_domain(domain: str, api_key: str) -> dict:
    data, err, url = _get_json(f"https://www.virustotal.com/api/v3/domains/{quote(domain)}", headers={"x-apikey": api_key})
    if err:
        return {"error": err, "url": url}
    attr = data.get("data", {}).get("attributes", {})
    return {"url": url, "reputation": attr.get("reputation"), "last_analysis_stats": attr.get("last_analysis_stats"),
            "registrar": attr.get("registrar"), "creation_date": attr.get("creation_date"),
            "categories": attr.get("categories"), "tags": attr.get("tags")}


def virustotal_ip(ip: str, api_key: str) -> dict:
    data, err, url = _get_json(f"https://www.virustotal.com/api/v3/ip_addresses/{quote(ip)}", headers={"x-apikey": api_key})
    if err:
        return {"error": err, "url": url}
    attr = data.get("data", {}).get("attributes", {})
    return {"url": url, "reputation": attr.get("reputation"), "last_analysis_stats": attr.get("last_analysis_stats"),
            "as_owner": attr.get("as_owner"), "asn": attr.get("asn"), "country": attr.get("country")}


def brave_search(query: str, api_key: str) -> dict:
    data, err, url = _get_json("https://api.search.brave.com/res/v1/web/search", headers={"X-Subscription-Token": api_key},
                               params={"q": query, "count": 10})
    if err:
        return {"error": err, "url": url}
    res = [{"title": r.get("title"), "url": r.get("url"), "snippet": (r.get("description") or "")[:200]}
           for r in data.get("web", {}).get("results", [])]
    return {"url": url, "query": query, "results": res}


def google_cse_search(query: str, api_key: str, cx: str) -> dict:
    data, err, url = _get_json("https://www.googleapis.com/customsearch/v1", params={"key": api_key, "cx": cx, "q": query, "num": 10})
    if err:
        return {"error": err, "url": "https://www.googleapis.com/customsearch/v1"}
    res = [{"title": r.get("title"), "url": r.get("link"), "snippet": (r.get("snippet") or "")[:200]}
           for r in data.get("items", [])]
    return {"url": "https://www.googleapis.com/customsearch/v1", "query": query, "results": res}


# ----------------------------------------------------------------------
# Phone metadata (offline, optional dependency)
# ----------------------------------------------------------------------
def phone_info(number: str) -> dict:
    if phonenumbers is None:
        return {"error": "phonenumbers package not installed"}
    try:
        n = phonenumbers.parse(number, None)
    except Exception as exc:
        return {"error": str(exc)}
    types = {0: "fixed line", 1: "mobile", 2: "fixed line or mobile", 3: "toll free", 4: "premium rate", 5: "shared cost",
             6: "VoIP", 7: "personal number", 8: "pager", 9: "UAN", 10: "voicemail"}
    return {"valid": phonenumbers.is_valid_number(n), "country_code": n.country_code,
            "region": geocoder.description_for_number(n, "en"), "carrier": carrier.name_for_number(n, "en"),
            "line_type": types.get(number_type(n), "unknown"),
            "international": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "url": "offline://phonenumbers"}


def _phone_region(number: str) -> str:
    """ISO region ('ID', 'IN', 'US'...) taken from the number's own country code, or '' if unknown."""
    if phonenumbers is None or not number.startswith("+"):
        return ""
    try:
        region = phonenumbers.region_code_for_number(phonenumbers.parse(number, None))
    except Exception:
        return ""
    return "" if not region or region == "ZZ" else region


# ----------------------------------------------------------------------
# Pivot links (manual follow-up: generated, never fetched automatically)
# ----------------------------------------------------------------------
def pivot_links(atype: str, value: str) -> list[dict]:
    q = quote_plus(f'"{value}"')
    google = {"label": f'Google: "{value}"', "url": f"https://www.google.com/search?q={q}"}
    bing = {"label": f'Bing: "{value}"', "url": f"https://www.bing.com/search?q={q}"}
    ddg = {"label": f'DuckDuckGo: "{value}"', "url": f"https://duckduckgo.com/?q={q}"}
    links: list[dict] = []
    if atype == "email":
        dom = value.split("@")[-1]
        links += [google, bing, {"label": "Have I Been Pwned", "url": f"https://haveibeenpwned.com/account/{quote(value)}"},
                  {"label": "Epieos e-mail lookup", "url": "https://epieos.com/"},
                  {"label": f"Domain WHOIS: {dom}", "url": f"https://who.is/whois/{quote(dom)}"}]
    elif atype == "phone":
        links += [google, bing]
        if value.startswith("+"):
            # these services need the international number; the country comes from the number's own code
            digits = value[1:]
            region = _phone_region(value)
            truecaller = (f"https://www.truecaller.com/search/{region.lower()}/{digits}" if region
                          else "https://www.truecaller.com/")
            links += [{"label": "WhatsApp (check existence manually)", "url": f"https://wa.me/{digits}"},
                      {"label": "Truecaller search", "url": truecaller},
                      {"label": "Sync.me", "url": f"https://sync.me/search/?number={quote(value)}"},
                      {"label": "GetContact (use the mobile app)", "url": "https://www.getcontact.com/"}]
        # neither site documents a pre-filled lookup URL: the button opens the free checker, the user pastes the number
        links += [{"label": "Veriphone (paste number)", "url": "https://veriphone.io/"},
                  {"label": "NumVerify (paste number)", "url": "https://numverify.com/"}]
    elif atype == "tracking_id":
        raw = value.split(":")[-1]
        links += [google, bing, ddg,
                  {"label": "urlscan.io search", "url": f"https://urlscan.io/search/#{quote(raw)}"},
                  {"label": "PublicWWW source search", "url": f"https://publicwww.com/websites/{quote_plus(chr(34) + raw + chr(34))}/"},
                  {"label": "BuiltWith relationships", "url": f"https://builtwith.com/relationships/tag/{quote(raw)}"}]
    elif atype == "username":
        platform, _, handle = value.partition(":")
        links += [google, bing, {"label": "Sherlock-style search (WhatsMyName)", "url": f"https://whatsmyname.app/?q={quote(handle)}"}]
    elif atype in ("telegram_token", "telegram_chat", "webhook", "api_key"):
        links += [{"label": "Report abuse / notify the service provider (do not use the credential)",
                   "url": "https://telegram.org/support" if "telegram" in atype else "https://www.google.com/search?q=report+leaked+api+key"}]
    elif atype == "domain":
        links += [{"label": "urlscan.io domain history", "url": f"https://urlscan.io/domain/{quote(value)}"},
                  {"label": "VirusTotal", "url": f"https://www.virustotal.com/gui/domain/{quote(value)}"},
                  {"label": "who.is", "url": f"https://who.is/whois/{quote(value)}"},
                  {"label": "SecurityTrails", "url": f"https://securitytrails.com/domain/{quote(value)}/dns"},
                  {"label": "Wayback Machine", "url": f"https://web.archive.org/web/*/{quote(value)}"},
                  {"label": "crt.sh", "url": f"https://crt.sh/?q=%25.{quote(value)}"}]
    elif atype == "ip":
        links += [{"label": "Shodan", "url": f"https://www.shodan.io/host/{quote(value)}"},
                  {"label": "Censys", "url": f"https://search.censys.io/hosts/{quote(value)}"},
                  {"label": "VirusTotal", "url": f"https://www.virustotal.com/gui/ip-address/{quote(value)}"},
                  {"label": "AbuseIPDB", "url": f"https://www.abuseipdb.com/check/{quote(value)}"},
                  {"label": "urlscan.io", "url": f"https://urlscan.io/ip/{quote(value)}"}]
    elif atype == "tls_certificate":
        links += [{"label": "crt.sh by fingerprint", "url": f"https://crt.sh/?q={quote(value)}"},
                  {"label": "Censys certificate", "url": f"https://search.censys.io/certificates/{quote(value)}"}]
    elif atype in ("file_download", "payload_file"):  # "payload_file" = legacy name in pre-1.3.0 scans
        # lookups by URL only - SnakeEyes never downloads the file itself
        links += [{"label": "VirusTotal (submit/check this URL)", "url": f"https://www.virustotal.com/gui/search/{quote(value)}"},
                  {"label": "urlscan.io search", "url": f"https://urlscan.io/search/#{quote(value)}"},
                  {"label": "Google: file name", "url": f"https://www.google.com/search?q={quote_plus(chr(34) + value.rsplit('/', 1)[-1] + chr(34))}"}]
    elif atype in ("form_endpoint", "js_endpoint"):
        links += [google, bing]
    return links
