"""Module 4 - Technical Data Collector: HTTP, DNS and TLS information."""
from __future__ import annotations

import socket
import ssl

from .models import FetchResult
from .utils import is_ip, registered_domain

try:  # dnspython is the preferred resolver, but the tool degrades gracefully without it
    import dns.resolver
    import dns.exception
    HAVE_DNS = True
except ImportError:  # pragma: no cover
    HAVE_DNS = False

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTO = False

INTERESTING_HEADERS = ["server", "x-powered-by", "x-generator", "x-aspnet-version", "via", "x-backend-server",
                       "x-served-by", "x-cache", "cf-ray", "content-type", "last-modified", "etag",
                       "content-security-policy", "strict-transport-security", "x-frame-options",
                       "x-content-type-options", "referrer-policy", "access-control-allow-origin", "link",
                       "x-redirect-by", "refresh"]


class TechnicalDataCollector:
    def __init__(self, timeout: int = 6):
        self.timeout = timeout

    # -- HTTP ---------------------------------------------------------------
    def extract_http(self, fr: FetchResult) -> dict:
        headers = {k.lower(): v for k, v in (fr.headers or {}).items()}
        cookies = []
        for k, v in (fr.headers or {}).items():
            if k.lower() == "set-cookie":
                cookies.append(v.split(";")[0].split("=")[0][:60])
        return {
            "requested_url": fr.url,
            "final_url": fr.final_url,
            "status": fr.status,
            "content_type": fr.content_type,
            "elapsed_s": round(fr.elapsed, 3),
            "size_bytes": len(fr.body or b""),
            "truncated": fr.truncated,
            "body_sha256": fr.body_hash,
            "redirect_chain": fr.redirect_chain,
            "headers": {k: headers[k][:300] for k in INTERESTING_HEADERS if k in headers},
            "cookie_names": cookies,
            "all_header_names": sorted(headers.keys()),
            "error": fr.error,
        }

    # -- DNS ----------------------------------------------------------------
    def extract_dns(self, host: str) -> dict:
        out = {"host": host, "A": [], "AAAA": [], "CNAME": [], "NS": [], "MX": [], "TXT": [],
               "errors": {}, "resolver": "dnspython" if HAVE_DNS else "socket"}
        if is_ip(host):
            out["A" if ":" not in host else "AAAA"] = [host.strip("[]")]
            return out
        apex = registered_domain(host)
        queries = [("A", host), ("AAAA", host), ("CNAME", host), ("NS", apex), ("MX", apex), ("TXT", apex)]
        if HAVE_DNS:
            res = dns.resolver.Resolver()
            res.lifetime = self.timeout
            res.timeout = self.timeout
            for rtype, name in queries:
                try:
                    answer = res.resolve(name, rtype)
                    out[rtype] = sorted({self._rdata_text(rtype, r) for r in answer})
                except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
                    out["errors"][rtype] = "no answer"
                except dns.exception.Timeout:
                    out["errors"][rtype] = "timeout"
                except Exception as exc:  # pragma: no cover
                    out["errors"][rtype] = f"{type(exc).__name__}"
        else:
            try:
                for ai in socket.getaddrinfo(host, None):
                    ip = ai[4][0]
                    key = "AAAA" if ":" in ip else "A"
                    if ip not in out[key]:
                        out[key].append(ip)
            except socket.gaierror as exc:
                out["errors"]["A"] = str(exc)
        return out

    @staticmethod
    def _rdata_text(rtype: str, rdata) -> str:
        if rtype == "MX":
            return f"{rdata.preference} {rdata.exchange.to_text().rstrip('.')}"
        if rtype in ("NS", "CNAME"):
            return rdata.target.to_text().rstrip(".").lower()
        if rtype == "TXT":
            return b"".join(rdata.strings).decode("utf-8", "replace")
        return rdata.to_text()

    # -- TLS ----------------------------------------------------------------
    def extract_tls(self, host: str, port: int = 443) -> dict | None:
        if not HAVE_CRYPTO:
            return {"error": "cryptography package not installed"}
        info: dict = {"host": host, "port": port, "verified": None, "verify_error": ""}
        der = None
        try:  # first attempt: strict verification (tells us if the cert is self-signed / expired)
            ctx = ssl.create_default_context()
            with socket.create_connection((host.strip("[]"), port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=None if is_ip(host) else host) as s:
                    der = s.getpeercert(binary_form=True)
                    info["protocol"], info["cipher"] = s.version(), (s.cipher() or [""])[0]
                    info["verified"] = True
        except ssl.SSLCertVerificationError as exc:
            info["verified"] = False
            info["verify_error"] = (exc.verify_message or str(exc))[:200]
        except (OSError, ssl.SSLError) as exc:
            info["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
            if not isinstance(exc, ssl.SSLError):
                return info
        if der is None:  # second attempt: no verification, just grab the certificate
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((host.strip("[]"), port), timeout=self.timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=None if is_ip(host) else host) as s:
                        der = s.getpeercert(binary_form=True)
                        info["protocol"], info["cipher"] = s.version(), (s.cipher() or [""])[0]
                info.pop("error", None)
            except (OSError, ssl.SSLError) as exc:
                info["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
                return info
        if not der:
            return info
        try:
            cert = x509.load_der_x509_certificate(der)
        except Exception as exc:  # pragma: no cover
            info["error"] = f"cannot parse certificate: {exc}"
            return info
        sans: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [str(n) for n in ext.value.get_values_for_type(x509.DNSName)]
            sans += [str(n) for n in ext.value.get_values_for_type(x509.IPAddress)]
        except Exception:
            pass
        nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        subject, issuer = cert.subject.rfc4514_string(), cert.issuer.rfc4514_string()
        info.update({
            "subject": subject, "issuer": issuer,
            "serial": format(cert.serial_number, "x"),
            "not_before": nb.isoformat(), "not_after": na.isoformat(),
            "sans": sans[:100], "sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "self_signed": subject == issuer,
            "signature_algorithm": cert.signature_algorithm_oid._name if hasattr(cert.signature_algorithm_oid, "_name") else "",
        })
        return info
