"""Hybrid SSRF-safe URL security, TLS certificate, domain reputation, and threat intelligence analyzer."""
from datetime import datetime, timezone
import ipaddress
import json
import os
import socket
import ssl
import urllib.error
import urllib.request

from .dataset import (
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    detect_brand_lookalike,
    extract,
    validate_and_normalize_url,
)
from .ml import predict as ml_predict


BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "metadata.google.internal"}
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".home")


def is_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    # Explicitly block AWS/GCP/Azure metadata and CGNAT 100.64.0.0/10
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in ipaddress.ip_network("169.254.0.0/16") or ip in ipaddress.ip_network("100.64.0.0/10"):
            return False
    return True


def resolve_public_ips(host: str, port: int) -> tuple[list[str], str | None]:
    lower = host.lower().rstrip(".")
    if lower in BLOCKED_HOSTNAMES or any(lower.endswith(sfx) for sfx in BLOCKED_SUFFIXES):
        return [], "Blocked internal/local hostname (SSRF protection)."

    try:
        ip = ipaddress.ip_address(lower)
        if not is_public_ip(str(ip)):
            return [], f"Blocked non-public IP address {ip} (SSRF / private network protection)."
        return [str(ip)], None
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(lower, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return [], f"DNS resolution failed: {exc}"

    ips = []
    for info in infos:
        addr = info[4][0]
        if not is_public_ip(addr):
            return [], f"Blocked DNS resolution to non-public IP {addr} (DNS rebinding / SSRF protection)."
        if addr not in ips:
            ips.append(addr)
    if not ips:
        return [], "No public IP addresses returned by DNS."
    return ips, None


def _inspect_ssl_certificate(ip_addr: str, host: str, port: int, timeout: float = 4.0) -> dict:
    """Connect directly to the already-validated public IP (anti-DNS-rebinding) and inspect TLS only."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    try:
        with socket.create_connection((ip_addr, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                not_after = cert.get("notAfter", "")
                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                return {
                    "checked": True,
                    "status": "valid",
                    "label": "Valid & Trusted TLS Certificate",
                    "details": f"Issued to {subject.get('commonName', host)} by {issuer.get('organizationName', issuer.get('commonName', 'Trusted CA'))}; expires {not_after}.",
                    "cipher": cipher[0] if cipher else "",
                    "issues": [],
                }
    except ssl.SSLCertVerificationError as exc:
        msg = str(exc)
        low = msg.lower()
        issues = []
        status = "invalid"
        label = "Invalid TLS Certificate"
        if "expired" in low or "not yet valid" in low:
            status = "expired"
            label = "Expired SSL/TLS Certificate"
            issues.append("Server presented an expired or not-yet-valid TLS certificate.")
        elif "self-signed" in low or "self signed" in low or "unable to get local issuer" in low or "certificate verify failed" in low:
            # Distinguish hostname mismatch if message mentions it
            if "hostname mismatch" in low or "doesn't match" in low or "ip address mismatch" in low:
                status = "mismatch"
                label = "Certificate Hostname Mismatch"
                issues.append("TLS certificate does not match the requested hostname.")
            else:
                status = "self_signed"
                label = "Self-Signed or Untrusted Certificate"
                issues.append("TLS certificate is self-signed or signed by an untrusted certificate authority.")
        if "mismatch" in low and status != "mismatch":
            status = "mismatch"
            label = "Certificate Hostname Mismatch"
            issues.append("TLS certificate hostname mismatch.")
        if not issues:
            issues.append(f"TLS verification failed: {msg}")
        return {
            "checked": True,
            "status": status,
            "label": label,
            "details": msg,
            "cipher": "",
            "issues": issues,
        }
    except (socket.timeout, OSError, ssl.SSLError) as exc:
        return {
            "checked": False,
            "status": "unavailable",
            "label": "TLS Check Could Not Complete",
            "details": f"TLS handshake unavailable or timed out: {exc}",
            "cipher": "",
            "issues": [],
        }


def _check_rdap(host: str, allow_network: bool = True) -> dict:
    if not allow_network:
        return {"checked": False, "status": "skipped", "summary": "Live RDAP registration check disabled in offline mode."}
    try:
        ipaddress.ip_address(host)
        return {"checked": False, "status": "not_applicable", "summary": "RDAP domain registration lookup skipped for raw IP host."}
    except ValueError:
        pass

    parts = host.split(".")
    reg_domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    url = f"https://rdap.org/domain/{reg_domain}"
    req = urllib.request.Request(url, headers={"User-Agent": "PhishGuard-SecurityAnalyzer/2.0", "Accept": "application/rdap+json"})
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            raw = resp.read(65536)
        data = json.loads(raw.decode("utf-8", errors="replace"))
        reg_date = None
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                reg_date = ev.get("eventDate")
                break
        age_days = None
        if reg_date:
            try:
                dt = datetime.fromisoformat(reg_date.replace("Z", "+00:00"))
                age_days = (datetime.now(timezone.utc) - dt).days
            except ValueError:
                pass
        return {
            "checked": True,
            "status": "ok",
            "domain": reg_domain,
            "registration_date": reg_date or "Unknown",
            "age_days": age_days,
            "summary": f"RDAP record found for {reg_domain} (registered: {reg_date or 'Unknown'}"
            + (f", ~{age_days} days old" if age_days is not None else "")
            + ").",
        }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return {"checked": False, "status": "unavailable", "summary": f"RDAP registration lookup could not be completed ({exc})."}


def _check_threat_intel(normalized_url: str, allow_network: bool = True) -> dict:
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {
            "checked": False,
            "status": "not_configured",
            "summary": "External Threat Intelligence (Google Safe Browsing) is not configured (no API key); result is unavailable, not 'clean'.",
        }
    if not allow_network:
        return {"checked": False, "status": "skipped", "summary": "External threat intelligence skipped in offline mode."}

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    body = json.dumps(
        {
            "client": {"clientId": "phishguard-akshay", "clientVersion": "2.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": normalized_url}],
            },
        }
    ).encode("utf-8")
    req = urllib.request.Request(endpoint, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            data = json.loads(resp.read(32768).decode("utf-8", errors="replace"))
        matches = data.get("matches", [])
        if matches:
            threats = ", ".join(sorted({m.get("threatType", "THREAT") for m in matches}))
            return {"checked": True, "status": "flagged", "summary": f"Flagged by Google Safe Browsing: {threats}."}
        return {"checked": True, "status": "no_match", "summary": "No match found in Google Safe Browsing lookup at scan time."}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return {"checked": False, "status": "unavailable", "summary": f"Google Safe Browsing check failed: {exc}"}


def analyze_url(raw_url: str, *, allow_live_checks: bool = True) -> dict:
    """Run complete hybrid ML + rule-based + SSRF-safe TLS + reputation analysis."""
    normalized, host, parts = validate_and_normalize_url(raw_url)
    features = extract(normalized)
    ml_res = ml_predict(features)

    scheme = parts.scheme.lower()
    port = parts.port or (443 if scheme == "https" else 80)
    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if labels else ""

    indicators = []
    uncompleted_checks = []
    rule_reasons = []

    # 1. Connection Security (HTTP vs HTTPS)
    if scheme == "http":
        connection_security = {
            "protocol": "HTTP (Unencrypted)",
            "status": "insecure",
            "warning": "Insecure HTTP connection: traffic is unencrypted and vulnerable to eavesdropping or tampering.",
        }
        indicators.append("Insecure HTTP connection (no TLS encryption).")
        rule_reasons.append("Unencrypted HTTP triggers a prominent transport security warning regardless of ML score.")
    else:
        connection_security = {
            "protocol": "HTTPS (Encrypted transport)",
            "status": "encrypted",
            "warning": "",
        }

    # 2. Lexical, Structural, & Lookalike Indicators
    try:
        ipaddress.ip_address(host)
        indicators.append("Uses a literal IP address instead of a domain name.")
        rule_reasons.append("IP-based URLs frequently bypass domain-reputation visibility.")
    except ValueError:
        pass

    if len(labels) >= 4:
        indicators.append(f"Deep subdomain nesting ({len(labels)} hostname labels).")
    if len(normalized) > 75:
        indicators.append(f"Unusually long URL ({len(normalized)} characters).")
    if "xn--" in host:
        indicators.append("Uses Punycode (xn--) internationalized domain encoding (possible homograph).")
    if tld in SUSPICIOUS_TLDS:
        indicators.append(f"Uses higher-abuse top-level domain (.{tld}).")
    found_kws = [kw for kw in SUSPICIOUS_KEYWORDS if kw in normalized.lower()]
    if found_kws:
        indicators.append(f"Contains sensitive/credential keywords: {', '.join(found_kws[:5])}.")
    if "//" in (parts.path or ""):
        indicators.append("Contains nested '//' inside URL path.")

    lookalike_flag, lookalike_notes = detect_brand_lookalike(host, normalized)
    if lookalike_flag:
        indicators.extend(lookalike_notes)
        rule_reasons.extend(lookalike_notes)

    # 3. SSRF-safe Resolution + TLS Certificate Check + RDAP + Threat Intel
    resolved_ips = []
    if allow_live_checks:
        resolved_ips, ssrf_err = resolve_public_ips(host, port)
        if ssrf_err:
            # SSRF blocked or DNS failed
            if "SSRF" in ssrf_err or "Blocked" in ssrf_err:
                raise ValueError(ssrf_err)
            ssl_status = {
                "checked": False,
                "status": "unavailable",
                "label": "TLS Check Could Not Complete",
                "details": ssrf_err,
                "cipher": "",
                "issues": [],
            }
            uncompleted_checks.append(f"DNS/TLS check could not complete: {ssrf_err}")
            rdap = {"checked": False, "status": "unavailable", "summary": "RDAP skipped because DNS resolution failed."}
            uncompleted_checks.append(rdap["summary"])
        else:
            if scheme == "https":
                ssl_status = _inspect_ssl_certificate(resolved_ips[0], host, port)
                if not ssl_status["checked"]:
                    uncompleted_checks.append(ssl_status["details"])
                elif ssl_status["issues"]:
                    indicators.extend(ssl_status["issues"])
                    rule_reasons.extend(ssl_status["issues"])
            else:
                ssl_status = {
                    "checked": False,
                    "status": "not_applicable_http",
                    "label": "No SSL/TLS (Plain HTTP)",
                    "details": "Site uses plain HTTP; no TLS certificate is negotiated.",
                    "cipher": "",
                    "issues": ["No SSL/TLS encryption on HTTP connection."],
                }
            rdap = _check_rdap(host, allow_network=True)
            if not rdap["checked"]:
                uncompleted_checks.append(rdap["summary"])
            elif rdap.get("age_days") is not None and rdap["age_days"] < 60:
                indicators.append(f"Newly registered domain (~{rdap['age_days']} days old).")
    else:
        ssl_status = {
            "checked": False,
            "status": "skipped",
            "label": "Live TLS Check Disabled (Offline Mode)",
            "details": "Offline URL lexical analysis only.",
            "cipher": "",
            "issues": [],
        }
        rdap = {"checked": False, "status": "skipped", "summary": "Live RDAP check disabled in offline mode."}
        uncompleted_checks.extend([ssl_status["details"], rdap["summary"]])

    threat_intel = _check_threat_intel(normalized, allow_network=allow_live_checks)
    if not threat_intel["checked"]:
        uncompleted_checks.append(threat_intel["summary"])
    elif threat_intel["status"] == "flagged":
        indicators.append(threat_intel["summary"])
        rule_reasons.append(threat_intel["summary"])

    # 4. Separate Overall Security Verdict (never claim 100% phishing from HTTP alone, never claim guaranteed safe)
    ml_prob = ml_res["score"]
    has_bad_ssl = ssl_status["status"] in ("expired", "self_signed", "mismatch", "invalid")
    is_flagged_intel = threat_intel["status"] == "flagged"

    if is_flagged_intel or (ml_prob >= 75 and (lookalike_flag or has_bad_ssl or scheme == "http")) or (lookalike_flag and ml_prob >= 55):
        verdict = "High Risk"
        verdict_code = "high_risk"
        actions = [
            "Do NOT enter passwords, OTPs, or payment details on this URL.",
            "Verify the official domain manually via a trusted bookmark or search.",
        ]
    elif has_bad_ssl or scheme == "http" or ml_prob >= 50 or lookalike_flag:
        verdict = "Security Warning / Caution" if (scheme == "http" or has_bad_ssl) else "Elevated Suspicion"
        verdict_code = "warning"
        actions = [
            "Treat this connection as untrusted for logins, forms, or sensitive data.",
            "HTTP or invalid TLS certificates allow interception or impersonation even if the URL text looks benign.",
        ]
    elif indicators:
        verdict = "Low-to-Moderate Caution"
        verdict_code = "caution"
        actions = [
            "Review the detected indicators below before trusting this link.",
            "Automated analysis cannot guarantee safety; verify unfamiliar senders independently.",
        ]
    else:
        verdict = "Low Observed Risk (Not Guaranteed Safe)"
        verdict_code = "low"
        actions = [
            "No common lexical or TLS red flags were triggered, but automated checks cannot certify a site as completely safe.",
            "Still verify the sender and domain spelling before entering credentials.",
        ]

    # Domain reputation summary
    reputation = {
        "domain": host,
        "tld": f".{tld}" if tld else "N/A",
        "resolved_ips": resolved_ips,
        "lookalike_detected": bool(lookalike_flag),
        "rdap": rdap,
    }

    return {
        "normalized_url": normalized,
        "domain": host,
        "scheme": scheme.upper(),
        "ml_probability": ml_prob,
        "ml_model": ml_res["model"],
        "ml_factors": ml_res["top_factors"],
        "connection_security": connection_security,
        "ssl_status": ssl_status,
        "domain_reputation": reputation,
        "threat_intel": threat_intel,
        "verdict": verdict,
        "verdict_code": verdict_code,
        "indicators": indicators,
        "rule_reasons": rule_reasons,
        "recommended_actions": actions,
        "uncompleted_checks": uncompleted_checks,
    }
