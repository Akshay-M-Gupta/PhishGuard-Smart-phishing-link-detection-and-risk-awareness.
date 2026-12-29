"""Real-world UCI PhiUSIIL URL dataset loader and local lexical feature extractor."""
import csv
from functools import lru_cache
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
DATA_PATH = ROOT / "data" / "phiusiil_real.csv"
META_PATH = ROOT / "data" / "dataset_meta.json"

SUSPICIOUS_TLDS = {
    "gq", "tk", "ml", "ga", "cf", "xyz", "top", "club", "work", "click", "link",
    "ru", "pw", "cc", "zip", "mov", "icu", "cfd", "sbs", "rest", "buzz",
}
SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "banking", "wallet", "password", "credential", "suspended", "unlock", "webscr",
)
BRAND_TARGETS = (
    "paypal", "google", "microsoft", "apple", "amazon", "github",
    "netflix", "facebook", "instagram", "linkedin", "chase", "dropbox",
)

FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "subdomain_count",
    "digits_count",
    "digit_ratio_pct",
    "hyphens_count",
    "dots_count",
    "special_chars_count",
    "is_ip_host",
    "has_punycode",
    "suspicious_tld",
    "suspicious_keywords",
    "has_encoded_chars",
    "has_double_slash_path",
    "brand_lookalike",
]

FEATURE_LABELS = {
    "url_length": "Total URL length",
    "host_length": "Hostname length",
    "path_length": "URL path length",
    "query_length": "Query string length",
    "subdomain_count": "Hostname label count",
    "digits_count": "Numeric character count",
    "digit_ratio_pct": "Digit share (%)",
    "hyphens_count": "Hyphen count",
    "dots_count": "Dot count",
    "special_chars_count": "Special delimiter count",
    "is_https": "HTTPS scheme",
    "is_ip_host": "Raw IP address host",
    "has_punycode": "IDN Punycode (xn--)",
    "suspicious_tld": "High-risk / abused TLD",
    "suspicious_keywords": "Credential/urgency keywords",
    "has_encoded_chars": "Percent-encoded characters",
    "has_double_slash_path": "Nested // in path",
    "brand_lookalike": "Brand lookalike / impersonation pattern",
}

COLUMN_DESCRIPTIONS = [
    ("url", "Normalized URL from the UCI PhiUSIIL dataset (displayed non-clickable)."),
    ("domain", "Normalized hostname deduplicated to 1 URL per domain to prevent train/test leakage."),
    ("tld", "Top-level domain suffix."),
    ("is_https", "1 if URL uses HTTPS scheme, 0 if plain HTTP."),
    ("is_domain_ip", "1 if hostname is a literal IP address, else 0."),
    ("is_phishing", "Target label: 1 = Phishing URL (original PhiUSIIL label=0), 0 = Legitimate URL (original label=1)."),
]


def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        new_dp = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            new_dp.append(min(new_dp[-1] + 1, dp[j] + 1, dp[j - 1] + cost))
        dp = new_dp
    return dp[-1]


def detect_brand_lookalike(host: str, full_url: str) -> tuple[int, list[str]]:
    host_l = host.lower().strip(".")
    labels = [lbl for lbl in host_l.split(".") if lbl]
    reg_label = labels[-2] if len(labels) >= 2 else host_l
    check_labels = labels[:-1] if len(labels) >= 2 else labels
    matches = []
    for brand in BRAND_TARGETS:
        if reg_label == brand and len(labels) <= 3:
            continue
        if brand in host_l and reg_label != brand:
            matches.append(f"Brand '{brand}' embedded outside primary domain ({host_l})")
            continue
        for lbl in check_labels:
            for token in lbl.split("-"):
                norm_leet = (
                    token.replace("0", "o")
                    .replace("1", "l")
                    .replace("3", "e")
                    .replace("5", "s")
                    .replace("@", "a")
                )
                if len(norm_leet) >= 4 and token != brand and (norm_leet == brand or _levenshtein(norm_leet, brand) <= 1):
                    matches.append(f"Hostname token '{token}' closely resembles '{brand}'")
                    break
            else:
                continue
            break
    return (1 if matches else 0), matches


def validate_and_normalize_url(text: str) -> tuple[str, str, object]:
    if not isinstance(text, str) or not text.strip() or len(text.strip()) > 2048:
        raise ValueError("Enter a complete HTTP or HTTPS URL (up to 2,048 characters).")
    cleaned = text.strip()
    if any(c.isspace() for c in cleaned):
        raise ValueError("URL must not contain whitespace.")
    try:
        parts = urlsplit(cleaned)
        host = parts.hostname
        _ = parts.port
        if parts.scheme.lower() not in ("http", "https") or not host:
            raise ValueError()
        if parts.username is not None or parts.password is not None:
            raise ValueError()
        # Validate IDNA encoding
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
        if not ascii_host or ".." in ascii_host:
            raise ValueError()
    except (ValueError, UnicodeError):
        raise ValueError("Enter a valid HTTP or HTTPS URL without embedded credentials.")
    normalized = f"{parts.scheme.lower()}://{ascii_host}"
    if parts.port:
        normalized += f":{parts.port}"
    normalized += parts.path or "/"
    if parts.query:
        normalized += f"?{parts.query}"
    return normalized, ascii_host, parts


def extract(text: str) -> list[int]:
    _, host, parts = validate_and_normalize_url(text)
    lower_url = text.strip().lower()
    try:
        ipaddress.ip_address(host)
        ip_host = 1
    except ValueError:
        ip_host = 0

    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if labels else ""
    digits = sum(c.isdigit() for c in lower_url)
    url_len = len(lower_url)
    special_chars = sum(lower_url.count(ch) for ch in ("?", "=", "&", "_", "~", "%", "@", ";"))
    kw_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)
    lookalike_flag, _ = detect_brand_lookalike(host, lower_url)

    return [
        url_len,
        len(host),
        len(parts.path or ""),
        len(parts.query or ""),
        len(labels),
        digits,
        round(100 * digits / max(1, url_len)),
        lower_url.count("-"),
        host.count("."),
        special_chars,
        ip_host,
        1 if "xn--" in host else 0,
        1 if tld in SUSPICIOUS_TLDS else 0,
        kw_hits,
        1 if re.search(r"%[0-9a-f]{2}", lower_url) else 0,
        1 if "//" in (parts.path or "") else 0,
        lookalike_flag,
    ]


@lru_cache(maxsize=1)
def load_metadata() -> dict:
    return json.loads(META_PATH.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_records() -> tuple[dict, ...]:
    records = []
    with DATA_PATH.open("r", encoding="utf-8", newline="") as fh:
        for idx, row in enumerate(csv.DictReader(fh), start=1):
            records.append(
                {
                    "id": idx,
                    "url": row["url"],
                    "domain": row["domain"],
                    "tld": row["tld"],
                    "is_https": int(row["is_https"]),
                    "is_domain_ip": int(row["is_domain_ip"]),
                    "is_phishing": int(row["is_phishing"]),
                }
            )
    return tuple(records)


@lru_cache(maxsize=1)
def build_training_matrix() -> tuple[list[list[int]], list[int]]:
    X, y = [], []
    for row in load_records():
        try:
            X.append(extract(row["url"]))
            y.append(row["is_phishing"])
        except ValueError:
            continue
    return X, y


def query_records(search: str = "", label_filter: str = "all", page: int = 1, per_page: int = 20) -> dict:
    q = search.strip().lower()
    filtered = []
    for r in load_records():
        if label_filter == "phishing" and r["is_phishing"] != 1:
            continue
        if label_filter == "legitimate" and r["is_phishing"] != 0:
            continue
        if q and q not in f"{r['domain']} {r['tld']} {r['url']}".lower():
            continue
        filtered.append(r)

    total = len(filtered)
    pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, pages))
    start = (page - 1) * per_page
    return {
        "items": filtered[start : start + per_page],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
    }
