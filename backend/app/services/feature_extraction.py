"""Deterministic, network-free URL feature extraction shared by training and inference.
Includes advanced Shannon Entropy, Homograph/Punycode detection, and Indonesian threat lexicon.
"""
from __future__ import annotations
import ipaddress
import json
import math
import re
from collections import Counter
from difflib import SequenceMatcher
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "query_length", "fragment_length",
    "count_dots", "count_hyphens", "count_underscores", "count_digits", "count_special_characters",
    "count_at_symbols", "count_percent_symbols", "count_subdomains", "has_ip_address",
    "has_punycode", "has_port", "uses_https", "has_suspicious_keyword",
    "suspicious_keyword_count", "has_url_shortener", "has_double_slash_redirect_pattern"
]

_INDICATORS_PATH = Path(__file__).resolve().parent.parent / "core" / "indicators.json"

@lru_cache(maxsize=1)
def _load_indicators() -> dict[str, list[str]]:
    try:
        data = json.loads(_INDICATORS_PATH.read_text(encoding="utf-8"))
        return {
            "suspicious_keywords": [str(i).casefold() for i in data.get("suspicious_keywords", [])],
            "url_shorteners": [str(i).casefold() for i in data.get("url_shorteners", [])],
            "suspicious_tlds": [str(i).casefold().lstrip(".") for i in data.get("suspicious_tlds", [])],
            "suspicious_hosting_suffixes": [str(i).casefold().lstrip(".") for i in data.get("suspicious_hosting_suffixes", [])],
            "indonesian_keywords": [str(i).casefold() for i in data.get("indonesian_keywords", [])],
            "gambling_compounds": [str(i).casefold() for i in data.get("gambling_compounds", [])],
            "gambling_strong_tokens": [str(i).casefold() for i in data.get("gambling_strong_tokens", [])],
            "gambling_context_tokens": [str(i).casefold() for i in data.get("gambling_context_tokens", [])],
        }
    except (OSError, json.JSONDecodeError):
        return {
            "suspicious_keywords": [],
            "url_shorteners": [],
            "suspicious_tlds": [],
            "suspicious_hosting_suffixes": [],
            "indonesian_keywords": [],
            "gambling_compounds": [],
            "gambling_strong_tokens": [],
            "gambling_context_tokens": [],
        }

def calculate_shannon_entropy(text: str) -> float:
    """Computes Shannon entropy (bits per char) measuring randomness / DGA characteristics."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)

def _parse_url(value: str):
    raw = value.strip()
    try:
        parsed = urlsplit(raw if "://" in raw else f"//{raw}")
        raw_host = (parsed.hostname or "").rstrip(".").casefold()
        host, port = raw_host.encode("idna").decode("ascii").casefold(), parsed.port
    except (ValueError, UnicodeError):
        parsed, host, port = urlsplit(""), "", None
    return raw, parsed, host, port

def detect_homograph(hostname: str) -> dict[str, any]:
    """Detects internationalized domain spoofing / Punycode / Cyrillic confusable characters."""
    has_punycode = "xn--" in hostname.casefold()
    unicode_host = hostname
    if has_punycode:
        try:
            unicode_host = hostname.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            unicode_host = hostname

    # Check for confusable characters commonly used in phishing (Cyrillic a, c, e, o, p, s, x)
    confusables = set("\u0430\u0441\u0435\u043e\u0440\u0455\u0445\u0456\u0458\u0443")
    found_confusables = [char for char in unicode_host if char in confusables]

    is_homograph = has_punycode or len(found_confusables) > 0
    return {
        "is_homograph": is_homograph,
        "has_punycode": has_punycode,
        "unicode_representation": unicode_host,
        "confusable_chars_detected": found_confusables,
        "message": "Potential IDN homograph / punycode obfuscation detected." if is_homograph else "Standard ASCII authority."
    }

_GAMBLING_TLDS = {"bet", "casino", "poker"}
_GAMBLING_CORE_CONTEXT = {
    "slot", "poker", "parlay", "toto", "zeus", "olympus", "mahjong",
    "scatter", "rtp", "mpo", "bandar", "jp", "4d",
}
_HOST_GAMBLING_SUBSTR_RE = re.compile(
    r"(?:judol|judi(?!c|th)|gacor|maxwin|togel|sbobet|casino|"
    r"mixparlay|taruhan|pragmaticplay|pgsoft|spadegaming|dominoqq|idnpoker|pay4d|rtpslot)"
)
_HOST_SLOT_PATTERN_RE = re.compile(
    r"(?:^slot\d+|\d+slot$|"
    r"(?:situs|link|agen|daftar|login|raja|dewa|hoki|cuan|indo|mpo|vip|pro|mega|bos|gacor|maxwin|zeus|rtp|demo|apk)slot|"
    r"slot(?:gacor|maxwin|online|indo|vip|resmi|ku|mu|nya|pro|king|mania|terpercaya|demo|apk|\d+))"
)
_HOST_LUCKY_NUM_RE = re.compile(
    r"^(?:hoki|cuan|raja|dewa|sultan|naga|garuda|zeus|olympus|mpo|toto|slot|gacor|judi|togel|"
    r"bet|macau|mahjong|scatter|jackpot|hokky|jp|indo|bos|king|bola|poker|pkv|agen|bandar|nexus|live)[a-z]{0,12}"
    r"(?:88|77|99|138|168|188|288|303|365|388|500|777|888|999|4d)$"
)
_EDITORIAL_PATH_RE = re.compile(
    r"/(?:berita|news|read|artikel|article|siaran-pers|press|publikasi|penelitian|journal|kajian|edukasi|hukum|wiki)/"
)
_ANTI_GAMBLING_CONTEXT = {
    "pemberantasan", "berantas", "bahaya", "dampak", "pencegahan", "cegah",
    "blokir", "pemblokiran", "satgas", "polisi", "polri", "kominfo", "komdigi",
    "ppatk", "pidana", "kecanduan", "korban", "edukasi", "penelitian", "skripsi", "tesis",
}


def detect_gambling_threat(hostname: str, path: str, query: str, tld: str, indicators: dict[str, list[str]]) -> dict[str, any]:
    """Detect Indonesian online gambling (judol) patterns in host, path, and query."""
    host_labels = [p for p in hostname.split(".") if p]
    host_body = ".".join(host_labels[:-1]) if len(host_labels) > 1 else hostname
    path_query = f"{path}?{query}".casefold() if query else path.casefold()
    full_lower = f"{hostname}{path_query}".casefold()

    host_tokens = [t for t in re.split(r"[^a-z0-9]+", host_body) if t]
    path_tokens = [t for t in re.split(r"[^a-z0-9]+", path_query) if t]
    all_tokens = set(host_tokens) | set(path_tokens)

    matched: list[str] = []
    in_host = False

    for kw in indicators.get("gambling_compounds", []):
        if kw in full_lower:
            matched.append(kw)
            if kw in host_body:
                in_host = True

    strong_set = set(indicators.get("gambling_strong_tokens", []))
    for tok in host_tokens:
        if tok in strong_set or _HOST_GAMBLING_SUBSTR_RE.search(tok) or _HOST_SLOT_PATTERN_RE.search(tok) or _HOST_LUCKY_NUM_RE.match(tok):
            matched.append(tok)
            in_host = True

    for tok in path_tokens:
        if tok in strong_set or _HOST_GAMBLING_SUBSTR_RE.search(tok) or _HOST_SLOT_PATTERN_RE.search(tok) or _HOST_LUCKY_NUM_RE.match(tok):
            matched.append(tok)

    context_set = set(indicators.get("gambling_context_tokens", []))
    context_hits = [tok for tok in (host_tokens + path_tokens) if tok in context_set]
    unique_context = list(dict.fromkeys(context_hits))
    if len(unique_context) >= 2 and any(tok in _GAMBLING_CORE_CONTEXT for tok in unique_context):
        matched.extend(unique_context)
        if any(tok in _GAMBLING_CORE_CONTEXT for tok in host_tokens):
            in_host = True

    if tld in _GAMBLING_TLDS:
        matched.append(f".{tld}")
        in_host = True

    dedup_matched = list(dict.fromkeys(matched))
    is_editorial = bool(_EDITORIAL_PATH_RE.search(path_query) or (all_tokens & _ANTI_GAMBLING_CONTEXT))

    return {
        "is_gambling_judol": bool(dedup_matched),
        "gambling_keywords_detected": dedup_matched[:12],
        "gambling_threat_count": len(dedup_matched),
        "gambling_in_host": in_host,
        "gambling_editorial_context": is_editorial and not in_host,
    }


def extract_advanced_heuristics(url: str) -> dict[str, any]:
    """Computes cutting-edge explainable metrics: Entropy, Homograph, Indonesian Lexicon, Gambling Guardrail, and TLD Risk."""
    raw, parsed, hostname, _ = _parse_url(str(url))
    lowered = raw.casefold()
    indicators = _load_indicators()

    host_entropy = calculate_shannon_entropy(hostname)
    url_entropy = calculate_shannon_entropy(raw)
    is_dga_entropy = host_entropy > 3.85

    homograph = detect_homograph(hostname)

    # TLD & free disposable hosting suffix analysis
    labels = [part for part in hostname.split(".") if part]
    tld = labels[-1] if labels else ""
    is_suspicious_tld = tld in indicators["suspicious_tlds"]
    is_suspicious_hosting_suffix = any(
        hostname == s or hostname.endswith("." + s)
        for s in indicators.get("suspicious_hosting_suffixes", [])
    )

    # Indonesian threat lexicon & gambling/judol matches
    matched_id_keywords = [kw for kw in indicators["indonesian_keywords"] if kw in lowered]
    gambling_info = detect_gambling_threat(hostname, parsed.path or "", parsed.query or "", tld, indicators)
    typosquat_sim, is_official_brand, has_brand_abuse = compute_brand_fuzzy(hostname, lowered)

    return {
        "shannon_entropy_host": host_entropy,
        "shannon_entropy_url": url_entropy,
        "is_high_entropy_dga": is_dga_entropy,
        "homograph_analysis": homograph,
        "top_level_domain": tld,
        "is_suspicious_tld": is_suspicious_tld,
        "is_suspicious_hosting_suffix": is_suspicious_hosting_suffix,
        "indonesian_keywords_detected": matched_id_keywords,
        "indonesian_threat_count": len(matched_id_keywords),
        **gambling_info,
        "typosquat_similarity": typosquat_sim,
        "is_official_brand": bool(is_official_brand),
        "has_brand_abuse": bool(has_brand_abuse),
        "entropy_verdict": "High Randomness (DGA-like)" if is_dga_entropy else "Normal Linguistic Distribution"
    }


GLOBAL_SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "secure", "update", "signin",
    "banking", "password", "wallet", "confirm", "recover", "suspended",
    "webscr", "ebayisapi", "paypal", "credential"
]

OFFICIAL_BRANDS = {
    "google": ["google.com", "google.co.id", "gmail.com"],
    "bca": ["bca.co.id", "klikbca.com"],
    "bri": ["bri.co.id", "ib.bri.co.id"],
    "mandiri": ["bankmandiri.co.id", "livinbymandiri.id"],
    "bni": ["bni.co.id"],
    "dana": ["dana.id"],
    "gopay": ["gopay.co.id", "gojek.com"],
    "shopee": ["shopee.co.id", "shopeepay.co.id"],
    "tokopedia": ["tokopedia.com"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "detik": ["detik.com"],
    "kompas": ["kompas.com"],
}
_OFFICIAL_DOMAINS_FLAT = {d for ds in OFFICIAL_BRANDS.values() for d in ds}
_LEET_TABLE = str.maketrans("01345", "oieas")
_CONFUSABLES_SET = set("\u0430\u0441\u0435\u043e\u0440\u0455\u0445\u0456\u0458\u0443")


def strip_scheme(url: str) -> str:
    """Remove http:// or https:// prefix for scheme-agnostic TF-IDF scoring."""
    return re.sub(r"^https?://", "", str(url).strip(), flags=re.IGNORECASE)


def compute_brand_fuzzy(host: str, full_lower: str) -> tuple[float, int, int]:
    """Compute leetspeak-aware typosquatting similarity against official brand keywords."""
    if not host:
        return 0.0, 0, 0
    h = host[4:] if host.startswith("www.") else host
    is_official = int(any(h == d or h.endswith("." + d) for d in _OFFICIAL_DOMAINS_FLAT))
    if is_official:
        return 0.0, 1, 0

    host_tokens = [t for t in re.split(r"[.\-_]", h) if len(t) >= 3]
    best_sim = 0.0
    brand_abuse = 0
    for brand_key in OFFICIAL_BRANDS:
        if brand_key in full_lower:
            brand_abuse = 1
        blen = len(brand_key)
        for tok in host_tokens:
            if abs(len(tok) - blen) > 3:
                continue
            norm_tok = tok.translate(_LEET_TABLE)
            sim = max(
                SequenceMatcher(None, tok, brand_key).ratio(),
                SequenceMatcher(None, norm_tok, brand_key).ratio(),
            )
            if sim > best_sim:
                best_sim = sim
    return round(best_sim, 3), 0, brand_abuse


def extract_v2_tabular_features(url: str) -> dict[str, int | float]:
    """Extract the 26 deterministic v2 tabular & fuzzy features matching Colab v2 training."""
    raw = str(url).strip()
    lowered = raw.lower()
    try:
        parsed = urlsplit(raw if "://" in raw else f"//{raw}")
        host = (parsed.hostname or "").rstrip(".").lower()
        port = parsed.port
        path = parsed.path or ""
        query = parsed.query or ""
    except (ValueError, UnicodeError):
        host, port, path, query = "", None, "", ""

    parts = host.split(".")
    is_ip = 1 if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts) else 0
    subdomain_count = max(0, len([p for p in parts if p]) - 2)
    indicators = _load_indicators()
    susp_hits = sum(lowered.count(kw) for kw in GLOBAL_SUSPICIOUS_KEYWORDS)
    indo_hits = sum(lowered.count(kw) for kw in indicators["indonesian_keywords"])
    has_homograph = 1 if ("xn--" in host or any(c in _CONFUSABLES_SET for c in host)) else 0
    tld = parts[-1] if parts else ""
    is_suspicious_tld = 1 if tld in indicators["suspicious_tlds"] else 0
    is_official_tld = 1 if (host.endswith(".ac.id") or host.endswith(".go.id") or tld in {"edu", "gov"}) else 0
    is_shortener = 1 if any(host == s or host.endswith("." + s) for s in indicators["url_shorteners"]) else 0
    has_port = 1 if port is not None else 0
    host_entropy = calculate_shannon_entropy(host)
    path_entropy = calculate_shannon_entropy(path)
    typosquat_sim, is_official_brand, has_brand_abuse = compute_brand_fuzzy(host, lowered)

    return {
        "url_length": len(raw),
        "hostname_length": len(host),
        "path_length": len(path),
        "count_dot": raw.count("."),
        "count_hyphen": raw.count("-"),
        "count_at": raw.count("@"),
        "count_question": raw.count("?"),
        "count_equal": raw.count("="),
        "count_slash": raw.count("/"),
        "count_digits": sum(c.isdigit() for c in raw),
        "count_subdomains": subdomain_count,
        "has_https": 1 if lowered.startswith("https://") else 0,
        "has_ip": is_ip,
        "has_port": has_port,
        "shannon_entropy": host_entropy,
        "has_homograph": has_homograph,
        "is_suspicious_tld": is_suspicious_tld,
        "has_url_shortener": is_shortener,
        "suspicious_words": susp_hits,
        "indonesian_keywords": indo_hits,
        "query_length": len(query),
        "path_entropy": path_entropy,
        "is_official_tld": is_official_tld,
        "typosquat_similarity": typosquat_sim,
        "is_official_brand": is_official_brand,
        "has_brand_abuse": has_brand_abuse,
    }

def _extract_all_features(url: str) -> dict[str, int]:
    raw, parsed, hostname, port = _parse_url(str(url))
    lowered = raw.casefold()
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_ip = 1
    except ValueError:
        is_ip = 0
    labels = [part for part in hostname.split(".") if part]
    indicators = _load_indicators()
    keyword_count = sum(lowered.count(word) for word in indicators["suspicious_keywords"])
    shortener = int(any(hostname == domain or hostname.endswith("." + domain) for domain in indicators["url_shorteners"]))
    authority = parsed.netloc.rsplit("@", 1)[-1]
    redirect_remainder = raw[raw.find("://") + 3:] if "://" in raw else raw
    uses_https_val = int(parsed.scheme.casefold() == "https" or lowered.startswith("https://"))

    return {
        # Standard 21 features
        "url_length": len(raw),
        "hostname_length": len(hostname),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "fragment_length": len(parsed.fragment),
        "count_dots": raw.count("."),
        "count_hyphens": raw.count("-"),
        "count_underscores": raw.count("_"),
        "count_digits": sum(char.isdigit() for char in raw),
        "count_special_characters": sum(not char.isalnum() for char in raw),
        "count_at_symbols": raw.count("@"),
        "count_percent_symbols": raw.count("%"),
        "count_subdomains": max(0, len(labels) - 2),
        "has_ip_address": is_ip,
        "has_punycode": int("xn--" in hostname or detect_homograph(hostname)["is_homograph"]),
        "has_port": int(port is not None or (":" in authority and not authority.startswith("["))),
        "uses_https": uses_https_val,
        "has_suspicious_keyword": int(keyword_count > 0),
        "suspicious_keyword_count": keyword_count,
        "has_url_shortener": shortener,
        "has_double_slash_redirect_pattern": int("//" in redirect_remainder),

        # 11-feature model compatibility aliases
        "count_dot": raw.count("."),
        "count_hyphen": raw.count("-"),
        "count_at": raw.count("@"),
        "count_question": raw.count("?"),
        "count_equal": raw.count("="),
        "count_slash": raw.count("/"),
        "has_https": uses_https_val,
        "has_ip": is_ip,
        "suspicious_words": keyword_count,

        # 15-feature integrated ML model features
        "shannon_entropy": calculate_shannon_entropy(hostname),
        "has_homograph": int("xn--" in hostname or detect_homograph(hostname)["is_homograph"]),
        "is_suspicious_tld": int((hostname.split(".")[-1] if "." in hostname else "") in indicators["suspicious_tlds"]),
        "indonesian_keywords": sum(lowered.count(kw) for kw in indicators["indonesian_keywords"]),
    }

def extract_features(url: str, feature_names: list[str] | None = None) -> dict[str, int]:
    """Extract numeric features without resolving or fetching the URL."""
    all_features = _extract_all_features(url)
    target_names = feature_names if feature_names is not None else FEATURE_NAMES
    return {name: all_features.get(name, 0) for name in target_names}

def extract_feature_vector(url: str) -> list[int]:
    return list(extract_features(url).values())
