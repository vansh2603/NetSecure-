
import re
import ipaddress
from urllib.parse import urlparse, unquote
from difflib import SequenceMatcher

TRUSTED_BRANDS = {
    "google": ["google.com", "google.co.in", "google.co.uk"],
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "microsoft": ["microsoft.com"],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
}

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure",
    "account", "password", "banking",
    "wallet", "confirm", "free-gift",
    "signin", "recover", "payment"
]

LEET_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "8": "b",
    "@": "a"
})


def normalize_label(value):
    value = value.lower().translate(LEET_MAP)
    return re.sub(r"[^a-z0-9]", "", value)


def add_finding(findings, dna, title, reason, points):
    findings.append(reason)

    dna.append({
        "indicator": title,
        "reason": reason,
        "points": points
    })


def is_trusted_domain(domain):
    for domains in TRUSTED_BRANDS.values():
        for trusted in domains:
            if domain == trusted or domain.endswith("." + trusted):
                return True

    return False


def detect_impersonation(domain):
    if is_trusted_domain(domain):
        return None

    labels = domain.split(".")[:-1]

    for brand in TRUSTED_BRANDS:
        for label in labels:
            tokens = re.split(r"[-_]", label)

            for token in tokens:
                normalized = normalize_label(token)

                if not normalized:
                    continue

                similarity = SequenceMatcher(
                    None,
                    normalized,
                    brand
                ).ratio()

                if normalized == brand or (
                    len(brand) >= 5 and similarity >= 0.80
                ):
                    return brand

    return None


def scan_website(url):
    findings = []
    dna = []
    score = 0

    if not isinstance(url, str) or not url.strip():
        return {
            "domain": "",
            "risk_score": 100,
            "status": "DANGEROUS",
            "findings": ["Invalid website URL"],
            "threat_dna": [],
            "message": "A valid website URL is required."
        }

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        domain = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        domain = ""

    if not domain:
        return {
            "domain": "",
            "risk_score": 100,
            "status": "DANGEROUS",
            "findings": ["Invalid website address"],
            "threat_dna": [],
            "message": "The website address could not be analysed."
        }

    # 1. IP address detection
    try:
        ipaddress.ip_address(domain)

        score += 30
        add_finding(
            findings, dna,
            "IP Address",
            "Website uses an IP address instead of a normal domain name.",
            30
        )

    except ValueError:
        pass

    # 2. HTTPS check
    if parsed.scheme != "https":
        score += 10
        add_finding(
            findings, dna,
            "Encryption",
            "Website does not use HTTPS encryption.",
            10
        )

    # 3. Hidden destination check
    if "@" in url:
        score += 30
        add_finding(
            findings, dna,
            "URL Obfuscation",
            "URL contains an @ symbol that can disguise its destination.",
            30
        )

    # 4. Domain impersonation
    impersonated_brand = detect_impersonation(domain)

    if impersonated_brand:
        score += 45
        add_finding(
            findings, dna,
            "Brand Impersonation",
            f"Domain resembles or imitates the trusted brand {impersonated_brand}.",
            45
        )

    # 5. Punycode detection
    if "xn--" in domain:
        score += 25
        add_finding(
            findings, dna,
            "Internationalized Domain",
            "Domain uses Punycode encoding, which can hide lookalike characters.",
            25
        )

    # 6. Excessive URL length
    if len(url) > 100:
        score += 8
        add_finding(
            findings, dna,
            "Long URL",
            "Website URL is unusually long.",
            8
        )

    # 7. Excessive subdomains
    if domain.count(".") >= 4:
        score += 10
        add_finding(
            findings, dna,
            "Subdomain Structure",
            "Domain contains an unusually high number of subdomains.",
            10
        )

    # 8. Suspicious words in URL
    decoded_url = unquote(url).lower()

    detected_keywords = [
        word for word in SUSPICIOUS_KEYWORDS
        if word in decoded_url
    ]

    if detected_keywords:
        points = min(len(detected_keywords) * 5, 15)
        score += points

        add_finding(
            findings, dna,
            "Suspicious Keywords",
            "Potentially suspicious words detected: "
            + ", ".join(detected_keywords),
            points
        )

    score = min(score, 100)

    if score >= 75:
        status = "DANGEROUS"
    elif score >= 50:
        status = "HIGH RISK"
    elif score >= 25:
        status = "MODERATE RISK"
    else:
        status = "LOW RISK"

    if not findings:
        message = (
            "No major suspicious URL indicators were detected. "
            "This does not guarantee that the website is safe."
        )
    else:
        message = (
            "Security indicators were detected. "
            "Review the findings before sharing personal information."
        )

    return {
        "domain": domain,
        "https": parsed.scheme == "https",
        "risk_score": score,
        "status": status,
        "findings": findings,
        "threat_dna": dna,
        "message": message
    }
