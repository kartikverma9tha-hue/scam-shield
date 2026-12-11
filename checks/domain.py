"""checks/domain.py - Domain checks (Kartik)
Extracts website/email domains from text and checks domain age via WHOIS.
A domain younger than 6 months is a major red flag. WHOIS failures never crash the app.
"""
import re
from datetime import datetime, timezone

FREE_EMAIL = {"gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "rediffmail.com"}
SUSPICIOUS_TLDS = {".xyz", ".top", ".click", ".buzz", ".online", ".site", ".icu", ".work"}


def _extract_domains(text):
    text = text or ""
    found = set()
    # emails: hr@company.com
    for m in re.findall(r"[\w.+-]+@([\w-]+\.[\w.-]+)", text):
        found.add(m.lower().strip("."))
    # urls / bare domains: www.x.com, https://x-careers.xyz/apply
    for m in re.findall(r"(?:https?://|www\.)?([a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:\.[a-zA-Z]{2,})?)", text):
        d = m.lower()
        # avoid catching sentence fragments (e.g. "selected. You")
        if d.split(".")[-1] in {"com", "in", "org", "net", "co", "io", "xyz", "top", "click", "online", "site", "buzz", "info", "edu", "gov"}:
            found.add(d)
    return sorted(found)


def _domain_age_days(domain):
    """Domain age in days via WHOIS. Returns None on failure - the app never crashes."""
    try:
        import whois  # python-whois
        info = whois.whois(domain)
        created = info.creation_date
        if isinstance(created, list):
            created = created[0] if created else None
        if created is None:
            return None
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - created).days
    except Exception:
        return None


def check_domain(text):
    flags = []
    for domain in _extract_domains(text):
        if domain in FREE_EMAIL:
            continue  # free-email flag is handled in rules.py; avoid duplicates
        tld = "." + domain.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            flags.append({
                "flag": f"Suspicious domain extension: {domain}",
                "risk": 25,
                "explain": "Legitimate companies and banks typically use .com or .in. Extensions such as .xyz and .top are common on scam websites.",
            })
        age = _domain_age_days(domain)
        if age is not None and age < 180:
            flags.append({
                "flag": f"Very new website: {domain} (registered ~{max(age, 0)} days ago)",
                "risk": 35,
                "explain": "Scammers often register a fresh website days before launching a fraud. Genuine company websites are usually years old.",
            })
        elif age is not None and age < 365:
            flags.append({
                "flag": f"Website less than a year old: {domain} (~{age} days)",
                "risk": 15,
                "explain": "A new website is not automatically a scam, but verify independently through the official website before paying or sharing credentials.",
            })
    return flags
