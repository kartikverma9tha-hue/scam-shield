"""checks/rules.py - Rule-based scam detection (Haider)
run_rule_checks(text, category) -> [{"flag":..., "risk":..., "explain":...}]
Pure Python (re module only). Case-insensitive. No duplicate flags.
"""
import re


def _has(text, patterns):
    return any(re.search(p, text, re.I) for p in patterns)


def run_rule_checks(text, category="internship"):
    text = text or ""
    low = text.lower()
    flags = []

    def add(flag, risk, explain):
        if not any(f["flag"] == flag for f in flags):
            flags.append({"flag": flag, "risk": risk, "explain": explain})

    if category == "internship":
        if _has(low, [r"registration fee", r"security deposit", r"training (fee|charges)",
                      r"processing fee", r"refundable", r"pay (rs\.?|₹|inr)", r"payment of"]):
            add("Payment demanded", 40,
                "Genuine companies never charge candidates for an internship. A demand for payment is one of the strongest indicators of a fake offer.")
        if _has(low, [r"@gmail\.com", r"@yahoo\.", r"@outlook\.", r"@hotmail\."]):
            add("Offer sent from a free email address (Gmail/Yahoo)", 25,
                "Legitimate companies communicate from their official domain, not from free email services.")
        if _has(low, [r"24 hours", r"limited seats", r"confirm immediately", r"last chance",
                      r"offer expires", r"today itself", r"hurry", r"valid for \d+ hours?"]):
            add("Artificial urgency", 15,
                "Scammers create time pressure so that victims act before they can verify the offer.")
        if ("whatsapp" in low or "telegram" in low) and not _has(low, [r"@[\w-]+\.(com|in|org)", r"www\."]):
            add("Contact only via WhatsApp/Telegram", 15,
                "No official email or website, with communication pushed to messaging apps, is a major warning sign.")
        if _has(low, [r"you are selected", r"congratulations.{0,60}selected"]) and "interview" not in low:
            add("Selection without any interview", 20,
                "No genuine company selects candidates without an interview or skill assessment.")
        if not re.search(r"\b[A-Z]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b", text):
            add("No company registration (CIN) number", 10,
                "Official offer letters from Indian companies include a CIN. Its absence is a reason for caution.")
        m = re.search(r"stipend[^0-9₹]{0,30}(?:rs\.?|₹|inr)?\s*([\d,]{4,})", low)
        if m and int(m.group(1).replace(",", "")) > 30000:
            add("Unrealistically high stipend", 15,
                "An unusually high stipend for an entry-level role is typically bait used to attract victims.")

    elif category == "bank":
        if _has(low, [r"(share|enter|tell|batao|bhejo).{0,25}(otp|pin|cvv)",
                      r"(otp|pin|cvv).{0,25}(share|enter|tell|batao|bhejo)"]):
            add("OTP/PIN/CVV requested", 45,
                "Banks never ask for OTP, PIN or CVV. Anyone requesting these credentials is attempting fraud.")
        if _has(low, [r"account (will be )?blocked", r"kyc (update|expired)", r"deactivate",
                      r"account band", r"khata band"]):
            add("Account-block / KYC threat", 30,
                "Threatening account closure to force a click is the most common pattern in bank fraud messages.")
        if _has(low, [r"collect request", r"enter pin to receive", r"pin daalo",
                      r"receive money.{0,30}pin", r"paise paane ke liye pin"]):
            add("UPI collect request / PIN-to-receive trap", 40,
                "You never need to enter a PIN to receive money. Entering a PIN authorises a payment from your account.")
        if _has(low, [r"bit\.ly", r"tinyurl", r"t\.co/", r"goo\.gl", r"rb\.gy", r"cutt\.ly"]):
            add("Shortened link", 25,
                "Shortened links hide the real destination. Banks do not send shortened links in official communication.")
        if _has(low, [r"immediately", r"today itself", r"within 24 hours", r"turant", r"abhi karo"]):
            add("Artificial urgency", 15,
                "Panic is the scammer's tool. Pause, and verify independently before acting.")

    elif category == "link":
        if _has(low, [r"bit\.ly", r"tinyurl", r"t\.co/", r"goo\.gl", r"rb\.gy", r"cutt\.ly"]):
            add("Shortened link", 30,
                "A shortened link conceals its destination. Do not open it.")
        if _has(low, [r"\.(xyz|top|click|online|site|buzz)\b"]):
            add("Suspicious domain extension (.xyz/.top type)", 25,
                "Legitimate banks and companies typically use .com or .in. These extensions are common on scam websites.")
        if _has(low, [r"inf0sys", r"infosys-careers", r"sbi-(kyc|update)", r"amazon-(offer|prize)",
                      r"(bank|kyc|offer|prize|reward)-?(verify|claim|update)"]):
            add("Look-alike brand name", 35,
                "The name resembles a well-known brand but the website is not the official one. Check every character carefully.")
        if re.search(r"https?://\d{1,3}(\.\d{1,3}){3}", low):
            add("Raw IP address instead of a domain name", 30,
                "Legitimate websites use domain names. A link containing only numbers is almost always fraudulent.")

    return flags
