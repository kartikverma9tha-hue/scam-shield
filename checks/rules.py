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
                      r"processing fee", r"refundable", r"pay (rs\.?|₹|inr)", r"payment of"]) and not _has(low, [r"no (registration |training |processing )?fee",
                      r"no fee (is|will be) charged", r"fee (is )?not charged", r"no payment (is )?required"]):
            add("Payment demanded", 40,
                "Genuine companies never charge candidates for an internship. A demand for payment is one of the strongest indicators of a fake offer.")
        if _has(low, [r"@gmail\.com", r"@yahoo\.", r"@outlook\.", r"@hotmail\."]):
            add("Offer sent from a free email address (Gmail/Yahoo)", 25,
                "Legitimate companies communicate from their official domain, not from free email services.")
        if _has(low, [r"24 hours", r"limited seats", r"confirm immediately", r"last chance",
                      r"offer expires", r"today itself", r"hurry", r"valid for \d+ hours?"]):
            add("Artificial urgency", 15,
                "Scammers create time pressure so that victims act before they can verify the offer.")
        if ("whatsapp" in low or "telegram" in low) and not _has(low, [r"@(?!gmail\.com|yahoo\.|outlook\.|hotmail\.)[\w-]+\.(com|in|org)", r"www\."]):
            add("Contact only via WhatsApp/Telegram", 15,
                "No official email or website, with communication pushed to messaging apps, is a major warning sign.")
        if _has(low, [r"you are selected", r"congratulations.{0,60}selected"]) and ("interview" not in low or _has(low, [r"no interview", r"without (any )?interview", r"interview (is )?not required"])):
            add("Selection without any interview", 20,
                "No genuine company selects candidates without an interview or skill assessment.")
        if not re.search(r"\b[A-Z]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b", text, re.I):
            add("No company registration (CIN) number", 10,
                "Official offer letters from Indian companies include a CIN. Its absence is a reason for caution.")
        m = re.search(r"stipend[^0-9₹]{0,30}(?:rs\.?|₹|inr)?\s*([\d,]{4,})", low)
        if m and int(m.group(1).replace(",", "")) > 30000:
            add("Unrealistically high stipend", 15,
                "An unusually high stipend for an entry-level role is typically bait used to attract victims.")

        if _has(low, [r"aadhaar", r"aadhar", r"pan card", r"bank (account )?details",
                      r"account number and ifsc", r"send your documents"]):
            add("Personal documents or bank details requested", 30,
                "Genuine companies do not ask for Aadhaar, PAN or bank details before a formal offer and joining process.")
        m2 = re.search(r"(stipend|salary|earn)[^0-9]{0,30}(?:rs\.?|inr)?\s*([\d,]{4,})", low)
        if ("work from home" in low or "remote" in low) and m2 and int(m2.group(2).replace(",", "")) >= 20000:
            add("High pay promised for work-from-home role", 20,
                "A very high stipend or salary for a work-from-home internship, with little or no selection process, is commonly used as bait in fake offers.")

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

        if _has(low, [r"lottery", r"you (have )?won", r"prize", r"lucky draw",
                      r"claim your (prize|reward|gift)", r"inaam"]):
            add("Lottery / prize bait", 35,
                "Unexpected lottery or prize messages are a classic fraud pattern. Legitimate organisations do not ask winners to pay or share credentials to claim a prize.")
        if _has(low, [r"verify your (bank )?account", r"account verification",
                      r"cashback.{0,40}(pin|otp)", r"(pin|otp).{0,40}cashback",
                      r"refund.{0,40}(pin|otp)"]):
            add("Account verification / cashback PIN trap", 35,
                "Banks never ask customers to verify an account or enter a PIN/OTP to receive cashback or a refund. Such requests are used to steal money.")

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

        if _has(low, [r"\b(sbi|hdfc|icici|axis|amazon|flipkart|paytm|phonepe|google|microsoft|infosys|tcs|wipro|netflix)-[a-z]"]):
            add("Brand name with extra words in the link", 35,
                "The link uses a famous brand name with extra words added, such as sbi-secure-login or amazon-offer-claim. Official websites do not use such names.")

    return flags
