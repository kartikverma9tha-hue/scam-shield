"""checks/ai_check.py - AI analysis (Kartik)
Analyses the message/offer letter with Gemini. If no API key is configured
or the API fails, returns an empty list - the app never crashes and the
rule/domain checks still produce a score.
Key in .env: GEMINI_API_KEY=...
"""
import json
import os
import re

PROMPT = """You are a scam-detection expert. Below is a message or offer letter
(it could be a fake internship offer, bank/UPI fraud, or a phishing link).
Report only the red flags that a rule-based system would miss, such as:
a too-good-to-be-true stipend or salary, a fake-sounding company name,
grammar or tone that does not match a genuine company, a mismatch between
the role and the stipend, emotional pressure, or requests for personal
details (Aadhaar, bank details, OTP).

Return ONLY a JSON list, nothing else. Each item:
{"flag": "short title", "risk": number between 5 and 35, "explain": "one clear sentence in professional English"}
If nothing looks suspicious, return only []. Maximum 4 flags.

MESSAGE:
---
{text}
---"""


def _get_key():
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except Exception:
        pass
    return os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")


def ai_analyze(text):
    if not text or not text.strip():
        return []
    key = _get_key()
    if not key:
        return []  # no key: skip quietly, the demo must not stop
    try:
        from google import genai
        client = genai.Client(api_key=key)
        resp = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=PROMPT.replace("{text}", text[:6000]))
        raw = (resp.text or "").strip()
        raw = re.sub(r"^```(?:json)?|```$", "", raw, flags=re.MULTILINE).strip()
        data = json.loads(raw)
        flags = []
        for item in data[:4]:
            flags.append({
                "flag": str(item.get("flag", "Suspicious pattern detected by AI analysis")),
                "risk": max(5, min(35, int(item.get("risk", 15)))),
                "explain": str(item.get("explain", "")),
            })
        return flags
    except Exception:
        return []  # API failure = empty list; other checks still produce a score
