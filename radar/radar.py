"""radar/radar.py - Scam Radar (Kartik)
Reported emails / websites / phone numbers are stored in SQLite.
If the same identifier appears again, a high-risk alert flag is raised.
"""
import os
import re
import sqlite3

DB = os.path.join(os.path.dirname(__file__), "radar.db")


def _conn():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS reports "
                 "(identifier TEXT PRIMARY KEY, note TEXT, times INTEGER DEFAULT 1)")
    return conn


def extract_identifiers(text):
    text = (text or "").lower()
    ids = set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", text))          # emails
    ids |= set(re.findall(r"(?:https?://|www\.)?([a-z0-9-]+\.(?:com|in|org|net|xyz|top|click|online|site|buzz|io|co))", text))
    ids |= set(re.findall(r"\b[6-9]\d{9}\b", text))                    # Indian mobile numbers
    return sorted(i.strip(".") for i in ids if i)


def check_radar(text):
    """Returns alert flags for identifiers that have been reported before, else []."""
    flags = []
    try:
        conn = _conn()
        for ident in extract_identifiers(text):
            row = conn.execute("SELECT times FROM reports WHERE identifier=?", (ident,)).fetchone()
            if row:
                flags.append({
                    "flag": f"Scam Radar alert: '{ident}' has been reported before ({row[0]} time(s))",
                    "risk": 50,
                    "explain": "This email, website or number has previously been reported as a scam. Do not trust it.",
                })
        conn.close()
    except Exception:
        return []
    return flags


def report_scam(text, note=""):
    """Reports the identifiers found in the text. Returns how many were recorded."""
    ids = extract_identifiers(text)
    try:
        conn = _conn()
        for ident in ids:
            conn.execute(
                "INSERT INTO reports(identifier, note, times) VALUES(?,?,1) "
                "ON CONFLICT(identifier) DO UPDATE SET times=times+1", (ident, note))
        conn.commit()
        conn.close()
    except Exception:
        return 0
    return len(ids)
