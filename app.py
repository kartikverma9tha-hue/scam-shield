"""app.py - Scam Shield website
Run with:  streamlit run app.py
Works fully without an API key (rules + domain + radar).
With a Gemini key in .env, AI analysis and screenshot reading are enabled.
"""
import io
import os

import streamlit as st

from checks.rules import run_rule_checks
from checks.domain import check_domain
from radar.radar import check_radar, report_scam

try:
    from checks.ai_check import ai_analyze
except Exception:
    def ai_analyze(text):
        return []

try:
    from utils.reader import read_pdf, read_image
except Exception:
    def read_pdf(file):
        return ""

    def read_image(file):
        return ""

CATEGORIES = {
    "Internship / Job Offer": "internship",
    "Bank / UPI Message": "bank",
    "Suspicious Link": "link",
}

WHAT_TO_DO = {
    "internship": [
        "Do not send any payment. An internship that demands a fee is almost always fake.",
        "Verify the HR email yourself through the company's official website - never through links in the message.",
        "Report the email/number using 'Report as Scam' below so that others are protected.",
    ],
    "bank": [
        "Do not click the link, and never share your OTP or PIN with anyone.",
        "Call your bank yourself on its official number (printed on the back of your card).",
        "If money has already been lost, call 1930 immediately - the first hour (the golden hour) matters most.",
    ],
    "link": [
        "Do not open the link. If you need the website, type its name into the browser yourself.",
        "If you already clicked and entered a password, change that password immediately and inform your bank.",
        "Report the link using 'Report as Scam' below.",
    ],
}

SAMPLES = {
    "Fake internship (demo)": ("internship",
        "Congratulations! You are selected for the Data Analyst Internship at BrightFuture Tech. "
        "Stipend Rs 45,000/month, work from home. To confirm your seat, pay Rs 1,999 registration fee "
        "today itself. Offer valid for 24 hours only. Limited seats! Contact on WhatsApp only. "
        "Apply at brightfuture-careers-apply.xyz - HR: brightfuture.hr@gmail.com"),
    "Genuine internship (demo)": ("internship",
        "Dear candidate, after your two interview rounds, we are pleased to offer you the Software "
        "Intern position at Nexora Labs Pvt Ltd (CIN: U72900KA2020PTC123456). Stipend: Rs 10,000/month. "
        "No fee is charged at any stage. Joining date: 5 January. HR: careers@nexoralabs.com, "
        "website: www.nexoralabs.com, Office: Bengaluru."),
    "Fake bank SMS (demo)": ("bank",
        "Dear customer, your account will be blocked today. KYC expired. Update immediately at "
        "bit.ly/sbi-kyc-update and enter your OTP to verify. - Bank Alert"),
    "UPI fraud (demo)": ("bank",
        "You have received a collect request of Rs 5,000. Enter PIN to receive money in your account. "
        "This offer expires soon, act immediately!"),
}


def summary_text(verdict, trust, flags):
    if not flags:
        return (f"Trust Score: {trust} out of 100. No major red flags were found. "
                "Even so, verify independently through the official website or number before "
                "sending money or sharing an OTP.")
    lines = [f"Trust Score: {trust} out of 100. Verdict: {verdict}. Reasons:"]
    for f in flags:
        lines.append(f"- {f['flag']}: {f['explain']}")
    return "\n".join(lines)


st.set_page_config(page_title="Scam Shield", page_icon="🛡️")
st.title("🛡️ Scam Shield")
st.write("Paste any suspicious message or offer — **know within 10 seconds whether it is a scam or genuine.**")

if "text" not in st.session_state:
    st.session_state.text = ""
if "category" not in st.session_state:
    st.session_state.category = "Internship / Job Offer"

st.caption("Try a ready-made demo sample (one click fills the form):")
cols = st.columns(len(SAMPLES))
for col, (name, (cat, sample_text)) in zip(cols, SAMPLES.items()):
    if col.button(name):
        st.session_state.text = sample_text
        st.session_state.category = [k for k, v in CATEGORIES.items() if v == cat][0]

category_label = st.selectbox("What would you like to check?", list(CATEGORIES),
                              index=list(CATEGORIES).index(st.session_state.category))
category = CATEGORIES[category_label]

uploaded = st.file_uploader("Offer letter PDF or screenshot (optional)", type=["pdf", "png", "jpg", "jpeg"])
if uploaded is not None:
    extracted = read_pdf(uploaded) if uploaded.name.lower().endswith(".pdf") else read_image(uploaded)
    if extracted:
        st.session_state.text = extracted
        st.success("Text extracted from the file and loaded below.")
    else:
        st.warning("Could not extract text from the file (screenshot reading needs a Gemini key). Please copy-paste the text instead.")

text = st.text_area("Paste the message / offer letter here", value=st.session_state.text, height=180)
st.session_state.text = text

if st.button("🔍 Check Now", type="primary"):
    if not text.strip():
        st.warning("Please paste a message first, or use one of the demo samples above.")
    else:
        with st.spinner("Analysing..."):
            flags = []
            flags += check_radar(text)
            flags += run_rule_checks(text, category)
            flags += check_domain(text)
            flags += ai_analyze(text)
        # remove duplicate flags
        seen, unique = set(), []
        for f in flags:
            if f["flag"] not in seen:
                seen.add(f["flag"])
                unique.append(f)
        flags = sorted(unique, key=lambda f: -f["risk"])

        risk = min(100, sum(f["risk"] for f in flags))
        trust = 100 - risk
        if trust >= 70:
            verdict, icon = "Likely Safe", "🟢"
        elif trust >= 40:
            verdict, icon = "Suspicious", "🟡"
        else:
            verdict, icon = "Likely a Scam", "🔴"

        st.session_state.result = (verdict, trust, flags, category)
        st.header(f"{icon} {verdict}")
        st.metric("Trust Score", f"{trust} / 100")
        st.progress(trust / 100)

        if flags:
            st.subheader("Red flags found:")
            for f in flags:
                st.error(f"**{f['flag']}** (risk {f['risk']}) — {f['explain']}")
        else:
            st.success("No red flags found.")

        st.subheader("What to do next:")
        for step in WHAT_TO_DO[category]:
            st.write(f"- {step}")

        summary = summary_text(verdict, trust, flags)
        st.subheader("Summary:")
        st.write(summary)
        st.session_state.summary = summary

if st.session_state.get("summary"):
    if st.button("🔊 Listen to summary"):
        try:
            from gtts import gTTS
            buf = io.BytesIO()
            gTTS(st.session_state.summary, lang="en").write_to_fp(buf)
            st.audio(buf.getvalue(), format="audio/mp3")
        except Exception:
            st.warning("Voice playback needs an internet connection. You can read the summary above instead.")

if st.session_state.get("result") and st.button("🚨 Report as Scam (Scam Radar)"):
    n = report_scam(st.session_state.text, note=st.session_state.result[0])
    if n:
        st.success(f"Reported successfully ({n} identifier(s) recorded). Checking the same details again will now trigger a Scam Radar alert.")
    else:
        st.warning("No email, website or phone number was found in this text to report.")
