"""app.py - Scam Shield website
Run with:  streamlit run app.py
Works fully without an API key (rules + domain + radar).
With a Gemini key in .env, AI analysis and screenshot reading are enabled.
"""
import html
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


st.set_page_config(page_title="Scam Shield", page_icon="🛡️",
                   layout="centered", initial_sidebar_state="collapsed")

# Presentation only: responsive sizing so the page also reads well on mobile.
st.markdown(
    """
    <style>
    .block-container {padding-top: 2rem; padding-left: 1rem; padding-right: 1rem;}
    .ss-title {text-align: center; font-size: clamp(34px, 9vw, 52px);
               font-weight: 800; line-height: 1.1; margin-bottom: 4px;}
    .ss-tagline {text-align: center; font-size: clamp(15px, 4vw, 18px);
                 color: gray; margin-bottom: 2px;}
    .ss-team {text-align: center; font-size: 14px; color: gray; margin-bottom: 8px;}
    .ss-score {text-align: center; border-radius: 16px; padding: 18px 10px;
               margin: 10px 0 16px 0; border: 2px solid;}
    .ss-score .num {font-size: clamp(44px, 14vw, 68px); font-weight: 800; line-height: 1;}
    .ss-score .label {font-size: clamp(18px, 5vw, 24px); font-weight: 700;}
    .ss-flag {background: rgba(220, 53, 69, 0.08); border-left: 4px solid #dc3545;
              border-radius: 8px; padding: 10px 14px; margin-bottom: 10px;
              overflow-wrap: break-word;}
    .ss-flag .why {font-size: 13px; color: gray; margin-top: 2px;}
    div[data-testid="stButton"] button {width: 100%; min-height: 48px;
                                        white-space: normal; height: auto;}
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown('<div class="ss-title">🛡️ Scam Shield</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="ss-tagline">Paste any suspicious message or offer — know within '
    '10 seconds whether it is a scam or genuine.</div>',
    unsafe_allow_html=True,
)
st.markdown(
    '<div class="ss-team">Team: Kartik &nbsp;•&nbsp; Rakshit &nbsp;•&nbsp; '
    'Haider &nbsp;•&nbsp; Shruti</div>',
    unsafe_allow_html=True,
)
st.divider()

if "text" not in st.session_state:
    st.session_state.text = ""
if "category" not in st.session_state:
    st.session_state.category = "Internship / Job Offer"

st.caption("Try a ready-made demo sample (one click fills the form):")
# Two buttons per row so the labels stay readable on a mobile screen.
sample_items = list(SAMPLES.items())
for row_start in range(0, len(sample_items), 2):
    cols = st.columns(2)
    for col, (name, (cat, sample_text)) in zip(cols, sample_items[row_start:row_start + 2]):
        if col.button(name, use_container_width=True):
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

if st.button("🔍 Check Now", type="primary", use_container_width=True):
    if not text.strip():
        st.warning("Please paste a message first, or use one of the demo samples above.")
    else:
        with st.spinner("Analysing..."):
            flags = []
            flags += check_radar(text)
            flags += run_rule_checks(text, category)
            flags += check_domain(text)
            flags += ai_analyze(text)
         # remove duplicate flags (same issue from rules + AI = keep highest risk)
        GROUPS = {
            "urgency": ["urgent", "urgency", "pressure", "coercion", "fear", "hurry", "deadline"],
            "fee": ["fee", "payment", "deposit", "advance"],
            "link": ["link", "url", "website", "domain"],
            "sender": ["gmail", "sender", "unofficial"],
            "stipend": ["stipend", "salary", "unrealistic"],
            "credential": ["otp", "pin", "password", "cvv", "credentials"],
        }
        best = {}
        for f in flags:
            title = f["flag"].lower()
            key = next((g for g, w in GROUPS.items() if any(x in title for x in w)), title)
            if key not in best or f["risk"] > best[key]["risk"]:
                best[key] = f
        flags = sorted(best.values(), key=lambda f: -f["risk"])

        risk = min(100, sum(f["risk"] for f in flags))
        trust = 100 - risk
        if trust >= 70:
            verdict, icon = "Likely Safe", "🟢"
            score_color, score_bg = "#198754", "rgba(25, 135, 84, 0.10)"
        elif trust >= 40:
            verdict, icon = "Suspicious", "🟡"
            score_color, score_bg = "#b58900", "rgba(255, 193, 7, 0.14)"
        else:
            verdict, icon = "Likely a Scam", "🔴"
            score_color, score_bg = "#dc3545", "rgba(220, 53, 69, 0.10)"

        st.session_state.result = (verdict, trust, flags, category)
        st.markdown(
            f'<div class="ss-score" style="color: {score_color}; '
            f'background: {score_bg}; border-color: {score_color};">'
            f'<div class="label">{icon} {html.escape(verdict)}</div>'
            f'<div class="num">{trust}<span style="font-size: 0.45em;"> / 100</span></div>'
            f'<div>Trust Score</div></div>',
            unsafe_allow_html=True,
        )
        st.progress(trust / 100)

        if flags:
            st.subheader("🚩 Red flags found:")
            for f in flags:
                st.markdown(
                    f'<div class="ss-flag"><b>🚩 {html.escape(str(f["flag"]))}</b> '
                    f'<span style="color: gray;">(risk {f["risk"]})</span>'
                    f'<div class="why">{html.escape(str(f["explain"]))}</div></div>',
                    unsafe_allow_html=True,
                )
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
    if st.button("🔊 Listen to summary", use_container_width=True):
        try:
            from gtts import gTTS
            buf = io.BytesIO()
            gTTS(st.session_state.summary, lang="en").write_to_fp(buf)
            st.audio(buf.getvalue(), format="audio/mp3")
        except Exception:
            st.warning("Voice playback needs an internet connection. You can read the summary above instead.")

if st.session_state.get("result") and st.button("🚨 Report as Scam (Scam Radar)", use_container_width=True):
    n = report_scam(st.session_state.text, note=st.session_state.result[0])
    if n:
        st.success(f"Reported successfully ({n} identifier(s) recorded). Checking the same details again will now trigger a Scam Radar alert.")
    else:
        st.warning("No email, website or phone number was found in this text to report.")
