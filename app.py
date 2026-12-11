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


st.set_page_config(page_title="Scam Shield", page_icon="🛡️", layout="centered")
st.markdown("""
<style>
.block-container {max-width: 880px; padding-top: 2rem;}
.hero {background: linear-gradient(135deg,#0f2027,#203a43,#2c5364);
  border-radius:18px; padding:34px 30px; text-align:center; margin-bottom:18px;
  box-shadow:0 10px 30px rgba(0,0,0,.35);}
.hero h1 {color:#fff; font-size:46px; margin:0; letter-spacing:.5px;}
.hero p {color:#cfe8f3; font-size:17px; margin:10px 0 0;}
.hero .team {color:#8fb8c9; font-size:13px; margin-top:14px; letter-spacing:1px;
  text-transform:uppercase;}
.score-card {border-radius:16px; padding:22px; text-align:center; margin:14px 0;}
.score-num {font-size:56px; font-weight:800; line-height:1;}
.score-label {font-size:15px; letter-spacing:2px; text-transform:uppercase; opacity:.85;}
.flag-card {background:rgba(255,75,75,.10); border-left:5px solid #ff4b4b;
  border-radius:10px; padding:13px 16px; margin:9px 0;}
.flag-card b {color:#ff8a8a;}
.step-card {background:rgba(80,200,120,.08); border-left:5px solid #3ecf6f;
  border-radius:10px; padding:11px 16px; margin:8px 0;}
div.stButton > button {border-radius:10px; font-weight:600;}
</style>
<div class="hero">
  <h1>🛡️ Scam Shield</h1>
  <p>Paste any suspicious message or offer — know within 10 seconds
     whether it is a scam or genuine.</p>
  <div class="team">Team &nbsp;·&nbsp; Kartik &nbsp;·&nbsp; Rakshit &nbsp;·&nbsp; Haider &nbsp;·&nbsp; Shruti</div>
</div>
""", unsafe_allow_html=True)

c1, c2, c3 = st.columns(3)
c1.metric("Checks in one scan", "4 layers")
c2.metric("Categories covered", "3")
c3.metric("Time to verdict", "~10 sec")
st.caption("Rule-based detection + website age check + AI analysis + Scam Radar community alerts.")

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
        # remove duplicate flags: exact titles + same-meaning groups
        GROUPS = {"urgency": ["urgency", "urgent", "pressure", "coercion", "deadline"],
                  "link": ["link", "url", "website", "domain"],
                  "fee": ["fee", "payment", "advance"],
                  "otp": ["otp", "pin", "cvv", "credential"]}
        def group_of(title):
            t = title.lower()
            for g, words in GROUPS.items():
                if any(w in t for w in words):
                    return g
            return t
        best = {}
        for f in flags:
            g = group_of(f["flag"])
            if g not in best or f["risk"] > best[g]["risk"]:
                best[g] = f
        flags = sorted(best.values(), key=lambda f: -f["risk"])

        risk = min(100, sum(f["risk"] for f in flags))
        trust = 100 - risk
        if trust >= 70:
            verdict, icon = "Likely Safe", "🟢"
        elif trust >= 40:
            verdict, icon = "Suspicious", "🟡"
        else:
            verdict, icon = "Likely a Scam", "🔴"

        st.session_state.result = (verdict, trust, flags, category)
        colour = "#3ecf6f" if trust >= 70 else "#ffb020" if trust >= 40 else "#ff4b4b"
        st.markdown(f"""
        <div class="score-card" style="background:{colour}1a;border:2px solid {colour};">
          <div style="font-size:30px;font-weight:700;">{icon} {verdict}</div>
          <div class="score-num" style="color:{colour};">{trust}<span style="font-size:24px;"> / 100</span></div>
          <div class="score-label">Trust Score</div>
        </div>""", unsafe_allow_html=True)
        st.progress(trust / 100)

        if flags:
            st.subheader("Red flags found:")
            for f in flags:
                st.markdown(f'<div class="flag-card"><b>{f["flag"]}</b> '
                            f'(risk {f["risk"]}) — {f["explain"]}</div>',
                            unsafe_allow_html=True)
        else:
            st.success("No red flags found.")

        st.subheader("What to do next:")
        for step in WHAT_TO_DO[category]:
            st.markdown(f'<div class="step-card">{step}</div>', unsafe_allow_html=True)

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


st.divider()
st.caption("Scam Shield — built at the 24-hour hackathon by Kartik, Rakshit, Haider and Shruti. "
           "If money has already been lost to fraud, call 1930 immediately.")
