"""Poora test bina API key ke: python test_all.py"""
import os
from checks.rules import run_rule_checks
from checks.domain import check_domain
from radar.radar import check_radar, report_scam, DB

if os.path.exists(DB):
    os.remove(DB)

def show(name, text, cat):
    flags = run_rule_checks(text, cat) + check_domain(text)
    risk = min(100, sum(f["risk"] for f in flags))
    print(f"\n{name}: Trust Score {100-risk}/100, {len(flags)} flags")
    for f in flags:
        print(f"  [{f['risk']}] {f['flag']}")
    return 100 - risk

fake = open("samples/1_fake_internship.txt").read()
genuine = open("samples/2_genuine_internship.txt").read()
bank = open("samples/3_fake_bank_sms.txt").read()
upi = open("samples/4_upi_fraud.txt").read()

assert show("FAKE INTERNSHIP", fake, "internship") < 40, "fake ko low score milna chahiye"
assert show("GENUINE INTERNSHIP", genuine, "internship") >= 70, "genuine ko high score milna chahiye"
assert show("FAKE BANK SMS", bank, "bank") < 40
assert show("UPI FRAUD", upi, "bank") < 40

print("\nScam Radar test: pehle report, phir dobara check")
print("  report hue identifiers:", report_scam(fake))
radar_flags = check_radar(fake)
print("  dobara check par flags:", len(radar_flags))
assert radar_flags, "reported cheez dobara aane par alert aana chahiye"
os.remove(DB)
print("\nSAB TEST PASS - project chalne ke liye ready hai")
