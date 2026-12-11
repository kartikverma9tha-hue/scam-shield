"""Bina API key ke test: python test_kartik.py"""
from checks.domain import check_domain
from checks.ai_check import ai_analyze
from utils.reader import read_pdf

fake = """Congratulations! You are selected for Data Analyst Internship.
Stipend Rs 45,000/month. Confirm your seat at infosys-careers-apply.xyz
and pay Rs 1,999 registration fee today. Offer from hr.team@gmail.com"""

print("DOMAIN FLAGS:")
for f in check_domain(fake):
    print(" ", f)
print("AI FLAGS (key nahi hai toh [] aayega, yahi sahi hai):", ai_analyze(fake))
print("READ_PDF khaali file par:", repr(read_pdf(b"not a pdf")))
print("OK - kuch crash nahi hua")
