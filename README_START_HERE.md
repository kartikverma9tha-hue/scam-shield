# Scam Shield - bilkul shuruwat se (folder banane ki zaroorat nahi, sab ready hai)

Yeh poora project ready hai: website (app.py), Haider ke rules, Kartik ke
domain/AI/reader modules, Scam Radar, aur demo samples. Rakshit aaye toh
sirf design sundar kare, Haider rules me aur checks jode, Shruti samples/PPT
banaye - par demo flow ABHI se chalta hai.

## Chalana kaise hai (5 minute)
1. Zip kholo - andar `ScamShield` folder milega. Use Desktop par rakho.
2. Python check: Windows button dabao, `cmd` likho, Enter. Phir likho
   `python --version`. Error aaye toh python.org se install karo aur
   **"Add Python to PATH"** wala box tick karna mat bhoolna.
3. ScamShield folder kholo, khaali jagah par Shift + right-click ->
   "Open in Terminal" (ya PowerShell).
4. Yeh chalao (2-3 minute lagega):
   `pip install -r requirements.txt`
5. Phir yeh chalao:
   `streamlit run app.py`
   Browser me website khul jayegi. Upar wale demo sample button dabao,
   phir "Check Karo" - Trust Score aur red flags aa jayenge.

## API key? Zaroori NAHI hai
Bina key ke rules + domain check + Scam Radar poora chalta hai, demo rukega
nahi. Gemini key ho toh extra AI check aur screenshot reading jud jayegi:
aistudio.google.com se key banao, ScamShield folder me `.env` file banao,
andar ek line: `GEMINI_API_KEY=tumhari_key`
(.env.txt mat banana, aur .env GitHub par kabhi push mat karna.)

## Test (optional)
`python test_all.py` - fake par low score, genuine par high score,
Scam Radar alert - sab check ho jayega.

## Kaun kya aage badhayega
- Kartik (leader): integration, demo lead, .env + GitHub repo
- Rakshit: app.py ka design sundar karna
- Haider: checks/rules.py me aur red-flag rules jodna
- Shruti: samples/ me aur samples, PPT, testing
