"""utils/reader.py - Kartik
read_pdf(file)  -> PDF se text (pdfplumber)
read_image(file)-> screenshot se text (Gemini vision)
Dono string lautate hain. Fail ho toh "" - app crash nahi hogi.
Streamlit ka uploaded file seedha chalega (uske paas .read()/.seek() hota hai).
"""
import io
import os


def read_pdf(file):
    try:
        import pdfplumber
        data = file.read() if hasattr(file, "read") else file
        if hasattr(file, "seek"):
            file.seek(0)
        pages = []
        with pdfplumber.open(io.BytesIO(data)) as pdf:
            for page in pdf.pages:
                pages.append(page.extract_text() or "")
        return "\n".join(pages).strip()
    except Exception:
        return ""


def read_image(file):
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except Exception:
        pass
    key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if not key:
        return ""
    try:
        from google import genai
        from PIL import Image
        data = file.read() if hasattr(file, "read") else file
        if hasattr(file, "seek"):
            file.seek(0)
        img = Image.open(io.BytesIO(data))
        client = genai.Client(api_key=key)
        resp = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=["Copy all the text visible in this screenshot "
                      "exactly as written. Return only the text, "
                      "no explanation.", img])
        return (resp.text or "").strip()
    except Exception:
        return ""
