import os
import json
import ipaddress
import re
from urllib.parse import urlsplit
from flask import Flask, request, jsonify
from flask_cors import CORS
from openai import OpenAI  # Groq uses the same SDK, just a different base_url
from dotenv import load_dotenv

# override=True: the .env file wins over an old GROQ_API_KEY saved in Windows/your terminal
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"), override=True)

app = Flask(__name__)
CORS(app)  # allows the frontend (different origin) to call this server

# Groq is OpenAI-API-compatible, so we just point the OpenAI SDK at Groq's URL
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip()
if not GROQ_API_KEY.startswith("gsk_"):
    raise SystemExit("GROQ_API_KEY is missing or wrong. Put GROQ_API_KEY=gsk_... in a .env file next to app.py")

client = OpenAI(
    api_key=GROQ_API_KEY,
    base_url="https://api.groq.com/openai/v1",
)

# If this model errors out (models change over time), check
# https://console.groq.com/docs/models for the current list and swap it in.
CHAT_MODEL ="openai/gpt-oss-120b"
WHISPER_MODEL = "whisper-large-v3-turbo"
SHORTENER_DOMAINS = {
    "bit.ly",
    "buff.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "rebrand.ly",
    "rb.gy",
    "t.co",
    "tiny.cc",
    "tinyurl.com",
}
SUSPICIOUS_URL_TERMS = re.compile(
    r"login|signin|verify|account|password|credential|wallet|payment|invoice|recover|security|unlock",
    re.IGNORECASE,
)


def inspect_url_structure(url):
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The URL is malformed.") from exc

    if parsed.scheme.lower() not in ("http", "https") or not hostname:
        raise ValueError("Enter a complete HTTP or HTTPS URL.")

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise ValueError("The URL contains an invalid domain name.") from exc

    score = 0
    indicators = []

    def add_indicator(points, reason):
        nonlocal score
        score += points
        indicators.append(reason)

    if parsed.username is not None:
        add_indicator(35, "The URL contains user information before the hostname.")

    try:
        ipaddress.ip_address(ascii_hostname)
        add_indicator(30, "The URL uses an IP address instead of a domain name.")
    except ValueError:
        pass

    if any(label.startswith("xn--") for label in ascii_hostname.split(".")):
        add_indicator(35, "The domain contains an encoded internationalized-name label.")

    if any(
        ascii_hostname == domain or ascii_hostname.endswith("." + domain)
        for domain in SHORTENER_DOMAINS
    ):
        add_indicator(30, "The URL uses a known link-shortening domain.")

    if len(ascii_hostname.split(".")) >= 5:
        add_indicator(10, "The hostname has an unusually large number of subdomains.")

    if port is not None and port not in (80, 443):
        add_indicator(10, "The URL uses a non-standard web port.")

    if parsed.scheme.lower() == "http":
        add_indicator(5, "The URL uses HTTP rather than encrypted HTTPS.")

    if SUSPICIOUS_URL_TERMS.search(parsed.path + "?" + parsed.query):
        add_indicator(10, "The path or query contains account, payment, or credential-related wording.")

    return min(score, 100), indicators


# ---------------------------------------------------------
# Helper: ask the LLM to analyze text and return risk JSON
# ---------------------------------------------------------
def analyze_for_scam(content, content_type):
    """
    content_type: 'url' or 'call_transcript'
    Returns dict: { risk_score: int, reasons: [str, ...] }
    """
    if content_type == "url":
        system_prompt = (
            "You are a cybersecurity assistant that detects phishing links. "
            "Analyze only the URL text and any supplied structural indicators for phishing "
            "signals such as deceptive hostnames, encoded domains, URL shorteners, or suspicious "
            "paths. You cannot visit the site or check its live reputation, DNS, page contents, "
            "or certificate; do not claim that you did. Do not infer safety from a normal-looking URL. "
            "Respond ONLY with valid JSON in this exact format, no other text: "
            '{"risk_score": <integer 0-100>, "reasons": ["reason 1", "reason 2", "reason 3"]}'
        )
        user_prompt = f"Analyze this URL: {content}"
    else:
        system_prompt = (
            "You are a cybersecurity assistant that detects phone/voice scam calls. "
            "Analyze the given call transcript for scam indicators such as: urgency or "
            "threats, requests for OTP/PIN/passwords, impersonation of a bank/police/government "
            "official, requests for money or gift cards, refusal to let the person hang up and verify, "
            "or other classic social-engineering patterns. "
            "Respond ONLY with valid JSON in this exact format, no other text: "
            '{"risk_score": <integer 0-100>, "reasons": ["reason 1", "reason 2", "reason 3"]}'
        )
        user_prompt = f"Analyze this call transcript:\n\n{content}"

    response = client.chat.completions.create(
        model=CHAT_MODEL,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        temperature=0.2,
    )

    raw = response.choices[0].message.content.strip()

    # Strip markdown code fences in case the model adds them anyway
    raw = raw.replace("```json", "").replace("```", "").strip()

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        # Fallback so the app never crashes even if the model misbehaves
        parsed = {
            "risk_score": 50,
            "reasons": ["Could not fully parse analysis. Please review manually."],
        }

    return parsed


# ---------------------------------------------------------
# Route: check a URL for phishing
# ---------------------------------------------------------
@app.route("/check-link", methods=["POST"])
def check_link():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "No URL provided"}), 400

    try:
        structural_score, indicators = inspect_url_structure(url)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    analysis_input = url
    if indicators:
        analysis_input += "\n\nURL structure indicators:\n- " + "\n- ".join(indicators)

    try:
        result = analyze_for_scam(analysis_input, "url")
        model_score = result.get("risk_score")
        reasons = result.get("reasons")
        if (
            isinstance(model_score, bool)
            or not isinstance(model_score, int)
            or not 0 <= model_score <= 100
            or not isinstance(reasons, list)
            or not all(isinstance(reason, str) for reason in reasons)
        ):
            return jsonify({"error": "The link analysis returned an invalid result. Please try again."}), 502

        result["risk_score"] = max(model_score, structural_score)
        result["reasons"] = list(dict.fromkeys(reasons + indicators))
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------
# Route: check an uploaded audio clip for voice scam patterns
# ---------------------------------------------------------
@app.route("/check-voice", methods=["POST"])
def check_voice():
    if "audio" not in request.files:
        return jsonify({"error": "No audio file provided"}), 400

    audio_file = request.files["audio"]

    # Save temporarily so it can be sent to Groq's transcription API
    file_ext = os.path.splitext(audio_file.filename)[1] or ".mp3"
    temp_path = f"temp_audio_upload{file_ext}"
    audio_file.save(temp_path)

    try:
        # Step 1: transcribe the audio
        with open(temp_path, "rb") as f:
            transcript_response = client.audio.transcriptions.create(
                model=WHISPER_MODEL,
                file=f,
            )
        transcript = transcript_response.text

        # Step 2: analyze the transcript for scam patterns
        result = analyze_for_scam(transcript, "call_transcript")
        result["transcript"] = transcript

        return jsonify(result)

    except Exception as e:
        return jsonify({"error": str(e)}), 500

    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


# ---------------------------------------------------------
if __name__ == "__main__":
    app.run(debug=True, port=5000)