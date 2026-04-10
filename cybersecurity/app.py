from flask import Flask, request, jsonify, send_file
import base64
import json
import os
from pathlib import Path
import re
from urllib import error as urllib_error
from urllib import request as urllib_request
from urllib.parse import urlsplit, urlunsplit

try:
    from flask_cors import CORS
except ImportError:
    def CORS(app, *args, **kwargs):
        return app

def load_env_file():
    env_path = Path(__file__).with_name(".env")

    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_env_file()

app = Flask(__name__)
CORS(app)

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
APP_DIR = Path(__file__).resolve().parent
PROJECT_DIR = APP_DIR.parent
LOGIN_PAGE = APP_DIR / "indesHii.html"
SCANNER_PAGE = PROJECT_DIR / "index.html"


def get_env_int(name, default):
    try:
        return int(str(os.getenv(name, default)).strip())
    except (TypeError, ValueError):
        return default


SERVER_HOST = os.getenv("HOST", "127.0.0.1").strip() or "127.0.0.1"
SERVER_PORT = get_env_int("PORT", 5000)

# suspicious keywords with weighted risk values
SUSPICIOUS_KEYWORDS = {
    "login": 2,
    "verify": 3,
    "bank": 3,
    "update": 2,
    "secure": 2,
    "free": 4,
    "win": 5,
    "bonus": 4
}
SHORTENER_DOMAINS = ("bit.ly", "tinyurl", "t.co", "goo.gl", "cutt.ly")
IP_URL_PATTERN = re.compile(r"http[s]?://\d+\.\d+\.\d+\.\d+", re.IGNORECASE)
URL_SCHEME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
SUSPICIOUS_THRESHOLD = 3
MALICIOUS_THRESHOLD = 7
VT_PLACEHOLDER_VALUES = {
    "",
    "YOUR_ACTUAL_KEY_HERE",
    "YOUR_API_KEY_HERE",
    "PASTE_YOUR_API_KEY_HERE",
    "PASTE_API_KEY_HERE",
    "ENTER_YOUR_API_KEY_HERE",
    "REPLACE_WITH_YOUR_API_KEY"
}
VT_RUNTIME_STATE = {
    "disabled_reason": None
}


def classify_score(score):
    if score >= MALICIOUS_THRESHOLD:
        return "Malicious"

    if score >= SUSPICIOUS_THRESHOLD:
        return "Suspicious"

    return "Safe"


def higher_risk_result(current_result, minimum_result):
    severity = {
        "Safe": 0,
        "Suspicious": 1,
        "Malicious": 2
    }

    if severity[current_result] >= severity[minimum_result]:
        return current_result

    return minimum_result


def normalize_scan_url(raw_url):
    candidate = str(raw_url or "").strip()

    if not candidate:
        raise ValueError("No URL provided.")

    if any(char.isspace() for char in candidate):
        raise ValueError("URL cannot contain spaces.")

    if not URL_SCHEME_PATTERN.match(candidate):
        candidate = f"https://{candidate}"

    parsed = urlsplit(candidate)

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http and https URLs are supported.")

    if not parsed.netloc or not parsed.hostname:
        raise ValueError("Enter a complete URL like https://example.com.")

    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))


def has_usable_vt_key(api_key):
    normalized = str(api_key or "").strip()
    upper = normalized.upper()

    if upper in VT_PLACEHOLDER_VALUES:
        return False

    if upper.startswith(("PASTE_", "ENTER_", "REPLACE_")):
        return False

    if upper.startswith("YOUR_") and upper.endswith("_HERE"):
        return False

    return True


def keyword_score(url):
    score = 0
    normalized_url = url.lower()

    for word, weight in SUSPICIOUS_KEYWORDS.items():
        if word in normalized_url:
            score += weight

    return score


class RedirectTrackingHandler(urllib_request.HTTPRedirectHandler):
    def __init__(self):
        super().__init__()
        self.hops = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops.append({
            "status_code": int(code),
            "url": req.full_url,
            "target_url": newurl
        })
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def inspect_redirects(url):
    tracker = RedirectTrackingHandler()
    opener = urllib_request.build_opener(tracker)
    request_obj = urllib_request.Request(
        url,
        headers={"User-Agent": "CodeNova-Scanner/1.0"}
    )

    try:
        with opener.open(request_obj, timeout=5) as response:
            final_url = response.geturl()
    except urllib_error.HTTPError as exc:
        final_url = exc.geturl() or url
    except (urllib_error.URLError, OSError, ValueError):
        return {
            "final_url": url,
            "redirect_chain": [url],
            "redirect_history": []
        }

    chain = [url]

    for hop in tracker.hops:
        if chain[-1] != hop["target_url"]:
            chain.append(hop["target_url"])

    if chain[-1] != final_url:
        chain.append(final_url)

    return {
        "final_url": final_url,
        "redirect_chain": chain,
        "redirect_history": tracker.hops
    }


def detect_redirect(url):
    redirect_info = inspect_redirects(url)
    return (
        redirect_info["final_url"],
        redirect_info["redirect_chain"],
        redirect_info["redirect_history"]
    )


def get_redirect_chain(url):
    _, redirect_chain, _ = detect_redirect(url)
    return redirect_chain


def apply_redirect_signal(url, reasons, score, redirect_chain):
    if len(redirect_chain) <= 1:
        return classify_score(score), reasons, score

    redirect_count = len(redirect_chain) - 1
    final_url = redirect_chain[-1]
    redirect_score = 1 if redirect_count == 1 else 2

    reasons.append(f"URL redirects {redirect_count} time(s) before landing (+{redirect_score})")

    if final_url.lower() != url.lower():
        reasons.append("Final destination differs from the submitted URL")

    score += redirect_score
    return classify_score(score), reasons, score


def analyze_url(url):
    reasons = []
    score = 0
    normalized_url = url.lower()

    # 1. Length check
    if len(url) > 75:
        reasons.append("URL is too long")
        score += 1

    # 2. Suspicious keywords
    keyword_total = keyword_score(url)

    for word, weight in SUSPICIOUS_KEYWORDS.items():
        if word in normalized_url:
            reasons.append(f"Contains suspicious keyword: {word} (+{weight})")

    score += keyword_total

    # 3. IP address check
    if IP_URL_PATTERN.match(url):
        reasons.append("Uses IP address instead of domain")
        score += 2

    # 4. Shortened URL
    if any(shortener in normalized_url for shortener in SHORTENER_DOMAINS):
        reasons.append("Shortened URL detected")
        score += 2

    return classify_score(score), reasons, score


def check_virustotal(url):
    if not has_usable_vt_key(VT_API_KEY):
        return {
            "enabled": False,
            "found": False,
            "summary": "VirusTotal API key is not configured. Add a real VT_API_KEY in cybersecurity/.env."
        }

    if VT_RUNTIME_STATE["disabled_reason"]:
        return {
            "enabled": False,
            "found": False,
            "summary": VT_RUNTIME_STATE["disabled_reason"]
        }

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    request_headers = {
        "accept": "application/json",
        "x-apikey": VT_API_KEY
    }
    request_obj = urllib_request.Request(vt_url, headers=request_headers)

    try:
        with urllib_request.urlopen(request_obj, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib_error.HTTPError as exc:
        if exc.code == 404:
            return {
                "enabled": True,
                "found": False,
                "summary": "VirusTotal has no report for this URL yet."
            }

        if exc.code in (401, 403):
            VT_RUNTIME_STATE["disabled_reason"] = (
                "VirusTotal API key was rejected. Update VT_API_KEY in cybersecurity/.env."
            )
            return {
                "enabled": False,
                "found": False,
                "summary": VT_RUNTIME_STATE["disabled_reason"]
            }

        if exc.code == 429:
            return {
                "enabled": True,
                "found": False,
                "summary": "VirusTotal rate limit reached. Try again in a moment."
            }

        return {
            "enabled": True,
            "found": False,
            "summary": f"VirusTotal request failed with status {exc.code}."
        }
    except urllib_error.URLError:
        return {
            "enabled": True,
            "found": False,
            "summary": "VirusTotal could not be reached."
        }
    except (OSError, ValueError, json.JSONDecodeError, TypeError):
        return {
            "enabled": True,
            "found": False,
            "summary": "VirusTotal returned an unexpected response."
        }

    stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)

    return {
        "enabled": True,
        "found": True,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "summary": (
            f"{malicious} malicious, {suspicious} suspicious, "
            f"{harmless} harmless, {undetected} undetected"
        )
    }


def apply_virustotal_signal(result, reasons, score, virus_total):
    if not virus_total.get("found"):
        return classify_score(score), reasons, score

    malicious = virus_total.get("malicious", 0)
    suspicious = virus_total.get("suspicious", 0)

    if malicious > 0:
        reasons.append(f"VirusTotal flagged this URL as malicious in {malicious} engine(s)")
        score += 3
        return "Malicious", reasons, score

    if suspicious > 0:
        reasons.append(f"VirusTotal flagged this URL as suspicious in {suspicious} engine(s)")
        score += 2
        return higher_risk_result(classify_score(score), "Suspicious"), reasons, score

    return classify_score(score), reasons, score


def build_confidence(result, score):
    if result == "Safe" and score == 0:
        return 85

    if result == "Safe":
        return max(55, 80 - (score * 8))

    if result == "Suspicious":
        return min(89, 55 + (score * 6))

    return min(99, 75 + (score * 4))


def build_explanation(result, reasons, virus_total):
    if virus_total.get("found") and virus_total.get("malicious", 0) > 0:
        return "VirusTotal and local checks both suggest this URL is dangerous."

    if virus_total.get("found") and virus_total.get("suspicious", 0) > 0:
        return "VirusTotal detected suspicious signals, so this URL should be treated carefully."

    if result == "Malicious":
        return "This URL shows several strong phishing or scam indicators."

    if result == "Suspicious":
        return "This URL has some risky traits and should be checked carefully before opening."

    if reasons:
        return "This URL looks mostly safe, but it still has a few minor indicators to review."

    return "No common phishing indicators were found in this URL."


@app.route("/")
def home():
    return send_file(LOGIN_PAGE)


@app.route("/app")
def scanner():
    return send_file(SCANNER_PAGE)


@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "message": "CodeNova security backend is running."
    })


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or request.form or {}
    email = str(data.get("email", "")).strip()
    password = str(data.get("password", "")).strip()

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    if "@" not in email:
        return jsonify({"error": "Enter a valid email address."}), 400

    return jsonify({
        "message": "Login successful.",
        "redirect_url": "/app#dashboard",
        "user": {
            "email": email
        }
    })


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or request.form or {}

    try:
        url = normalize_scan_url(data.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    result, reasons, score = analyze_url(url)
    final_url, redirect_chain, redirect_history = detect_redirect(url)
    result, reasons, score = apply_redirect_signal(url, reasons, score, redirect_chain)
    virus_total = check_virustotal(url)
    result, reasons, score = apply_virustotal_signal(result, reasons, score, virus_total)
    confidence = build_confidence(result, score)
    explanation = build_explanation(result, reasons, virus_total)

    return jsonify({
        "url": url,
        "final_url": final_url,
        "redirect_chain": redirect_chain,
        "redirect_history": redirect_history,
        "result": result,
        "reasons": reasons,
        "confidence": confidence,
        "explanation": explanation,
        "virus_total": virus_total
    })


if __name__ == "__main__":
    app.run(host=SERVER_HOST, port=SERVER_PORT, debug=True)
