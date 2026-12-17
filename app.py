from flask import Flask, request, jsonify, send_from_directory
from urllib.parse import urlparse

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16384

@app.route("/")
def home():
    return send_from_directory(".", "index.html")

@app.route("/style.css")
def css():
    return send_from_directory(".", "style.css")

@app.route("/script.js")
def javascript():
    return send_from_directory(".", "script.js")

@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400

    content = data.get("content", "")
    mode = data.get("mode", "message")

    if not isinstance(content, str) or not content.strip():
        return jsonify({"error": "Enter content to analyze"}), 400

    text = content.lower().strip()
    score = 0
    warnings = []

    rules = {
        "free gift": (25, "Suspicious gift offer"),
        "winner": (20, "Possible prize scam"),
        "otp": (30, "Possible OTP theft"),
        "password": (25, "Possible credential theft"),
        "click here": (15, "Suspicious click request"),
        "claim now": (20, "Suspicious reward claim"),
        "urgent": (15, "Urgency tactic"),
        "verify account": (20, "Suspicious verification request")
    }

    for keyword, (points, warning) in rules.items():
        if keyword in text:
            score += points
            warnings.append(warning)

    if mode == "url":
        try:
            parsed = urlparse(text)

            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                return jsonify({"error": "Enter a valid HTTP or HTTPS URL"}), 400

            if parsed.scheme == "http":
                score += 25
                warnings.append("Unencrypted HTTP connection")

            for word in ["verify", "claim", "login", "free", "gift"]:
                if word in text:
                    score += 10
                    warnings.append("Potential URL warning sign: " + word)

        except ValueError:
            return jsonify({"error": "Invalid URL"}), 400

    score = min(score, 100)

    if score >= 70:
        risk = "HIGH RISK"
    elif score >= 30:
        risk = "MEDIUM RISK"
    else:
        risk = "LOW DETECTED RISK"

    if not warnings:
        warnings.append("No known warning signs detected")

    return jsonify({
        "score": score,
        "risk": risk,
        "warnings": warnings,
        "recommendation": "Verify the sender independently. Avoid suspicious links and never share passwords or OTPs."
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
