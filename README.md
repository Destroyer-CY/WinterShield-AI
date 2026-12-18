# 🛡️ WinterShield AI

### Stay Safe. Celebrate Securely.

## 🌐 Live Demo

[![Launch WinterShield AI](https://img.shields.io/badge/Launch-WinterShield%20AI-0077B6?style=for-the-badge)](https://wintershield-ai.onrender.com/)

**Live Website:** https://wintershield-ai.onrender.com/

Note: The website may take a moment to load if the server is inactive.


WinterShield AI is an AI-powered cybersecurity assistant
designed to help users identify phishing messages,
suspicious URLs and festive-season scams.

Developed for Winter Hacks 2026.

## Problem Statement

Online scams increase during festive seasons.
Attackers use fake gifts, discounts and reward messages
to steal sensitive information from users.

## Our Solution

WinterShield AI combines rule-based threat detection
with Google Gemini AI to identify warning signs
and provide cybersecurity recommendations.

## Features

- Phishing message detection
- Suspicious URL analysis
- Festive scam detection
- Risk score from 0 to 100
- Low, medium and high risk classification
- Gemini AI security recommendations
- API rate limiting
- Privacy notice
- Rule-based fallback analysis

## Technologies Used

- HTML
- CSS
- JavaScript
- Python
- Flask
- Google Gemini AI
- Flask-Limiter
- Gunicorn
- GitHub Codespaces

## How It Works

1. The user enters a suspicious message or URL.
2. The Flask backend analyzes the content.
3. Rule-based detection calculates the risk score.
4. Gemini AI provides security recommendations.
5. The results are displayed on the website.

## Installation

Install the required packages:

```bash
pip install -r requirements.txt
```

Configure GEMINI_API_KEY as a secure environment variable.

Run the application:

```bash
python app.py
```

## Security Features

- Server-side API key management
- Input validation
- Request size limitation
- API rate limiting
- User privacy notice

## Limitations

Risk scores are estimates, not guarantees of safety.
URL analysis examines warning signs and does not
independently verify website reputation.
AI-generated recommendations may contain errors.
In-memory rate limits reset when the server restarts.

## Privacy

Submitted content may be processed by Google Gemini AI.
Never submit passwords, OTPs or confidential information.

## Future Enhancements

- Real-time URL reputation checking
- QR code scam detection
- Multilingual phishing detection
- Browser extension

## Developer

Abin Prakash

Computer Science and Engineering (Cyber Security)

## Event

Winter Hacks 2026

---

Celebrate safely. Stay protected.

## Project Screenshots

<p align="center">
  <img src="screenshots/Screenshot_20261217_160958_Chrome.jpg" width="45%">
  <img src="screenshots/Screenshot_20261217_161103_Chrome.jpg" width="45%">
</p>

<p align="center">
  <img src="screenshots/Screenshot_20261217_161203_Chrome.jpg" width="45%">
  <img src="screenshots/Screenshot_20261217_161256_Chrome.jpg" width="45%">
</p>



## AWS Strands Agents Integration

WinterShield AI integrates the Strands Agents SDK,
an open-source AI agent framework developed by AWS,
with Google Gemini AI.

The integration provides:
- AI-powered phishing analysis
- Context-aware security recommendations
- Rule-based threat scoring
- Fallback analysis when AI is unavailable

The application is hosted on Render.
