let mode = "message";

function setMode(type) {
    mode = type;

    document.getElementById("messageTab")
        .classList.toggle("active", type === "message");

    document.getElementById("urlTab")
        .classList.toggle("active", type === "url");

    document.getElementById("userInput").placeholder =
        type === "message"
        ? "Paste a suspicious message here..."
        : "Paste a suspicious URL here...";

    document.getElementById("result").hidden = true;
}

function analyzeThreat() {
    const input = document.getElementById("userInput").value.trim();
    const result = document.getElementById("result");

    result.hidden = false;

    if (!input) {
        result.textContent = "Please enter a message or URL.";
        return;
    }

    let score = 0;
    let reasons = [];
    const text = input.toLowerCase();

    const rules = [
        ["free gift", 20, "Suspicious gift offer"],
        ["winner", 20, "Possible prize scam"],
        ["urgent", 15, "Creates urgency"],
        ["click here", 15, "Suspicious click request"],
        ["password", 25, "Requests sensitive information"],
        ["otp", 30, "Possible OTP theft"],
        ["verify account", 25, "Possible phishing attempt"],
        ["limited time", 15, "Pressure tactic"],
        ["claim now", 20, "Suspicious reward claim"],
        ["90% off", 20, "Unrealistic discount"]
    ];

    rules.forEach(([word, points, reason]) => {
        if (text.includes(word)) {
            score += points;
            reasons.push(reason);
        }
    });

    if (mode === "url") {
        try {
            const url = new URL(input);

            if (!["http:", "https:"].includes(url.protocol)) {
                result.textContent = "Enter a valid HTTP or HTTPS URL.";
                return;
            }

            if (url.protocol === "http:") {
                score += 25;
                reasons.push("Unencrypted HTTP connection");
            }

            if (url.hostname.includes("xn--")) {
                score += 25;
                reasons.push("Possible lookalike domain");
            }

            if (url.username || url.password) {
                score += 30;
                reasons.push("Misleading URL credentials");
            }

            if (input.length > 100) {
                score += 15;
                reasons.push("Unusually long URL");
            }

        } catch {
            result.textContent = "Enter a complete URL starting with https:// or http://";
            return;
        }
    }

    score = Math.min(score, 100);

    let level;
    let color;

    if (score >= 60) {
        level = "HIGH RISK";
        color = "#f87171";
    } else if (score >= 30) {
        level = "MEDIUM RISK";
        color = "#fbbf24";
    } else {
        level = "LOW DETECTED RISK";
        color = "#4ade80";
    }

    result.innerHTML = `
        <h2 style="color:${color}">${level}</h2>
        <h3>Risk Score: ${score}/100</h3>
        <progress value="${score}" max="100"
        style="width:100%;accent-color:${color}"></progress>

        <h3>Detected Warning Signs</h3>
        <ul>
        ${reasons.length
            ? reasons.map(r => `<li>${r}</li>`).join("")
            : "<li>No known warning signs detected.</li>"}
        </ul>

        <h3>Security Recommendation</h3>
        <p>Verify the sender independently.
        Avoid suspicious links and never share
        passwords or OTPs.</p>

        <p class="notice">
        Preliminary rule-based analysis.
        A low score does not guarantee safety.
        </p>
    `;
}
