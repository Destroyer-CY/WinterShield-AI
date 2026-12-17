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

async function analyzeThreat() {
    const input = document.getElementById("userInput").value.trim();
    const result = document.getElementById("result");

    result.hidden = false;

    if (!input) {
        result.textContent = "Please enter a message or URL.";
        return;
    }

    let score;
    let reasons;

    let backendRisk;
    result.hidden = false;
    result.textContent = "Analyzing threat... Please wait.";
    try {
        const response = await fetch("/api/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                content: input,
                mode: mode
            })
        });

        if (!response.ok) {
            const err = await response.json().catch(() => ({}));
            result.hidden = false;
            result.textContent = response.status === 429
                ? "Too many requests. Please try again later."
                : err.error || "Analysis failed. Please try again.";
            return;
        }

        const data = await response.json();
        result.dataset.recommendation = data.recommendation || "";
        result.dataset.source = data.source || "Rule-based analysis";

        score = data.score;
        backendRisk = data.risk;
        reasons = data.warnings;

    } catch (error) {
        result.hidden = false;
        result.textContent =
            "Unable to connect to the backend.";
        return;
    }

    let level = backendRisk;
    let color;

    if (level === "HIGH RISK") {
        color = "#f87171";
    } else if (level === "MEDIUM RISK") {
        color = "#fbbf24";
    } else {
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
        <p id="aiRecommendation"></p>

        <p class="notice">
        <span id="analysisSource"></span>
        A low score does not guarantee safety.
        </p>
    `;
    result.querySelector("#aiRecommendation").textContent =
        result.dataset.recommendation;

    result.querySelector("#analysisSource").textContent =
        result.dataset.source;

}
