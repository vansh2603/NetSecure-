
const API_URL = "https://netsecure-w9zt.onrender.com/api/scan";

const domainElement = document.getElementById("domain");
const scoreElement = document.getElementById("score");
const statusElement = document.getElementById("status");
const messageElement = document.getElementById("message");
const findingsElement = document.getElementById("findings");
const scoreCircle = document.getElementById("scoreCircle");

const manualUrl = document.getElementById("manualUrl");
const scanButton = document.getElementById("scanButton");
const scanMessage = document.getElementById("scanMessage");

console.log("NETSECURE POPUP STARTED");

function displayResult(result) {
    console.log("NETSECURE RESULT:", result);

    domainElement.textContent = result.domain || "Unknown";

    scoreElement.textContent =
        result.risk_score === null ? "--" : result.risk_score;

    statusElement.textContent = result.status || "Unknown";
    messageElement.textContent = result.message || "No message available.";

    let color = "#22c55e";

    if (result.risk_score === null) {
        color = "#64748b";
    } else if (result.risk_score >= 75) {
        color = "#ef4444";
    } else if (result.risk_score >= 50) {
        color = "#f97316";
    } else if (result.risk_score >= 25) {
        color = "#eab308";
    }

    scoreCircle.style.borderColor = color;
    statusElement.style.color = color;

    findingsElement.replaceChildren();

    if (result.threat_dna && result.threat_dna.length > 0) {
        result.threat_dna.forEach(threat => {
            const item = document.createElement("div");

            item.style.cssText = `
                background:#1c2b40;
                padding:10px;
                border-radius:8px;
                margin-bottom:9px;
            `;

            const title = document.createElement("strong");
            title.textContent = threat.indicator;

            const reason = document.createElement("p");
            reason.textContent = threat.reason;

            reason.style.cssText = `
                font-size:11px;
                color:#aebed2;
                margin-top:5px;
            `;

            const points = document.createElement("span");
            points.textContent = `+${threat.points} risk points`;

            points.style.cssText = `
                display:block;
                color:#f87171;
                font-size:10px;
                margin-top:7px;
            `;

            item.append(title, reason, points);
            findingsElement.appendChild(item);
        });
    } else {
        const safe = document.createElement("p");
        safe.textContent = "✓ No major suspicious indicators detected.";
        findingsElement.appendChild(safe);
    }
}

async function loadCurrentScan() {
    console.log("NETSECURE: Loading current website scan");

    try {
        const tabs = await chrome.tabs.query({
            active: true,
            currentWindow: true
        });

        if (!tabs.length || !tabs[0].id) return;

        const tab = tabs[0];

        const result = await chrome.runtime.sendMessage({
            type: "GET_SCAN",
            tabId: tab.id
        });

        if (!result || result.scannedUrl !== tab.url) {
            console.log("NETSECURE: No current scan available");
            return;
        }

        displayResult(result);

    } catch (error) {
        console.error("NETSECURE CURRENT SCAN ERROR:", error);
    }
}

async function scanManualUrl() {
    console.log("NETSECURE: Scan button clicked");

    const url = manualUrl.value.trim();

    if (!url) {
        scanMessage.textContent = "Please enter a website URL.";
        return;
    }

    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";
    scanMessage.textContent = "Analysing URL...";

    statusElement.textContent = "Scanning...";
    findingsElement.textContent = "Please wait for analysis.";

    console.log("NETSECURE: Sending URL:", url);

    try {
        const response = await fetch(API_URL, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        console.log("NETSECURE: API response status:", response.status);

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error || "API scanning failed");
        }

        displayResult(result);

        scanMessage.textContent = "✓ URL analysis completed.";

        console.log("NETSECURE: Scan completed successfully");

    } catch (error) {
        console.error("NETSECURE MANUAL SCAN ERROR:", error);

        statusElement.textContent = "SCAN FAILED";
        messageElement.textContent = error.message;

        scanMessage.textContent =
            "Connection failed. Check the backend and extension permissions.";

        findingsElement.textContent =
            "Unable to retrieve security analysis.";

    } finally {
        scanButton.disabled = false;
        scanButton.textContent = "Scan URL";
    }
}

scanButton.addEventListener("click", () => {
    console.log("NETSECURE: Button event detected");
    scanManualUrl();
});

manualUrl.addEventListener("keydown", event => {
    if (event.key === "Enter") {
        console.log("NETSECURE: Enter key detected");
        scanManualUrl();
    }
});

loadCurrentScan();
