
let netsecureNotice = null;

chrome.runtime.onMessage.addListener((message) => {
    if (message.type === "SCAN_RESULT") {
        showSecurityNotice(message.result);
    }
});

function showSecurityNotice(result) {
    if (netsecureNotice) {
        netsecureNotice.remove();
    }

    const score = result.risk_score;
    const dangerous = score !== null && score >= 75;
    const highRisk = score !== null && score >= 50;
    const moderate = score !== null && score >= 25;

    const color = dangerous || highRisk
        ? "#ef4444"
        : moderate
        ? "#f59e0b"
        : score === null
        ? "#64748b"
        : "#22c55e";

    const panel = document.createElement("div");

    Object.assign(panel.style, {
        position: "fixed",
        top: "18px",
        right: "18px",
        width: "360px",
        maxWidth: "calc(100vw - 36px)",
        maxHeight: "80vh",
        overflowY: "auto",
        padding: "20px",
        background: "#101827",
        color: "#ffffff",
        border: `2px solid ${color}`,
        borderRadius: "16px",
        boxShadow: "0 10px 40px rgba(0,0,0,.45)",
        zIndex: "2147483647",
        fontFamily: "Arial, sans-serif",
        fontSize: "13px",
        boxSizing: "border-box"
    });

    function addText(parent, value, style = {}) {
        const element = document.createElement("div");
        element.textContent = value;
        Object.assign(element.style, style);
        parent.appendChild(element);
        return element;
    }

    addText(panel, "🛡️ NETSECURE SECURITY REPORT", {
        fontSize: "16px",
        fontWeight: "bold",
        marginBottom: "14px"
    });

    addText(panel, "WEBSITE", {
        color: "#94a3b8",
        fontSize: "10px",
        marginBottom: "5px"
    });

    addText(panel, result.domain || "Unknown website", {
        fontSize: "15px",
        fontWeight: "bold",
        overflowWrap: "anywhere",
        marginBottom: "14px"
    });

    addText(panel, result.status || "SCAN FAILED", {
        color,
        fontSize: "19px",
        fontWeight: "bold",
        marginBottom: "8px"
    });

    addText(panel,
        score === null ? "Risk score: Unavailable" : `Risk score: ${score}/100`,
        { fontSize: "14px", marginBottom: "10px" }
    );

    const bar = document.createElement("div");
    Object.assign(bar.style, {
        height: "9px",
        background: "#334155",
        borderRadius: "10px",
        overflow: "hidden",
        marginBottom: "15px"
    });

    const fill = document.createElement("div");
    Object.assign(fill.style, {
        width: `${Math.max(0, Math.min(100, score || 0))}%`,
        height: "100%",
        background: color,
        borderRadius: "10px"
    });

    bar.appendChild(fill);
    panel.appendChild(bar);

    addText(panel, result.message || "No additional message.", {
        color: "#cbd5e1",
        lineHeight: "1.5",
        marginBottom: "16px"
    });

    addText(panel, "🧬 THREAT DNA ANALYSIS", {
        fontWeight: "bold",
        fontSize: "14px",
        marginBottom: "10px"
    });

    const threats = result.threat_dna || [];

    if (threats.length) {
        threats.forEach(threat => {
            const card = document.createElement("div");

            Object.assign(card.style, {
                background: "#1e293b",
                padding: "11px",
                borderRadius: "9px",
                marginBottom: "9px"
            });

            addText(card, threat.indicator, {
                fontWeight: "bold",
                marginBottom: "6px"
            });

            addText(card, threat.reason, {
                color: "#cbd5e1",
                lineHeight: "1.4"
            });

            addText(card, `+${threat.points} risk points`, {
                color: "#f87171",
                marginTop: "7px",
                fontSize: "11px"
            });

            panel.appendChild(card);
        });
    } else {
        addText(panel, "No major suspicious URL indicators detected.", {
            color: "#86efac",
            marginBottom: "14px"
        });
    }

    addText(panel, "🔐 SECURITY RECOMMENDATION", {
        fontWeight: "bold",
        marginTop: "15px",
        marginBottom: "8px"
    });

    let recommendation;

    if (score === null) {
        recommendation = "Scanner unavailable. Do not assume this website is safe.";
    } else if (score >= 50) {
        recommendation = "Avoid entering passwords, payment details, or personal information. Verify the website independently.";
    } else if (score >= 25) {
        recommendation = "Check the domain carefully before sharing sensitive information.";
    } else {
        recommendation = "No major URL warning indicators were detected. This does not guarantee the website is safe.";
    }

    addText(panel, recommendation, {
        color: "#cbd5e1",
        lineHeight: "1.5",
        marginBottom: "14px"
    });

    addText(panel, "Scan time: " + new Date().toLocaleTimeString(), {
        color: "#94a3b8",
        fontSize: "11px",
        marginBottom: "14px"
    });

    const close = document.createElement("button");
    close.textContent = "Dismiss";

    Object.assign(close.style, {
        width: "100%",
        padding: "11px",
        background: color,
        color: "white",
        border: "none",
        borderRadius: "8px",
        fontWeight: "bold",
        cursor: "pointer"
    });

    close.addEventListener("click", () => panel.remove());

    panel.appendChild(close);
    document.documentElement.appendChild(panel);

    netsecureNotice = panel;
}