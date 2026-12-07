
const API_URL = "https://netsecure-w9zt.onrender.com/api/scan";


async function scanWebsite(tabId, url) {
    if (!url || !url.startsWith("http")) return;

    try {
        const response = await fetch(API_URL, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        if (!response.ok) {
            throw new Error("Scanner API error");
        }

        const result = await response.json();

        await chrome.storage.session.set({
            [`scan_${tabId}`]: {
                ...result,
                scannedUrl: url,
                scannedAt: Date.now()
            }
        });

        chrome.tabs.sendMessage(tabId, {
            type: "SCAN_RESULT",
            result
        }).catch(() => {});

    } catch (error) {
        console.error("NetSecure scan failed:", error);

        await chrome.storage.session.set({
            [`scan_${tabId}`]: {
                domain: new URL(url).hostname,
                status: "SCAN FAILED",
                risk_score: null,
                findings: ["Unable to connect to the local security scanner."],
                message: "Security verification is unavailable. Do not assume this website is safe.",
                scannedUrl: url,
                scannedAt: Date.now()
            }
        });
    }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === "complete" && tab.url) {
        scanWebsite(tabId, tab.url);
    }
});

chrome.tabs.onRemoved.addListener((tabId) => {
    chrome.storage.session.remove(`scan_${tabId}`);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === "GET_SCAN") {
        chrome.storage.session.get(`scan_${message.tabId}`).then(data => {
            sendResponse(data[`scan_${message.tabId}`] || null);
        });
        return true;
    }
});

console.log("NetSecure background service started");