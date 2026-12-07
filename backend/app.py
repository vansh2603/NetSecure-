
import os
from flask import Flask, request, jsonify
from flask_cors import CORS
from scanner import scan_website

app = Flask(__name__)
CORS(app)

@app.route("/")
def home():
    return jsonify({
        "project": "NetSecure",
        "message": "Intelligent Web Protection API is running",
        "status": "online"
    })

@app.route("/api/scan", methods=["POST"])
def scan():
    try:
        data = request.get_json(silent=True) or {}
        url = data.get("url", "").strip()

        if not url:
            return jsonify({"error": "Website URL is required"}), 400

        result = scan_website(url)
        return jsonify(result), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
