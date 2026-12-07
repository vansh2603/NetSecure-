
import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")

API_URL = "https://safebrowsing.googleapis.com/v5/urls:search"


def check_google_safe_browsing(url):
    if not API_KEY:
        return {
            "available": False,
            "is_unsafe": False,
            "threats": [],
            "message": "Google API key is not configured."
        }

    try:
        response = requests.get(
            API_URL,
            params={
                "key": API_KEY,
                "urls": url
            },
            timeout=15
        )

        if response.status_code != 200:
            return {
                "available": False,
                "is_unsafe": False,
                "threats": [],
                "message": f"Google API error: HTTP {response.status_code}"
            }

        data = response.json()
        threats = data.get("threats", [])

        threat_types = []

        for threat in threats:
            for threat_type in threat.get("threatTypes", []):
                if threat_type not in threat_types:
                    threat_types.append(threat_type)

        return {
            "available": True,
            "is_unsafe": bool(threats),
            "threats": threat_types,
            "message": (
                "Google Safe Browsing detected a known threat."
                if threats
                else "No matching threats found in Google Safe Browsing."
            )
        }

    except requests.RequestException as error:
        return {
            "available": False,
            "is_unsafe": False,
            "threats": [],
            "message": f"Google Safe Browsing connection failed: {error}"
        }
    except ValueError:
        return {
            "available": False,
            "is_unsafe": False,
            "threats": [],
            "message": "Google Safe Browsing returned an invalid response."
        }
