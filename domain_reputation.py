import os
import requests
from typing import Dict, Any
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

class FlaggedDomain:
    def __init__(self, url: str, api_key: str = None):
        self.url = url
        # Use provided key or fallback to environment variable
        self.api_key = api_key or os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")

    def check_reputation(self) -> Dict[str, Any]:
        """
        Checks the URL against the Google Safe Browsing API for Malware or Phishing (Social Engineering).
        """
        if not self.api_key:
            raise ValueError("Google Safe Browsing API key is required.")

        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.api_key}"
        
        payload = {
            "client": {
                "clientId": "python-url-checker",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [
                    {"url": self.url}
                ]
            }
        }

        try:
            response = requests.post(endpoint, json=payload)
            response.raise_for_status()
            data = response.json()
            
            # If the API returns matches, the URL is flagged
            if "matches" in data:
                threats = [match["threatType"] for match in data["matches"]]
                return {
                    "is_safe": False,
                    "is_malware": "MALWARE" in threats,
                    "is_phishing": "SOCIAL_ENGINEERING" in threats,
                    "details": data["matches"]
                }
            
            return {
                "is_safe": True,
                "is_malware": False,
                "is_phishing": False,
                "details": []
            }
            
        except requests.exceptions.HTTPError as e:
            try:
                error_detail = response.json()
                return {"error": f"API request failed: {error_detail.get('error', {}).get('message', str(e))}"}
            except ValueError:
                return {"error": f"API request failed: {e}"}
        except requests.exceptions.RequestException as e:
            return {"error": f"API request failed: {e}"}


# Example usage:
if __name__ == "__main__":
    test_url = "http://malware.testing.machine.txt" 
    # API key should ideally be stored in environment variables
    # os.environ["GOOGLE_SAFE_BROWSING_API_KEY"] = "your_api_key_here"
    
    checker = FlaggedDomain(test_url)
    try:
        # You need to initialize it with your API key or set the environment variable
        result = checker.check_reputation()
        print(result)
    except ValueError as e:
        print(e)
