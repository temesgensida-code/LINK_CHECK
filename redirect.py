import requests
from typing import Dict, Any

class Redirect:
    def __init__(self, url: str):
        self.url = url

    def check_redirects(self) -> Dict[str, Any]:

        try:
            response = requests.get(self.url, allow_redirects=True, timeout=10)
            redirect_count = len(response.history)
            is_multiple = redirect_count > 1

            chain = []
            for resp in response.history:
                chain.append({
                    "url": resp.url,
                    "status_code": resp.status_code
                })
                
            return {
                "initial_url": self.url,
                "final_url": response.url,
                "redirect_count": redirect_count,
                "multiple_redirects_detected": is_multiple,
                "redirect_chain": chain,
                "success": True
            }
            
        except requests.exceptions.RequestException as e:
            return {
                "success": False,
                "error": f"Failed to check redirects: {e}"
            }
