
import os
import base64
import requests

from pathlib import Path
from urllib.parse import quote
from dotenv import load_dotenv

# Load environment variables from project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

API_KEY = os.getenv("VT_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"


class VirusTotalClient:

    def __init__(self):

        if not API_KEY:
            raise ValueError(
                "VirusTotal API key not found in .env file"
            )

        self.headers = {
            "x-apikey": API_KEY
        }

        self.session = requests.Session()
        self.session.headers.update(self.headers)

    def _encode_url(self, url):

        encoded = base64.urlsafe_b64encode(
            url.encode("utf-8")
        ).decode("ascii")

        return encoded.rstrip("=")

    def get_report(self, ioc_type, ioc_value):

        if not isinstance(ioc_value, str) or not ioc_value.strip():
            return {"error": "IOC value cannot be empty"}

        ioc_value = ioc_value.strip()

        try:

            if ioc_type == "ip":
                endpoint = f"/ip_addresses/{quote(ioc_value, safe='')}"

            elif ioc_type == "domain":
                endpoint = f"/domains/{quote(ioc_value, safe='')}"

            elif ioc_type == "hash":
                endpoint = f"/files/{quote(ioc_value, safe='')}"

            elif ioc_type == "url":
                url_id = self._encode_url(ioc_value)
                endpoint = f"/urls/{url_id}"

            else:
                return {"error": "Unsupported IOC type"}

            response = self.session.get(
                BASE_URL + endpoint,
                timeout=15
            )

            response.raise_for_status()

            return response.json()

        except requests.exceptions.HTTPError:

            status_code = response.status_code

            return {
                "error": f"VirusTotal API error: HTTP {status_code}"
            }

        except requests.exceptions.RequestException as error:

            return {
                "error": f"Network error: {error}"
            }

    def close(self):
        self.session.close()
