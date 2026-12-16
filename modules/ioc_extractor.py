
import re
import ipaddress


def extract_iocs(text):

    results = {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": []
    }

    # Extract URLs
    url_pattern = r'https?://[^\s<>"\']+'
    results["urls"] = list(dict.fromkeys(
        re.findall(url_pattern, text, flags=re.IGNORECASE)
    ))

    # Extract IP addresses
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'

    for ip in re.findall(ip_pattern, text):
        try:
            ipaddress.ip_address(ip)
            results["ips"].append(ip)
        except ValueError:
            pass

    # Extract domains
    domain_pattern = r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
    domains = re.findall(domain_pattern, text)

    # Remove domains already present in URLs
    url_domains = []

    for url in results["urls"]:
        domain = re.search(
            r'https?://([^/:]+)',
            url,
            flags=re.IGNORECASE
        )

        if domain:
            url_domains.append(domain.group(1).lower())

    results["domains"] = list(dict.fromkeys(
        domain for domain in domains
        if domain.lower() not in url_domains
    ))

    # Extract MD5, SHA1 and SHA256 hashes
    hash_pattern = r'\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b'
    results["hashes"] = list(dict.fromkeys(
        re.findall(hash_pattern, text)
    ))

    return results
