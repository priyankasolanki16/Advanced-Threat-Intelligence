
import ipaddress
from urllib.parse import urlsplit, urlunsplit


def normalize_ip(ip):
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return None


def normalize_domain(domain):
    return domain.strip().lower().rstrip(".")


def normalize_url(url):
    try:
        url = url.strip()
        parts = urlsplit(url)

        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return None

        return urlunsplit((
            parts.scheme.lower(),
            parts.netloc.lower(),
            parts.path or "/",
            parts.query,
            parts.fragment
        ))
    except ValueError:
        return None


def remove_duplicates(items):
    return list(dict.fromkeys(items))
