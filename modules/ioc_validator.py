
import ipaddress
import re


def validate_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def identify_hash(hash_value):
    if not re.fullmatch(r"[a-fA-F0-9]+", hash_value):
        return "Invalid Hash"

    if len(hash_value) == 32:
        return "MD5"

    elif len(hash_value) == 40:
        return "SHA1"

    elif len(hash_value) == 64:
        return "SHA256"

    return "Invalid Hash"


def validate_domain(domain):
    pattern = r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"

    return bool(re.fullmatch(pattern, domain))


def validate_url(url):
    pattern = r"^https?://[^\s/$.?#].[^\s]*$"

    return bool(re.fullmatch(pattern, url))
