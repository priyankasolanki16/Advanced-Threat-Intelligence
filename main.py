
from modules.ioc_extractor import extract_iocs
from modules.ioc_validator import (
    validate_ip,
    validate_domain,
    validate_url,
    identify_hash
)
from modules.ioc_normalizer import (
    normalize_ip,
    normalize_domain,
    normalize_url,
    remove_duplicates
)
from modules.risk_scorer import (
    calculate_risk_score,
    classify_risk
)


def main():

    print("=" * 55)
    print("       ADVANCED THREAT INTELLIGENCE PLATFORM")
    print("=" * 55)

    print("\nPaste suspicious text for IOC analysis.")
    print("Type 'END' on a new line when finished.\n")

    lines = []

    while True:
        line = input()

        if line.strip().upper() == "END":
            break

        lines.append(line)

    sample_text = "\n".join(lines)
    results = extract_iocs(sample_text)

    # Normalize extracted IOCs
    results["ips"] = remove_duplicates(
        [normalize_ip(ip) for ip in results["ips"] if normalize_ip(ip)]
    )

    results["domains"] = remove_duplicates(
        [normalize_domain(domain) for domain in results["domains"]]
    )

    results["urls"] = remove_duplicates(
        [normalize_url(url) for url in results["urls"] if normalize_url(url)]
    )

    results["hashes"] = remove_duplicates(
        [value.lower() for value in results["hashes"]]
    )

    print("\n[1] IOC EXTRACTION AND NORMALIZATION RESULTS")

    for category, indicators in results.items():
        print(f"\n{category.upper()}:")

        if indicators:
            for indicator in indicators:
                print(" -", indicator)
        else:
            print(" No indicators found")

    print("\n[2] IOC VALIDATION RESULTS")

    for ip in results["ips"]:
        print(f"IP: {ip} | Valid: {validate_ip(ip)}")

    for domain in results["domains"]:
        print(f"Domain: {domain} | Valid: {validate_domain(domain)}")

    for url in results["urls"]:
        print(f"URL: {url} | Valid: {validate_url(url)}")

    for hash_value in results["hashes"]:
        print(f"Hash: {hash_value} | Type: {identify_hash(hash_value)}")

    print("\n[3] IOC RISK SCORING RESULTS")

    for ip in results["ips"]:
        score = calculate_risk_score("ip", validate_ip(ip))
        print(f"IP: {ip} | Score: {score} | Risk: {classify_risk(score)}")

    for domain in results["domains"]:
        score = calculate_risk_score("domain", validate_domain(domain))
        print(f"Domain: {domain} | Score: {score} | Risk: {classify_risk(score)}")

    for url in results["urls"]:
        score = calculate_risk_score("url", validate_url(url))
        print(f"URL: {url} | Score: {score} | Risk: {classify_risk(score)}")

    for hash_value in results["hashes"]:
        valid = identify_hash(hash_value) != "Invalid Hash"
        score = calculate_risk_score("hash", valid)
        print(f"Hash: {hash_value} | Score: {score} | Risk: {classify_risk(score)}")

    print("\n" + "=" * 55)
    print("IOC ANALYSIS COMPLETED")
    print("Note: Risk scores use demonstration rules only.")
    print("They do not establish maliciousness.")
    print("=" * 55)


if __name__ == "__main__":
    main()
