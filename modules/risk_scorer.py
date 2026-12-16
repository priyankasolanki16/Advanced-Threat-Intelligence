def calculate_risk_score(ioc_type, is_valid):

    score = 0

    # Basic format validation
    if not is_valid:
        score += 0
    else:
        score += 10

    # IOC type identification
    if ioc_type == "ip":
        score += 10

    elif ioc_type == "domain":
        score += 10

    elif ioc_type == "url":
        score += 15

    elif ioc_type == "hash":
        score += 15

    return score


def classify_risk(score):

    if score >= 20:
        return "High"

    elif score >= 10:
        return "Medium"

    return "Low"