def calculate_risk(indicators):
    score = sum(item["points"] for item in indicators)
    score = min(score, 100)  # Cap the score at 100

    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return score, risk_level