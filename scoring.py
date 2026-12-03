"""Combines the rule score and link score into the final scam risk score."""
WEIGHTS = {"rules": 0.6, "link": 0.4}


def label_for(score):
    if score <= 30:
        return "Safe"
    if score <= 70:
        return "Suspicious"
    return "High Risk"


def combine(rules=None, link=None):
    """Weighted average of the available scores (each 0-100)."""
    parts = {"rules": rules, "link": link}
    used = {k: v for k, v in parts.items() if v is not None}
    if not used:
        return 0, "Safe"
    total_weight = sum(WEIGHTS[k] for k in used)
    score = sum(WEIGHTS[k] * v for k, v in used.items()) / total_weight
    # Safety override: one strong signal alone is enough for High Risk
    if max(rules or 0, link or 0) >= 60:
        score = max(score, 71)
    score = int(round(score))
    return score, label_for(score)
