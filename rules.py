"""Rule-based red flag engine for SecureHire."""
import re

FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
             "rediffmail.com", "proton.me", "protonmail.com", "ymail.com"}

# (key, regex, weight, message shown to the user)
PATTERNS = [
    ("fee_request",
     r"(registration|training|security|refundable|processing|kit|application|joining)"
     r"\s*(fee|fees|deposit|charge|charges)",
     30, "Asks for a fee or deposit"),
    ("send_money",
     r"\b(pay|send|transfer|deposit)\b.{0,25}(\brs\.?|\binr|\busd|\$|₹)\s*\d+",
     25, "Asks you to send money"),
    ("no_interview",
     r"(no|without)\s+interview|direct\s+(selection|joining)"
     r"|guaranteed\s+(job|placement|selection)",
     20, "Promises a job without an interview"),
    ("urgency",
     r"(within|in)\s+\d+\s*(hours?|hrs?|minutes?)|limited\s+seats"
     r"|last\s+chance|urgent(ly)?\s+hiring",
     10, "Creates false urgency"),
    ("chat_app", r"whatsapp|telegram", 15,
     "Uses WhatsApp/Telegram for recruitment"),
    ("big_pay",
     r"earn\s+(up\s+to\s+)?(rs\.?|inr|usd|\$|₹)?\s*\d[\d,]*\s*(per|/|a)\s*(day|week|hour)",
     20, "Unrealistic earning claim"),
    ("sensitive",
     r"aadhaar|aadhar|pan\s+card|passport|bank\s+(account|details)|\botp\b|\bcvv\b",
     20, "Asks for sensitive documents or bank details"),
]


def check_rules(text, email="", company=""):
    """Return (rule_score 0-100, list_of_flags)."""
    text_l = (text or "").lower()
    score, flags = 0, []

    for _key, pattern, weight, message in PATTERNS:
        if re.search(pattern, text_l):
            score += weight
            flags.append(message)

    if email and "@" in email:
        domain = email.split("@")[-1].strip().lower()
        if domain in FREE_MAIL:
            score += 15
            flags.append("Free email domain (" + domain + ") used for a company")
        elif company:
            token = re.sub(r"[^a-z0-9]", "", company.lower().split()[0])
            if token and token not in domain:
                score += 15
                flags.append("Email domain does not match the company name")

    return min(score, 100), flags
