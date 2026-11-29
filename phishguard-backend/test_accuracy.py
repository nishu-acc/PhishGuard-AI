"""Test accuracy of phishing detection with known phishing and safe samples."""
import urllib.request
import json

BASE = "http://localhost:5000/api"

def test_email(subject, text, expected):
    data = json.dumps({"subject": subject, "text": text}).encode()
    req = urllib.request.Request(f"{BASE}/analyze/email", data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            r = json.loads(resp.read())
            score = r.get("composite_risk_score", 0)
            level = r.get("risk_level", "?")
            correct = (expected == "PHISHING" and score >= 50) or (expected == "SAFE" and score < 50)
            mark = "PASS" if correct else "FAIL"
            print(f"  [{mark}] score={score:3d} level={level:8s} expected={expected}")
            return correct
    except Exception as e:
        print(f"  [ERR] {e}")
        return False

def test_url(url, expected):
    data = json.dumps({"url": url}).encode()
    req = urllib.request.Request(f"{BASE}/analyze/url", data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            r = json.loads(resp.read())
            score = r.get("risk_score", 0)
            level = r.get("risk_level", "?")
            correct = (expected == "PHISHING" and score >= 50) or (expected == "SAFE" and score < 50)
            mark = "PASS" if correct else "FAIL"
            print(f"  [{mark}] score={score:3d} level={level:8s} expected={expected}")
            return correct
    except Exception as e:
        print(f"  [ERR] {e}")
        return False

results = []

print("=" * 60)
print("EMAIL ANALYSIS TESTS")
print("=" * 60)

# Phishing emails (should score >= 50)
print("\n-- Phishing Emails (expected: HIGH/CRITICAL) --")

print("1. PayPal suspension phishing:")
results.append(test_email(
    "URGENT: Your PayPal account is suspended",
    "Dear valued customer, we have detected suspicious activity on your account. "
    "Click here immediately http://paypal-secure-login.xyz/verify to restore access. "
    "Failure to verify within 24 hours will result in permanent suspension. "
    "Enter your username, password and credit card details.",
    "PHISHING"
))

print("2. Netflix billing phishing:")
results.append(test_email(
    "Your Netflix subscription has been cancelled",
    "Your Netflix account was cancelled due to a payment failure. "
    "Verify your payment method at http://netflix-billing-update.cc/renew now "
    "or lose access to all your shows. Act immediately!",
    "PHISHING"
))

print("3. Bank credential theft:")
results.append(test_email(
    "Security Alert: Unauthorized Login Detected",
    "We detected an unauthorized login attempt on your bank account. "
    "Your account has been temporarily locked for security. "
    "Please verify your identity by providing your account number and PIN "
    "at http://secure-bank-verify.tk/auth. Failure to respond within 48 hours "
    "will result in permanent account termination.",
    "PHISHING"
))

print("4. Prize scam:")
results.append(test_email(
    "Congratulations! You've Won $1,000,000!",
    "You have been selected as the lucky winner of our international lottery. "
    "To claim your cash prize of one million dollars, send your full name, "
    "bank account number, and social security number to claim@lottery-prize.tk",
    "PHISHING"
))

# Safe emails (should score < 50)
print("\n-- Safe Emails (expected: LOW/MEDIUM) --")

print("5. Normal bank statement:")
results.append(test_email(
    "Your monthly statement is ready",
    "Hi, your account statement for April is now available. "
    "Log in at https://bank.com/statements to view it. "
    "Thank you for banking with us.",
    "SAFE"
))

print("6. Normal newsletter:")
results.append(test_email(
    "This week in tech news",
    "Here are the top stories this week: New AI models released, "
    "smartphone sales up 15%, and cloud computing trends for 2026. "
    "Read more on our website. Thank you for subscribing.",
    "SAFE"
))

print("7. Meeting invite:")
results.append(test_email(
    "Team standup tomorrow at 10am",
    "Hi team, reminder about our daily standup meeting tomorrow morning. "
    "Please prepare your status updates. The Zoom link is the same as usual.",
    "SAFE"
))

print("\n" + "=" * 60)
print("URL ANALYSIS TESTS")
print("=" * 60)

print("\n-- Phishing URLs --")
print("8. Fake PayPal:")
results.append(test_url("http://paypal-secure-login.tk/account/verify?user=admin", "PHISHING"))

print("9. Fake Amazon:")
results.append(test_url("https://amazon-order-confirm.suspicious-domain.ru/track", "PHISHING"))

print("10. IP-based phishing:")
results.append(test_url("http://192.168.1.100/login/verify-account.php", "PHISHING"))

print("\n-- Safe URLs --")
print("11. Google:")
results.append(test_url("https://www.google.com", "SAFE"))

print("12. GitHub:")
results.append(test_url("https://github.com/user/repo", "SAFE"))

print("13. Wikipedia:")
results.append(test_url("https://en.wikipedia.org/wiki/Phishing", "SAFE"))

passed = sum(results)
total = len(results)
print(f"\n{'=' * 60}")
print(f"ACCURACY: {passed}/{total} ({100*passed/total:.0f}%)")
print(f"{'=' * 60}")
