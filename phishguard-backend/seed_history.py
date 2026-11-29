"""Seed demo scan history by hitting the local backend API."""
import urllib.request
import urllib.error
import json

BASE = "http://localhost:5000/api"

def post(path, payload):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"{BASE}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            result = json.loads(resp.read())
            print(f"[OK] {path} -> risk={result.get('risk_score') or result.get('composite_risk_score') or result.get('risk_level','?')}")
    except urllib.error.HTTPError as e:
        print(f"[ERR] {path} HTTP {e.code}: {e.read().decode()[:200]}")
    except Exception as e:
        print(f"[ERR] {path} Error: {e}")

print("Seeding history with demo scans...")

# 1. Phishing email
post("/analyze/email", {
    "subject": "URGENT: Your PayPal account is suspended",
    "text": "Dear valued customer, we have detected suspicious activity on your account. "
            "Click here immediately http://paypal-secure-login.xyz/verify to restore access. "
            "Failure to verify within 24 hours will result in permanent suspension of your account. "
            "Enter your username, password and credit card details to proceed."
})

# 2. Phishing URL
post("/analyze/url", {"url": "http://paypal-secure-login.tk/account/verify?user=admin"})

# 3. Safe email
post("/analyze/email", {
    "subject": "Your monthly statement is ready",
    "text": "Hi, your account statement for April is now available. "
            "Log in at https://bank.com/statements to view it. "
            "Thank you for banking with us."
})

# 4. Suspicious URL
post("/analyze/url", {"url": "https://amazon-order-confirm.suspicious-domain.ru/track"})

# 5. Safe URL
post("/analyze/url", {"url": "https://www.google.com"})

# 6. Another phishing email
post("/analyze/email", {
    "subject": "Your Netflix subscription has been cancelled",
    "text": "Your Netflix account was cancelled due to a payment failure. "
            "Verify your payment method at http://netflix-billing-update.cc/renew now "
            "or lose access to all your shows. Act immediately!"
})

print("\nDone! Refresh the Dashboard tab in your browser.")
