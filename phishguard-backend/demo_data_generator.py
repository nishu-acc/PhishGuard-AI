"""demo_data_generator.py — Generate realistic demo data and populate Supabase."""
import random
import time
import requests
import json
import os

API_URL = "http://localhost:5000/api/analyze/email"

BRANDS = ["PayPal", "Amazon", "Microsoft", "Netflix", "Bank of America", "Chase", "Apple", "Google", "DHL", "FedEx"]
SCENARIOS = [
    "Your account has been suspended due to unusual activity.",
    "We detected a new login from an unrecognized device.",
    "Your package is held at customs. Please pay the release fee.",
    "Your recent invoice is overdue. Please process payment immediately.",
    "Your password will expire in 24 hours.",
    "Congratulations! You've been selected as today's winner.",
]
URGENCY = [
    "Action required within 24 hours.",
    "Please respond immediately.",
    "This is your last warning.",
    "Your account will be permanently closed if you fail to act.",
    "Do not delay, verify your identity now.",
]
URLS = [
    "http://paypa1-security-verify.com/login",
    "http://amaz0n-support-team.net/update",
    "http://microsoft-secure-auth.xyz/",
    "http://netflix-billing-update.com/payment",
    "http://chase-bank-alert.co/verify",
]

LEGIT_SUBJECTS = ["Meeting Notes", "Project Update", "Weekly Newsletter", "Welcome to the Team", "Policy Changes"]
LEGIT_BODIES = [
    "Hi team,\n\nHere are the notes from today's meeting. Let me know if you have questions.\n\nThanks,\nSarah",
    "Hello,\n\nThe backend deployment was successful. All tests passed.\n\nBest,\nDevOps",
    "Thank you for subscribing to our weekly newsletter! You will receive updates every Monday.",
    "Please welcome our new software engineer, Alex, to the team!",
    "Just a reminder that the new expense policy goes into effect next month. Check the internal wiki.",
]

def generate_phishing():
    brand = random.choice(BRANDS)
    scenario = random.choice(SCENARIOS)
    urgency = random.choice(URGENCY)
    url = random.choice(URLS)
    
    subject = f"URGENT: {brand} Security Alert"
    body = f"Dear User,\n\n{scenario} {urgency}\n\nClick here to resolve the issue: {url}\n\nThank you,\n{brand} Security Team"
    return subject, body

def generate_legit():
    idx = random.randint(0, len(LEGIT_SUBJECTS)-1)
    return LEGIT_SUBJECTS[idx], LEGIT_BODIES[idx]

def run():
    print("Generating 200 demo scan records (100 phishing, 100 legitimate)...")
    
    tp = 0; fp = 0; tn = 0; fn = 0
    total_time = 0
    
    for i in range(200):
        is_phishing = i < 100
        if is_phishing:
            subject, text = generate_phishing()
        else:
            subject, text = generate_legit()
            
        t0 = time.time()
        try:
            res = requests.post(API_URL, json={"text": text, "subject": subject}, timeout=10)
            res.raise_for_status()
            data = res.json()
            score = data.get("risk_score", 0)
            
            # Predict phishing if score >= 70 (HIGH/CRITICAL)
            pred_phishing = score >= 70
            
            if is_phishing and pred_phishing: tp += 1
            if is_phishing and not pred_phishing: fn += 1
            if not is_phishing and pred_phishing: fp += 1
            if not is_phishing and not pred_phishing: tn += 1
            
        except Exception as e:
            print(f"Error on request {i}: {e}")
            continue
            
        total_time += (time.time() - t0)
        
        if (i + 1) % 20 == 0:
            print(f"  Processed {i+1}/200 emails...")
            time.sleep(1) # Prevent rate limits if any
            
    print("\n" + "="*40)
    print("DEMO DATA GENERATION COMPLETE")
    print("="*40)
    print(f"True Positives  : {tp}")
    print(f"False Positives : {fp}")
    print(f"True Negatives  : {tn}")
    print(f"False Negatives : {fn}")
    
    acc = (tp + tn) / 200 if 200 else 0
    fpr = fp / 100 if 100 else 0
    avg_t = (total_time / 200) * 1000 if 200 else 0
    
    print(f"Accuracy        : {acc:.2f}")
    print(f"False Pos Rate  : {fpr:.2%}")
    print(f"Avg Process Time: {avg_t:.0f} ms/scan")

if __name__ == "__main__":
    run()
