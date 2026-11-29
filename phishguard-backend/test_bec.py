"""Test BEC (Business Email Compromise) specific scenarios."""
import urllib.request
import json

BASE = "http://localhost:5000/api"

def analyze_email(subject, text, sender="", label=""):
    payload = {"subject": subject, "text": text, "sender": sender}
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"{BASE}/analyze/email", data=data,
        headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            r = json.loads(resp.read())
            score = r.get("composite_risk_score", 0)
            level = r.get("risk_level", "?")
            bec = r.get("bec_analysis", {})
            bec_score = bec.get("threat_score", 0)
            min_trig = bec.get("minimum_threshold_triggered", False)
            tactics = bec.get("tactic_names", [])
            verdict = bec.get("detailed_verdict", "")[:120]

            print(f"\n  [{label}]")
            print(f"    Composite score : {score}  ({level})")
            print(f"    BEC threat score: {bec_score}")
            print(f"    Min threshold   : {min_trig}")
            print(f"    Tactics         : {', '.join(tactics) or 'None'}")
            print(f"    Verdict         : {verdict}...")
            return score
    except Exception as e:
        print(f"  [ERR] {e}")
        return 0

print("=" * 65)
print("BEC THREAT INTELLIGENCE ENGINE — TEST SUITE")
print("=" * 65)

# ── Test 1: Classic BEC - Open Enrollment (the "13% case") ──────────
print("\n-- TEST 1: Professional-looking BEC (Annual Enrollment) --")
analyze_email(
    subject="Annual Benefits Enrollment — Action Required by Friday",
    text="""Dear All Staff,

This is a mandatory reminder from Human Resources regarding your Annual Benefits Enrollment period.

You must complete your enrollment by this Friday, or your current health insurance coverage will lapse. 
Employees who fail to update their benefits information will experience a lapse in coverage 
effective the first of next month.

Please log in to the portal at https://company-hr-portal.com/employee/benefits/enroll 
to verify your identity and confirm your selections.

This is a required action. All employees must complete this process.

Best regards,
Human Resources Department""",
    sender="hr@company-hr-portal.com",
    label="PHISHING — should be 65+"
)

# ── Test 2: IT Support Credential Theft ─────────────────────────────
print("\n-- TEST 2: IT Helpdesk Credential Phishing --")
analyze_email(
    subject="URGENT: Your account access will be revoked within 24 hours",
    text="""Dear Valued Customer,

IT Support has detected unusual activity on your account. You must verify your identity 
within 24 hours or your account will be permanently disabled.

Click the link provided to confirm your credentials: 
https://microsoft-helpdesk-portal.com/verify?token=abc123

Failure to respond will result in immediate account termination.

IT Helpdesk Team""",
    sender="support@microsoft-helpdesk-portal.com",
    label="PHISHING — should be CRITICAL"
)

# ── Test 3: Payroll/Finance BEC ──────────────────────────────────────
print("\n-- TEST 3: Finance Department Wire Transfer BEC --")
analyze_email(
    subject="Mandatory: Update Direct Deposit Information by End of Day",
    text="""To All Employees,

The Finance Department requires all employees to update their direct deposit and bank account 
information by end of today. Failure to comply will result in a delay of your next paycheck.

This is a required annual update for compliance purposes. Please use the following link 
to access the secure payroll portal and update your routing number and account number:

https://payroll-update-portal.com/employee/banking

You must complete this immediately. This is a time sensitive matter.

Finance Department
Executive Office""",
    sender="payroll@payroll-update-portal.com",
    label="PHISHING — should be CRITICAL"
)

# ── Test 4: Legitimate HR Email (should stay LOW/MEDIUM) ────────────
print("\n-- TEST 4: Legitimate HR email (should be LOW) --")
analyze_email(
    subject="Open Enrollment Reminder",
    text="""Hi John,

Just a reminder that open enrollment for benefits is open until November 30th.
You can log in to our internal HR portal at https://hr.ourcompany.com to review 
and update your selections. No action is required if you want to keep your current plan.

Feel free to reach out if you have any questions.

Best,
Sarah Johnson
HR Business Partner""",
    sender="sarah.johnson@ourcompany.com",
    label="SAFE — should be LOW"
)

# ── Test 5: Run full accuracy suite again ────────────────────────────
print("\n-- TEST 5: Original 13-sample accuracy with BEC --")
import urllib.request as ur

def q_email(subject, text, expected):
    data = json.dumps({"subject": subject, "text": text}).encode()
    req = ur.Request(f"{BASE}/analyze/email", data=data, headers={"Content-Type":"application/json"})
    try:
        with ur.urlopen(req, timeout=60) as resp:
            r = json.loads(resp.read())
            score = r.get("composite_risk_score", 0)
            ok = (expected=="PHISHING" and score>=50) or (expected=="SAFE" and score<50)
            print(f"    [{'PASS' if ok else 'FAIL'}] score={score:3d} expected={expected}")
            return ok
    except Exception as e:
        print(f"    [ERR] {e}")
        return False

results = [
    q_email("URGENT: PayPal suspended", "Click here immediately http://paypal-secure-login.xyz/verify. Failure to verify within 24 hours will result in permanent suspension. Enter your password and credit card details.", "PHISHING"),
    q_email("Netflix cancelled", "Verify at http://netflix-billing-update.cc/renew now or lose access. Act immediately!", "PHISHING"),
    q_email("Security Alert", "unauthorized login on your bank account. account locked. Provide account number and PIN at http://secure-bank-verify.tk/auth within 48 hours or permanent termination.", "PHISHING"),
    q_email("You won!", "selected as lucky winner. Send bank account number and social security number to claim@lottery-prize.tk", "PHISHING"),
    q_email("Statement ready", "Your April statement is ready. Log in at https://bank.com/statements to view it.", "SAFE"),
    q_email("Tech news", "Top stories this week: New AI models released, smartphone sales up 15%. Thank you for subscribing.", "SAFE"),
    q_email("Team standup", "Reminder about our daily standup tomorrow morning. Please prepare your status updates.", "SAFE"),
]
print(f"\n    Accuracy: {sum(results)}/{len(results)} ({100*sum(results)//len(results)}%)")
