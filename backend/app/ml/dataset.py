"""Labelled training data.

IMPORTANT / HONESTY NOTE
------------------------
No public phishing corpus is bundled (licensing + size). `generate_dataset()` builds a *synthetic* labelled
corpus from many hand-written phishing and legitimate templates (including hard negatives such as genuine
security notices, and subtle phishing without obvious keywords). Metrics measured on it are therefore
optimistic compared with real-world mail. To use real data, drop CSV files with columns `text,label`
(label 1 = phishing, 0 = legitimate) in backend/data/external/ and re-run `python -m scripts.train_model`;
they are merged automatically.
"""
from __future__ import annotations

import random
from pathlib import Path

import pandas as pd

BRANDS = ["PayPal", "Microsoft", "Amazon", "Netflix", "Apple", "Google", "DHL", "FedEx", "HDFC Bank", "SBI", "ICICI Bank",
          "Paytm", "IRCTC", "LinkedIn", "Facebook", "Dropbox", "DocuSign", "Coinbase", "Chase", "Wells Fargo", "Adobe"]
NAMES = ["Priya", "Rahul", "Anita", "John", "Maria", "Chen", "Sam", "Fatima", "Alex", "Neha", "David", "Kavita"]
URGENT = ["Act now", "Immediate action required", "Your account will be suspended within 24 hours", "Final notice",
          "Respond within 12 hours", "Urgent", "Action required immediately", "Failure to respond will result in permanent closure"]
CTA = ["Click here to verify your account", "Log in now to confirm your identity", "Update your payment details here",
       "Confirm your password to keep access", "Verify your information using the secure link below",
       "Open the attached invoice to review the charge", "Re-activate your account today"]
GREET_BAD = ["Dear customer,", "Dear user,", "Dear account holder,", "Valued member,", "Hello,", "Dear {brand} user,", "Attention,"]
SIGN_BAD = ["Security Team", "Customer Support", "Account Services", "Verification Department", "{brand} Support"]
LINK_BAD = ["http://secure-{b}-login.xyz/verify?id={n}", "https://{b}-account-update.top/signin", "http://{n}.{b}-support.click/confirm",
            "http://bit.ly/{n}abc", "https://{b}.com.verify-session.work/auth", "http://192.168.{n}.{n}/login.php"]

PHISH_TEMPLATES = [  # (id, template)
    ("acct_susp", "{g}\n\nWe detected unusual activity on your {brand} account. {urgent}. {cta}: {link}\n\nIf you do not verify, your account will be suspended.\n\n{sign}"),
    ("pw_expire", "{g}\n\nYour {brand} password expires today. {cta} {link} to keep your current password. {urgent}.\n\n{sign}"),
    ("invoice", "{g}\n\nPlease find the attached invoice #{n} for your recent {brand} purchase of ${n}.99. {cta}. If you did not authorise this charge, call the number in the attachment immediately.\n\n{sign}"),
    ("parcel", "{g}\n\nYour {brand} parcel could not be delivered. A customs fee of ${n} is required. Pay now: {link}. {urgent}.\n\n{sign}"),
    ("refund", "{g}\n\nYou are eligible for a refund of ${n}.00 from {brand}. To receive the payment, confirm your bank details at {link}. This offer expires soon.\n\n{sign}"),
    ("lottery", "{g}\n\nCongratulations! You have been selected as the winner of the {brand} loyalty draw. Claim your prize of ${n}000 now: {link}. {urgent}.\n\n{sign}"),
    ("shared_doc", "{g}\n\n{name} shared a document with you: 'Q{n} Salary Revision'. Sign in with your email password to view: {link}\n\n{sign}"),
    ("bec_gift", "Hi,\n\nAre you available? I need you to handle something discreetly right now. I'm in a meeting and can't talk. Buy {n} gift cards of $100 each and send me the codes. I will reimburse you later.\n\nThanks, {name}"),
    ("bec_bank", "Hello,\n\nPlease note our bank account details have changed. Kindly update your records and send the pending payment of ${n},000 to the new account attached. Confirm once done. Do not call, I am travelling.\n\nRegards, {name}"),
    ("payroll", "Hi,\n\nI want to change my direct deposit details before the next payroll. Please send the updated form and confirm when the change is made. {name}"),
    ("tax", "{g}\n\nThe Income Tax Department has calculated a refund for you. Submit your card details at {link} within 24 hours to receive it. {urgent}.\n\n{sign}"),
    ("crypto", "{g}\n\nYour {brand} wallet must be synchronised. Enter your seed phrase at {link} to avoid losing funds. {urgent}.\n\n{sign}"),
    ("mfa", "{g}\n\nA new device signed in to your {brand} account from {n} unknown location. If this wasn't you, {cta} {link}.\n\n{sign}"),
    ("subtle_doc", "Hi {name},\n\nPlease review the updated document when you get a moment: {link}\n\nThanks"),
    ("subtle_voicemail", "You have a new voicemail message ({n}s) from an unknown caller. Listen here: {link}"),
    ("subtle_hr", "Hello,\n\nHR has published the revised leave policy. Sign in to the portal to acknowledge: {link}\n\nHR Desk"),
    ("subtle_pay", "Hi {name},\n\nA payment of ${n}.40 is pending on your {brand} account. Review it here: {link}"),
]
LEGIT_TEMPLATES = [
    ("news", "Hi {name},\n\nHere is this week's digest: {n} new articles on cloud security, a guide to remote work and our upcoming webinar on Thursday. Read more on our blog. You can unsubscribe at any time from your preferences.\n\nThe Editorial Team"),
    ("meeting", "Hi {name},\n\nReminder: the project sync is tomorrow at {n}:30. Agenda: sprint review, release plan, open issues. Please add anything you want to discuss to the shared notes.\n\nThanks, {name2}"),
    ("receipt", "Thank you for your order #{n}{n}! Your {brand} receipt is below. Total: ${n}.99. Your items will ship within 2 business days. You can view your order anytime in the app under Your Orders.\n\n{brand} Customer Service"),
    ("shipping", "Hello {name},\n\nGood news: your {brand} package is on its way and expected on Friday. Track it in the {brand} app using order number {n}{n}. No action is needed.\n\n{brand}"),
    ("pw_changed", "Hi {name},\n\nYour {brand} password was changed on {n} March. If this was you, no further action is needed. If it wasn't, open the {brand} app or website directly and reset your password. We will never ask for your password by email.\n\n{brand} Security"),
    ("otp", "Your {brand} verification code is {n}{n}{n}. It expires in 10 minutes. Never share this code with anyone, including {brand} staff."),
    ("statement", "Dear {name},\n\nYour monthly statement is ready. For your security, log in through our official app or the website you normally use; we never ask for your password or card number by email.\n\n{brand}"),
    ("urgent_ops", "Team,\n\nUrgent: the database server will be down for maintenance tonight from 11pm to 1am. Please save your work and avoid deployments during this window. Please verify the figures in the attached report before the review.\n\n{name2}, IT Operations"),
    ("invoice_ok", "Hi {name},\n\nAttached is invoice {n}{n} for the consulting work in February, as agreed in the contract. Payment terms are net 30 to the account on file. Let me know if you have questions.\n\nBest, {name2}"),
    ("personal", "Hey {name}! Are we still on for dinner on Saturday? I booked a table at {n}pm. Let me know if you want to change it. Also, here are the photos from the trip.\n\n{name2}"),
    ("hr", "Dear team,\n\nPlease welcome {name} who joins our engineering group on Monday. The annual leave policy has been updated on the intranet and the town hall is scheduled for next week.\n\nHR"),
    ("review", "Hi {name},\n\nI reviewed the draft and left comments in the document we discussed. Overall it looks good; please verify the numbers in section {n} and I will send it forward.\n\nThanks, {name2}"),
    ("security_notice", "Hello {name},\n\nWe noticed a sign-in to your {brand} account from a new device in Mumbai. If this was you, you can ignore this message. If not, go to your account settings in the app to review recent activity.\n\n{brand} Security Team"),
    ("promo", "Hi {name},\n\nOur winter sale starts today with up to {n}0% off selected items. Browse the collection in our store. Terms apply. Unsubscribe anytime.\n\n{brand}"),
    ("support_reply", "Hi {name},\n\nThanks for contacting support. We have fixed the login issue you reported in ticket {n}{n}. Please try again and reply here if it persists.\n\n{name2}, Support"),
    ("calendar", "{name2} invited you to: Quarterly planning. When: Tuesday {n}:00. Where: Conference room B. Accept or decline in your calendar."),
]


def _fill(t: str, rng: random.Random) -> str:
    brand = rng.choice(BRANDS)
    n = rng.randint(2, 98)
    link = rng.choice(LINK_BAD).format(b=brand.lower().replace(" ", ""), n=n)
    vals = dict(brand=brand, n=n, name=rng.choice(NAMES), name2=rng.choice(NAMES), link=link,
                urgent=rng.choice(URGENT), cta=rng.choice(CTA), g=rng.choice(GREET_BAD), sign=rng.choice(SIGN_BAD))
    vals["g"] = vals["g"].format(brand=brand)
    vals["sign"] = vals["sign"].format(brand=brand)
    return t.format(**vals)


def _subject(label: int, rng: random.Random) -> str:
    bad = ["Action required: verify your account", "Your account has been limited", "Unusual sign-in detected", "Invoice attached",
           "Payment pending", "Security alert", "Re: urgent request", "Document shared with you", "Your parcel is on hold", "Final warning"]
    good = ["Weekly digest", "Meeting reminder", "Your order has shipped", "Receipt for your purchase", "Quarterly planning", "Re: draft review",
            "Welcome to the team", "Your password was changed", "Dinner on Saturday", "Security alert: new sign-in", "Statement available"]
    return rng.choice(bad if label else good)


def generate_dataset(n: int = 3000, seed: int = 42, label_noise: float = 0.01) -> pd.DataFrame:
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        label = i % 2
        tid, tpl = rng.choice(PHISH_TEMPLATES if label else LEGIT_TEMPLATES)
        body = _fill(tpl, rng)
        if rng.random() < 0.25:  # sprinkle realistic noise: typos/footers
            body = body.replace("account", rng.choice(["account", "acount", "accnt"]))
        if rng.random() < 0.3:
            body += "\n\n" + rng.choice(["Sent from my iPhone", "Please do not reply to this email.", "© 2026 All rights reserved.", "Confidential."])
        rows.append({"text": f"{_subject(label, rng)}\n{body}", "label": label, "template": tid})
    df = pd.DataFrame(rows)
    flip = df.sample(frac=label_noise, random_state=seed).index  # small label noise to avoid fantasy 100% scores
    df.loc[flip, "label"] = 1 - df.loc[flip, "label"]
    return df


def load_training_data(external_dir: Path | None = None) -> tuple[pd.DataFrame, dict]:
    df = generate_dataset()
    info = {"synthetic_rows": len(df), "external_rows": 0, "external_files": []}
    if external_dir and external_dir.exists():
        for f in sorted(external_dir.glob("*.csv")):
            ext = pd.read_csv(f)
            if {"text", "label"} <= set(ext.columns):
                ext = ext[["text", "label"]].dropna().assign(template=f"external:{f.name}")
                ext["label"] = ext["label"].astype(int)
                df = pd.concat([df, ext], ignore_index=True)
                info["external_rows"] += len(ext)
                info["external_files"].append(f.name)
    return df, info
