"""Generate fictional sample .eml files into data/samples/ (python -m scripts.make_samples).
All senders/domains are fictional test data; attachments are inert text placeholders."""
from email.message import EmailMessage
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "data" / "samples"


def save(name: str, msg: EmailMessage):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.eml").write_bytes(msg.as_bytes())


def base(frm, to, subj, auth=None, extra=None):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = frm, to, subj
    m["Date"] = "Thu, 03 Dec 2026 09:14:22 +0000"
    m["Message-ID"] = f"<{abs(hash(subj)) % 10**10}@mail.example>"
    m["Received"] = "from mail.example (mail.example [203.0.113.7]) by mx.recipient.example with ESMTP; Thu, 03 Dec 2026 09:14:25 +0000"
    if auth:
        m["Authentication-Results"] = auth
    for k, v in (extra or {}).items():
        m[k] = v
    return m


def main():
    # 1. Classic credential phishing: brand display name, lookalike domain, failed auth, mismatched link text
    m = base('"PayPal Security" <service@paypa1-secure-verify.top>', "user@company.example", "Action required: your account has been limited",
             "mx.recipient.example; spf=fail smtp.mailfrom=paypa1-secure-verify.top; dkim=none; dmarc=fail (p=NONE) header.from=paypa1-secure-verify.top",
             {"Reply-To": "recover@paypa1-help.xyz", "Return-Path": "<bounce@mailer.paypa1-secure-verify.top>"})
    m.set_content("Dear customer,\n\nWe detected unusual activity on your PayPal account. Your account will be suspended within 24 hours.\n"
                  "Click here to verify your account: http://paypa1-secure-verify.top/signin?id=88213\n\nFailure to respond will result in permanent closure.\n\nPayPal Security Team")
    m.add_alternative('<html><body><p>Dear customer,</p><p>We detected unusual activity on your PayPal account. <b>Your account will be suspended within 24 hours.</b></p>'
                      '<p><a href="http://paypa1-secure-verify.top/signin?id=88213">www.paypal.com/verify</a></p><form action="http://paypa1-secure-verify.top/post"><input type="password" name="p"></form>'
                      '<p>Failure to respond will result in permanent closure.</p><img src="http://paypa1-secure-verify.top/t.gif" width="1" height="1"></body></html>', subtype="html")
    save("01_paypal_credential_phish", m)

    # 2. BEC / payment redirection (no links)
    m = base('"Rajesh Mehta (CEO)" <rajesh.mehta.ceo@gmail.com>', "accounts@company.example", "Quick favour - urgent",
             "mx.recipient.example; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; dmarc=pass", {"Reply-To": "r.mehta.office@outlook.com"})
    m.set_content("Hi,\n\nAre you available? I'm in a meeting and can't talk. I need you to handle something discreetly right now.\n"
                  "Our bank account details have changed. Please send the pending payment of $48,000 to the new account and keep this confidential. Do not call, I am travelling.\n\nRajesh")
    save("02_ceo_bec_payment", m)

    # 3. Malware-style attachment lure with double extension
    m = base('"DHL Express" <tracking@dhl-parcel-notice.click>', "user@company.example", "Your parcel is on hold - customs invoice attached",
             "mx.recipient.example; spf=softfail smtp.mailfrom=dhl-parcel-notice.click; dkim=none; dmarc=none")
    m.set_content("Dear user,\n\nYour DHL parcel could not be delivered. Open the attached invoice and pay the customs fee of $2.99 immediately.\n\nDHL Support")
    m.add_attachment(b"INERT PLACEHOLDER - not an executable", maintype="application", subtype="octet-stream", filename="invoice_4421.pdf.exe")
    save("03_dhl_attachment_lure", m)

    # 4. Legitimate newsletter, authenticated
    m = base('"Cloud Weekly" <news@cloudweekly.example>', "user@company.example", "Weekly digest: 5 articles on cloud cost control",
             "mx.recipient.example; spf=pass smtp.mailfrom=cloudweekly.example; dkim=pass header.d=cloudweekly.example; dmarc=pass (p=REJECT)")
    m.set_content("Hi,\n\nHere is this week's digest: five new articles on cloud cost control, a guide to remote work and our upcoming webinar on Thursday. "
                  "Read more on https://cloudweekly.example/digest/49. You can unsubscribe at any time from your preferences.\n\nThe Editorial Team")
    save("04_legit_newsletter", m)

    # 5. Legitimate security notice (hard negative)
    m = base('"Google" <no-reply@accounts.google.com>', "user@company.example", "Security alert: new sign-in",
             "mx.recipient.example; spf=pass smtp.mailfrom=accounts.google.com; dkim=pass header.d=accounts.google.com; dmarc=pass (p=REJECT)")
    m.set_content("Hi,\n\nWe noticed a sign-in to your Google account from a new device. If this was you, you can ignore this message. "
                  "If not, go to your account settings in the app to review recent activity.\n\nThe Google Accounts team")
    save("05_legit_security_notice", m)

    # 6. Ambiguous: generic shared-document lure from an unauthenticated unknown domain
    m = base('"Priya Nair" <priya.nair@docs-share-portal.net>', "user@company.example", "Document shared with you: Q4 Salary Revision",
             "mx.recipient.example; spf=neutral smtp.mailfrom=docs-share-portal.net; dkim=none; dmarc=none")
    m.set_content("Hi,\n\nPlease review the updated document when you get a moment: https://docs-share-portal.net/view/q4-salary\n\nThanks, Priya")
    save("06_ambiguous_shared_doc", m)

    # 7. Indian bank phishing, body only (pasted text, no headers)
    (OUT / "07_hdfc_bank_paste.txt").write_text(
        "Subject: HDFC Bank: KYC expired - account will be blocked\n\nDear customer,\n\nYour HDFC Bank KYC has expired. Update your PAN and card details "
        "within 12 hours or your account will be blocked. Update now: http://hdfcbank-kyc-update.in/login\n\nHDFC Bank Support", encoding="utf-8")

    # 8. Legitimate internal mail with 'urgent' wording (hard negative)
    m = base('"IT Operations" <it-ops@company.example>', "all-staff@company.example", "Urgent: database maintenance tonight 11pm-1am",
             "mx.recipient.example; spf=pass smtp.mailfrom=company.example; dkim=pass header.d=company.example; dmarc=pass (p=QUARANTINE)")
    m.set_content("Team,\n\nUrgent: the database server will be down for maintenance tonight from 11pm to 1am. Please save your work and avoid deployments during this window.\n\nIT Operations")
    save("08_legit_internal_urgent", m)
    print("wrote", len(list(OUT.glob('*'))), "samples to", OUT)


if __name__ == "__main__":
    main()
