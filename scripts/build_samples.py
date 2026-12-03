"""Generate the sample emails.

Everything here is fictional. Domains use the reserved .example and .test TLDs,
IPs come from the documentation ranges, and every attachment is harmless text.
"""

from __future__ import annotations

import io
import zipfile
from email import policy
from email.message import EmailMessage
from pathlib import Path

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
GATEWAY = "mx.brightfen.example"


def message(
    *,
    subject: str,
    sender: str,
    to: str,
    return_path: str,
    sending_host: str,
    sending_ip: str,
    auth: str,
    date: str,
    received: str,
    message_id: str,
    reply_to: str = "",
) -> EmailMessage:
    mail = EmailMessage(policy=policy.default.clone(linesep="\r\n", max_line_length=200))
    mail["Return-Path"] = f"<{return_path}>"
    mail["Received"] = (
        f"from {GATEWAY} (10.20.0.5 [10.20.0.5]) by mail.brightfen.example with ESMTPS; {received}"
    )
    mail["Received"] = (
        f"from {sending_host} ({sending_host} [{sending_ip}]) by {GATEWAY} with ESMTPS; {date}"
    )
    mail["Authentication-Results"] = f"{GATEWAY}; {auth}"
    mail["From"] = sender
    mail["To"] = to
    if reply_to:
        mail["Reply-To"] = reply_to
    mail["Subject"] = subject
    mail["Date"] = date
    mail["Message-ID"] = f"<{message_id}>"
    return mail


def credential_phish() -> EmailMessage:
    mail = message(
        subject="Action required: your account has been limited",
        sender='"Quillhaven Security Team" <alerts@qui11haven.test>',
        to="priya.nair@brightfen.example",
        return_path="bounce@qui11haven.test",
        sending_host="vps-114.hostpool.test",
        sending_ip="203.0.113.77",
        auth=(
            "spf=softfail smtp.mailfrom=qui11haven.test; dkim=none; "
            "dmarc=fail (p=none) header.from=qui11haven.test"
        ),
        date="Mon, 16 Nov 2026 08:12:41 +0000",
        received="Mon, 16 Nov 2026 08:12:44 +0000",
        message_id="a81f33.8841@qui11haven.test",
    )
    mail.set_content("""Dear customer,

We detected an unusual sign-in to your Quillhaven account from a new device.
Verify your identity within 24 hours or your account will be suspended.

https://signin.qui11haven.test/verify?ref=48213

Quillhaven Security Team
""")
    mail.add_alternative(
        """<html><head><style>body{font-family:Arial}</style></head><body>
<p>Dear customer,</p>
<p>We detected an unusual sign-in to your Quillhaven account from a new device.</p>
<p>Verify your identity within 24 hours or your account will be suspended.</p>
<p><a href="https://signin.qui11haven.test/verify?ref=48213">https://www.quillhaven.example/signin</a></p>
<p>Quillhaven Security Team</p>
</body></html>
""",
        subtype="html",
    )
    return mail


def malicious_attachment() -> EmailMessage:
    mail = message(
        subject="Parcel PW-5520917 held: final notice",
        sender='"Parcelwren Delivery" <dispatch@parcelwren-tracking.test>',
        to="accounts@brightfen.example",
        return_path="dispatch@parcelwren-tracking.test",
        sending_host="mail.parcelwren-tracking.test",
        sending_ip="198.51.100.23",
        auth=(
            "spf=pass smtp.mailfrom=parcelwren-tracking.test; dkim=none; "
            "dmarc=none header.from=parcelwren-tracking.test"
        ),
        date="Tue, 17 Nov 2026 13:47:02 +0000",
        received="Tue, 17 Nov 2026 13:47:05 +0000",
        message_id="pw5520917@parcelwren-tracking.test",
    )
    mail.set_content("""Hello,

We could not deliver parcel PW-5520917. Open the attached form and enable content
to confirm your address, or the parcel will be returned to sender.

Track it here: http://198.51.100.24/track/PW-5520917

Parcelwren Delivery
""")
    mail.add_attachment(
        b"Harmless sample text. This is not a real Word document and contains no macro.\n",
        maintype="application",
        subtype="vnd.ms-word.document.macroEnabled.12",
        filename="Redelivery_Form.docm",
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        # Fixed timestamp and platform keep the hash identical on every build.
        entry = zipfile.ZipInfo("Delivery_Label.pdf.js", date_time=(2026, 11, 17, 13, 0, 0))
        entry.create_system = 3
        archive.writestr(entry, "// Harmless sample text. There is no script here.\n")
    mail.add_attachment(
        buffer.getvalue(), maintype="application", subtype="zip", filename="Delivery_Label.zip"
    )
    return mail


def ceo_fraud() -> EmailMessage:
    mail = message(
        subject="Quick favour before my flight",
        sender='"Elena Marsh" <elena.marsh.office@postbox-mail.test>',
        to="tom.okafor@brightfen.example",
        reply_to='"Elena Marsh" <e.marsh@executive-desk.test>',
        return_path="elena.marsh.office@postbox-mail.test",
        sending_host="out3.postbox-mail.test",
        sending_ip="192.0.2.146",
        auth=(
            "spf=pass smtp.mailfrom=postbox-mail.test; dkim=pass header.d=postbox-mail.test; "
            "dmarc=pass header.from=postbox-mail.test"
        ),
        date="Wed, 18 Nov 2026 16:31:20 +0000",
        received="Wed, 18 Nov 2026 16:31:22 +0000",
        message_id="7c20de19@postbox-mail.test",
    )
    mail.set_content("""Hi Tom,

Are you at your desk? I need you to process a payment to a new supplier before end of
day. It is a wire transfer of 18,400 and I will send the new bank details once you reply.

I am boarding soon and cannot take calls. Please keep this confidential until it is done.

Elena
""")
    return mail


def newsletter() -> EmailMessage:
    mail = message(
        subject="The Fernwick Gazette: five autumn recipes worth your weekend",
        sender='"The Fernwick Gazette" <hello@fernwick.example>',
        to="priya.nair@brightfen.example",
        reply_to="hello@fernwick.example",
        return_path="bounces+18834@sendwell.example",
        sending_host="o12.sendwell.example",
        sending_ip="192.0.2.31",
        auth=(
            "spf=pass smtp.mailfrom=sendwell.example; dkim=pass header.d=fernwick.example; "
            "dmarc=pass header.from=fernwick.example"
        ),
        date="Thu, 19 Nov 2026 07:00:10 +0000",
        received="Thu, 19 Nov 2026 07:00:12 +0000",
        message_id="issue-212@fernwick.example",
    )
    mail["List-Unsubscribe"] = "<https://click.sendwell.example/u/18834>"
    mail.set_content("""The Fernwick Gazette, issue 212

Five autumn recipes worth your weekend:
https://www.fernwick.example/issue/212

Our cookbook offer ends on Sunday, so order soon.

Unsubscribe: https://click.sendwell.example/u/18834
""")
    mail.add_alternative(
        """<html><body><h1>The Fernwick Gazette</h1>
<p>Five autumn recipes worth your weekend.</p>
<p><a href="https://click.sendwell.example/c/212-1">Read the issue</a></p>
<p>Our cookbook offer ends on Sunday, so <a href="https://click.sendwell.example/c/212-2">order soon</a>.</p>
<p><a href="https://click.sendwell.example/u/18834">Unsubscribe</a></p>
</body></html>
""",
        subtype="html",
    )
    return mail


def internal_notice() -> EmailMessage:
    # Deliberately mentions passwords and deadlines: a naive keyword filter flags it.
    mail = message(
        subject="Planned VPN maintenance on Saturday: action required for remote staff",
        sender='"Brightfen IT Service Desk" <servicedesk@brightfen.example>',
        to="all-staff@brightfen.example",
        return_path="servicedesk@brightfen.example",
        sending_host="relay.brightfen.example",
        sending_ip="10.20.0.14",
        auth=(
            "spf=pass smtp.mailfrom=brightfen.example; dkim=pass header.d=brightfen.example; "
            "dmarc=pass header.from=brightfen.example"
        ),
        date="Fri, 20 Nov 2026 10:05:33 +0000",
        received="Fri, 20 Nov 2026 10:05:34 +0000",
        message_id="chg-0417@brightfen.example",
    )
    mail.set_content("""Hi all,

The VPN will be unavailable on Saturday 21 November from 06:00 to 09:00 UTC.
Remote staff should disconnect before then. Afterwards, sign in as normal.

We will never ask for your password by email. The full schedule is attached and on the
intranet: https://intranet.brightfen.example/changes/CHG-0417

IT Service Desk
""")
    mail.add_attachment(
        b"Harmless sample text standing in for the maintenance schedule PDF.\n",
        maintype="application",
        subtype="pdf",
        filename="CHG-0417_schedule.pdf",
    )
    return mail


def main() -> None:
    samples = {
        "01_credential_phish": credential_phish(),
        "02_malicious_attachment": malicious_attachment(),
        "03_ceo_fraud": ceo_fraud(),
        "04_clean_newsletter": newsletter(),
        "05_clean_internal": internal_notice(),
    }
    SAMPLES.mkdir(exist_ok=True)
    for name, mail in samples.items():
        for index, part in enumerate(p for p in mail.walk() if p.is_multipart()):
            part.set_boundary(f"=_{name}_{index}")
        (SAMPLES / f"{name}.eml").write_bytes(mail.as_bytes())
        print(f"wrote samples/{name}.eml")


if __name__ == "__main__":
    main()
