"""Recipient handling through the extension entry point with no live account.

Use a fake Proton client at the JSON protocol boundary. Capture each encrypted
body's plaintext so accidental inclusion of a Bcc header cannot pass unnoticed.
The end-to-end fake server tests separately inspect delivered copies.
"""
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import provider
from flash_proton import api, mailbox


class FakeClient:
    def __init__(self, refuse=False):
        self.refuse = refuse
        self.calls = []

    def get(self, route, **query):
        if route == "/core/v4/keys":
            return {"RecipientType": 1 if query["Email"].endswith("@proton.example") else 2,
                    "Keys": [{"PublicKey": "PUBLIC", "Flags": 2}]}
        raise AssertionError(route)

    def post(self, route, body):
        self.calls.append((route, body))
        if route == "/mail/v4/messages":
            return {"Message": {"ID": "draft-1"}}
        if route == "/mail/v4/messages/draft-1":
            if self.refuse is True:
                raise api.APIError("refused")
            return {"Code": 1000} if self.refuse == "unknown" else {
                "Code": 1000, "Sent": {"ID": "draft-1"}}
        raise AssertionError(route)


class BlindRecipientTests(unittest.TestCase):
    def run_message(self, raw, refuse=False):
        client = FakeClient(refuse)
        me = SimpleNamespace(name="Sender", email="sender@proton.example",
                             send=True, signer="signer")
        account = SimpleNamespace(client=client, me=me,
                                  keys=SimpleNamespace(address=lambda address: me))
        encrypted = []
        def save_plaintext(body, *_):
            encrypted.append(body)
            return b"ciphertext"

        with patch.object(provider, "_account", return_value=account), \
                patch.object(mailbox.pgp, "encrypt", side_effect=save_plaintext), \
                patch.object(mailbox.pgp, "armor", return_value="armored"), \
                patch.object(mailbox.pgp, "new_session", return_value=b"a" * 32), \
                patch.object(mailbox.pgp, "encrypt_data", side_effect=save_plaintext), \
                patch.object(mailbox.pgp, "read_keys", return_value=["cert"]), \
                patch.object(mailbox.pgp, "encrypt_session_key", return_value=b"key packet"):
            request = {"action": "send", "address": me.email, "raw": raw}
            result = provider.handle(request)
        return result, client.calls, encrypted

    def test_native_bcc_metadata_and_delivery_packages(self):
        raw = ("From: sender@proton.example\n"
               "To: Alice <alice@example.com>\n"
               "Cc: Carol <carol@proton.example>\n"
               "Bcc: Blind <blind@proton.example>, outside@example.com\n"
               "Subject: hello\n\nOnly this body.\n")
        result, calls, encrypted = self.run_message(raw)
        self.assertEqual(len(calls), 2)
        draft = calls[0][1]["Message"]
        self.assertEqual(draft["ToList"], [{"Name": "Alice", "Address": "alice@example.com"}])
        self.assertEqual(draft["CCList"], [{"Name": "Carol", "Address": "carol@proton.example"}])
        self.assertEqual(draft["BCCList"], [{"Name": "Blind", "Address": "blind@proton.example"},
                                          {"Name": "", "Address": "outside@example.com"}])
        pkg = calls[1][1]["Packages"][0]
        self.assertEqual(set(pkg["Addresses"]), {"alice@example.com", "carol@proton.example",
                                               "blind@proton.example", "outside@example.com"})
        self.assertEqual(pkg["Addresses"]["blind@proton.example"]["Type"], mailbox.INTERNAL)
        self.assertEqual(pkg["Addresses"]["outside@example.com"]["Type"], mailbox.CLEAR)
        self.assertEqual(encrypted, [b"Only this body.\n", b"Only this body.\n"])
        self.assertIn("blind@proton.example", result["text"])

    def test_bcc_only_send_and_duplicate_spelling(self):
        raw = ("From: sender@proton.example\nTo: undisclosed-recipients:;\n"
               "Bcc: blind@proton.example, BLIND@proton.example\n\nPrivate note.\n")
        _, calls, _ = self.run_message(raw)
        draft = calls[0][1]["Message"]
        self.assertFalse(draft["ToList"])
        self.assertFalse(draft["CCList"])
        self.assertEqual(draft["BCCList"], [{"Name": "", "Address": "blind@proton.example"}])
        self.assertEqual(set(calls[1][1]["Packages"][0]["Addresses"]), {"blind@proton.example"})

    def test_malformed_and_overlapping_blind_recipients_fail_closed(self):
        for headers in ("Bcc: blind@proton.example, invalid",
                        "To: blind@proton.example\nBcc: BLIND@proton.example",
                        "Cc: blind@proton.example\nBcc: blind@proton.example"):
            with self.subTest(headers=headers):
                with self.assertRaises(mailbox.MailError):
                    self.run_message("From: sender@proton.example\n" + headers + "\n\nDo not send.")

    def test_failure_is_not_reported_as_sent(self):
        with self.assertRaisesRegex(mailbox.MailError, "would not confirm sending"):
            self.run_message("From: sender@proton.example\nBcc: blind@proton.example\n\nhello",
                             refuse=True)

    def test_missing_sent_confirmation_is_not_success(self):
        with self.assertRaisesRegex(mailbox.MailError, "Check Sent and Drafts"):
            self.run_message("From: sender@proton.example\nBcc: blind@proton.example\n\nhello",
                             refuse="unknown")

    def test_advertised_capability(self):
        manifest = json.loads((Path(__file__).parents[1] / "flash-extension.json").read_text())
        self.assertIs(manifest["mail"][0]["bcc"], True)
