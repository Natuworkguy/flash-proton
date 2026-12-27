"""The extension end to end, through Flash, against a fake Proton server
built from Proton's own go-proton-api (tests/flashfake/README.md).

Skipped unless FLASH_PROTON_FAKE names the built fake server and Flash
can be imported (from FLASH_SOURCE, a Flash checkout, or installed).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

import pytest
from proxy import CODE, Proxy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

FAKE = os.environ.get("FLASH_PROTON_FAKE", "")
SOURCE = os.environ.get("FLASH_SOURCE", "")
PASSWORD = "correct horse battery"


def _flash_found() -> bool:
    found = subprocess.run(
        [sys.executable, "-c", "import flash.mail"], capture_output=True,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(
            p for p in (SOURCE, os.environ.get("PYTHONPATH", "")) if p)},
        check=False)
    return found.returncode == 0


pytestmark = pytest.mark.skipif(
    not (FAKE and Path(FAKE).exists() and _flash_found()),
    reason="needs FLASH_PROTON_FAKE (the fake server) and Flash")


@pytest.fixture(scope="module")
def fake():
    process = subprocess.Popen([FAKE], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)
    said = json.loads(process.stdout.readline())
    yield said
    process.stdin.close()
    process.wait(timeout=20)


@pytest.fixture
def proxy(fake):
    made = Proxy(fake["api"], fake["domain"])
    yield made
    made.close()


@pytest.fixture
def home(tmp_path, fake):
    """A home with the extension installed, for the fake's addresses."""

    folder = tmp_path / ".flash" / "extensions" / "proton"
    shutil.copytree(ROOT, folder, ignore=shutil.ignore_patterns(
        ".git", "tests", ".state", "__pycache__"))
    manifest = folder / "flash-extension.json"
    data = json.loads(manifest.read_text())
    data["mail"][0]["domains"].append(fake["domain"])
    manifest.write_text(json.dumps(data))
    return tmp_path


def flash(home: Path, proxy: Proxy, code: str):
    """What CODE, run by Flash's Python in HOME, printed last, as JSON."""

    env = {**os.environ, "HOME": str(home),
           "FLASH_PROTON_API_URL": proxy.url,
           "PYTHONPATH": os.pathsep.join(
               p for p in (SOURCE, os.environ.get("PYTHONPATH", "")) if p)}
    done = subprocess.run(
        [sys.executable, "-c", "import json\nfrom flash import mail\n"
         + code], capture_output=True, text=True, env=env, timeout=300,
        check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


def control(fake, user: str, label: str = "0", subject: str = "") -> dict:
    query = urllib.parse.urlencode({"user": user, "label": label, "subject": subject})
    with urllib.request.urlopen(
            f"{fake['control']}/latest?{query}",
            timeout=30) as answer:
        return json.loads(answer.read())


def sign_in(home, proxy, address, **steps) -> dict:
    return flash(home, proxy, f"""
try:
    print(json.dumps(mail.connect_provider(
        {address!r}, {PASSWORD!r}, code={steps.get('code', '')!r},
        mailbox_password={steps.get('mailbox', '')!r},
        restart={bool(steps.get('restart', True))!r})))
except mail.MailError as exc:
    print(json.dumps({{"error": str(exc)}}))
""")


def test_reading_sending_and_the_trash(fake, proxy, home):
    me = "nathan@" + fake["domain"]
    friend = "friend@" + fake["domain"]
    assert sign_in(home, proxy, me)["done"] is True
    # Nothing on disk holds the password; the session is in the vault.
    for path in (home / ".flash").rglob("*"):
        if path.is_file():
            assert PASSWORD.encode() not in path.read_bytes()
    assert json.loads((home / ".flash" / "email.json").read_text()) == {
        "accounts": [{"address": me, "provider": "proton"}]}

    found = flash(home, proxy, "print(json.dumps(mail.inbox()))")
    subjects = {m["subject"]: m for m in found}
    assert {"Lunch on Friday?", "Weekly digest", "The report"} <= set(
        subjects)
    assert subjects["Lunch on Friday?"]["unread"] is True
    assert subjects["Weekly digest"]["unread"] is False
    assert subjects["Weekly digest"]["snippet"] == \
        "Three things happened this week."
    assert subjects["Lunch on Friday?"]["link"].startswith(
        "https://mail.proton.me/")

    # The search looks in what messages say, not only their subjects.
    found = flash(home, proxy,
                  "print(json.dumps(mail.inbox(query='usual place')))")
    assert [m["subject"] for m in found] == ["Lunch on Friday?"]
    unread = flash(home, proxy,
                   "print(json.dumps(mail.inbox(unread=True)))")
    assert "Weekly digest" not in {m["subject"] for m in unread}

    report = flash(home, proxy, "print(json.dumps(mail.read("
                   f"{subjects['The report']['uid']!r})))")
    assert report["body"] == "Here is the report you asked for."
    assert report["attachments"] == ["report.txt"]
    # Reading it left it unread.
    unread = flash(home, proxy,
                   "print(json.dumps(mail.inbox(unread=True)))")
    assert "The report" in {m["subject"] for m in unread}

    # To a Proton address: encrypted to its key, which Proton's own
    # library opens.
    said = flash(home, proxy, f"""
print(json.dumps(mail.send(mail.compose(
    {friend!r}, "Hello from Flash", "Encrypted, with ünïcode."))))
""")
    assert said == friend
    got = control(fake, "friend")
    assert got["subject"] == "Hello from Flash"
    assert got["body"].strip() == "Encrypted, with ünïcode."
    assert got["sender"] == me

    # To anyone else, as ordinary email, with a Proton address on Cc.
    flash(home, proxy, f"""
print(json.dumps(mail.send(mail.compose(
    "someone@example.com", "Outside", "Plain email.", cc={friend!r}))))
""")
    sent = control(fake, "nathan", "7")
    assert sent["subject"] == "Outside" and sent["to"] == [
        "someone@example.com"] and sent["cc"] == [friend]
    assert control(fake, "friend")["body"].strip() == "Plain email."

    # Blind recipients are in Proton's native BCC list and receive their
    # own encrypted copy; no recipient, including a blind recipient, sees
    # the blind addresses in the message metadata or decrypted text.
    blind = "blind@" + fake["domain"]
    otherblind = "otherblind@" + fake["domain"]
    subject = "Check blind recipients"
    sent_to = flash(home, proxy, f"""
message = mail.compose({friend!r}, {subject!r}, "Private recipients.", cc="someone@example.com")
message["Bcc"] = {blind!r} + ", " + {otherblind!r}
print(json.dumps(mail.send(message)))
""")
    assert blind in sent_to and otherblind in sent_to
    sent = control(fake, "nathan", "7", subject)
    assert sent["bcc"] == [blind, otherblind]
    for recipient in ("friend", "blind", "otherblind"):
        received = control(fake, recipient, subject=subject)
        assert received["to"] == [friend]
        assert received["cc"] == ["someone@example.com"]
        assert not received["bcc"]
        assert received["body"].strip() == "Private recipients."

    # A reply goes to the sender, as a reply.
    flash(home, proxy, f"""
original = mail.read({subjects['Lunch on Friday?']['uid']!r})
print(json.dumps(mail.send(mail.compose(body="Noon works.",
                                        reply_to=original))))
""")
    sent = control(fake, "nathan", "7")
    assert sent["subject"] == "Re: Lunch on Friday?"
    assert sent["to"] == ["alice@example.com"]

    where = flash(home, proxy, "print(json.dumps(mail.trash("
                  f"{subjects['Weekly digest']['uid']!r})))")
    assert where == "Trash"
    assert control(fake, "nathan", "3")["subject"] == "Weekly digest"

    # A token that ran out is swapped for a new pair, and kept.
    flash(home, proxy, f"""
import os, sys
sys.path.insert(0, os.path.expanduser("~/.flash/extensions/proton"))
os.environ["FLASH_EXTENSION_DIR"] = sys.path[0]
from flash_proton import store
session = store.session({me!r})
session["access"] = "ran-out-0123456789abcdef"
store.save_session({me!r}, session)
print(json.dumps(True))
""")
    assert "Connected to Proton Mail" in flash(
        home, proxy, "print(json.dumps(mail.test()))")
    assert isinstance(flash(home, proxy,
                            "print(json.dumps(mail.next_uids()))")[me], int)

    flash(home, proxy, f"mail.forget({me!r}); print(json.dumps(True))")
    assert ("DELETE", "/auth/v4") in proxy.seen
    assert not (home / ".flash" / "email.json").exists()


def test_a_wrong_password_is_said(fake, proxy, home):
    said = flash(home, proxy, f"""
try:
    mail.connect_provider("nathan@{fake['domain']}", "not it")
except mail.MailError as exc:
    print(json.dumps(str(exc)))
""")
    assert "password is wrong" in said


def test_a_check_a_code_and_a_mailbox_password(fake, proxy, home):
    me = "nathan@" + fake["domain"]
    proxy.verify = proxy.two_factor = proxy.two_passwords = True
    first = sign_in(home, proxy, me)
    assert first["needs"] == "verification"
    assert first["url"].startswith("https://verify.proton.me/?")
    # Not done yet: asked again.
    assert sign_in(home, proxy, me, restart=False)["needs"] == \
        "verification"
    proxy.verified = True
    assert sign_in(home, proxy, me, restart=False)["needs"] == "code"
    wrong = sign_in(home, proxy, me, restart=False, code="000000")
    assert wrong["needs"] == "code" and "did not take" in wrong["text"]
    assert sign_in(home, proxy, me, restart=False,
                   code=CODE)["needs"] == "mailbox_password"
    assert sign_in(home, proxy, me, restart=False,
                   mailbox="nope")["needs"] == "mailbox_password"
    done = sign_in(home, proxy, me, restart=False, mailbox=PASSWORD)
    assert done["done"] is True
    assert "Connected" in flash(home, proxy,
                                "print(json.dumps(mail.test()))")
