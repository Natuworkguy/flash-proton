"""Reading, searching, sending and trashing Proton Mail.

Every message is kept encrypted by Proton, so reading one means opening
it here with the account's keys, and sending one means encrypting it:
to the person's own key when they are on Proton too, and otherwise
handing Proton the message's key so it can send it on as ordinary
email, as Proton's own apps do for anyone outside Proton.

Opened mail is never written to disk.
"""

from __future__ import annotations

import base64
import email
import email.policy
import re
import time
from concurrent.futures import ThreadPoolExecutor
from email.utils import formataddr, parseaddr
from html.parser import HTMLParser
from typing import Optional

from . import api, pgp
from .account import Account, Address, SignInError

LIST_LIMIT = 15
MAX_LIST = 50
SNIPPET_CHARS = 160
SUBJECT_CHARS = 200
# How many messages are opened at once for a listing's first lines.
WORKERS = 6
# How long a listing may take opening messages before it lists the
# rest without their first lines.
SNIPPET_SECONDS = 20

# Proton's own folders, by the names people give them.
FOLDERS = {
    "inbox": "0", "drafts": "8", "draft": "8", "sent": "7",
    "sent mail": "7", "sent items": "7", "trash": "3", "bin": "3",
    "deleted": "3", "spam": "4", "junk": "4", "archive": "6",
    "all mail": "5", "all": "5", "starred": "10", "outbox": "9",
    "scheduled": "12",
}
FOLDER_NAMES = {"0": "Inbox", "3": "Trash", "4": "Spam", "5": "All Mail",
                "6": "Archive", "7": "Sent", "8": "Drafts", "10": "Starred"}
TRASH = "3"

# Where Proton sends a message, by the kind of person it goes to.
INTERNAL, CLEAR = 1, 4
DETACHED = 1
RECIPIENT_INTERNAL = 1


class MailError(Exception):
    """Something to tell the user about their mail."""


# --- Text ----------------------------------------------------------------


class _Text(HTMLParser):
    SKIP = {"style", "script", "head", "title"}
    BREAK = {"br", "p", "div", "tr", "li", "h1", "h2", "h3", "table"}

    def __init__(self) -> None:
        super().__init__()
        self.out: list[str] = []
        self.skipping = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skipping += 1
        elif tag in self.BREAK:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skipping:
            self.skipping -= 1

    def handle_data(self, data):
        if not self.skipping:
            self.out.append(data)


def html_text(html: str) -> str:
    """HTML's words, without its markup, styles or scripts."""

    parser = _Text()
    try:
        parser.feed(html)
        parser.close()
    except (ValueError, AssertionError):
        pass
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(parser.out))
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def _mime_text(raw: bytes) -> tuple[str, list[str]]:
    """A whole MIME message's text, plain when it has it, and the names
    of its attachments."""

    message = email.message_from_bytes(raw, policy=email.policy.default)
    plain, html, attached = "", "", []
    for part in message.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name or part.get_content_disposition() == "attachment":
            attached.append(name or "(unnamed)")
            continue
        kind = part.get_content_type()
        if kind not in ("text/plain", "text/html"):
            continue
        try:
            text = str(part.get_content())
        except (LookupError, ValueError, AssertionError):
            text = (part.get_payload(decode=True) or b"").decode(
                "utf-8", "replace")
        if kind == "text/plain" and not plain:
            plain = text
        elif kind == "text/html" and not html:
            html = text
    return plain.strip() or html_text(html), attached


def body_text(mime_type: str, clear: bytes) -> tuple[str, list[str]]:
    """The words of an opened body of MIME_TYPE, and any attachment
    names it holds itself."""

    if mime_type.startswith("multipart/"):
        return _mime_text(clear)
    text = clear.decode("utf-8", "replace")
    if mime_type == "text/html":
        return html_text(text), []
    return text.strip(), []


# --- Who ---------------------------------------------------------------


def _who(person: Optional[dict]) -> str:
    person = person or {}
    address = str(person.get("Address") or "")
    name = str(person.get("Name") or "").strip()
    if name and name.casefold() != address.casefold():
        return formataddr((name, address))
    return address


def _people(listed) -> str:
    return ", ".join(_who(p) for p in listed or [] if p)


def _date(when: float) -> str:
    if not when:
        return ""
    return time.strftime("%a %d %b %H:%M", time.localtime(when))


def link(meta: dict) -> str:
    """Where Proton's web app shows the message: its conversation."""

    found = str(meta.get("ConversationID") or meta.get("ID") or "")
    if not found:
        return ""
    return "https://mail.proton.me/u/0/all-mail/" + found


# --- Folders -------------------------------------------------------------


def folder_id(account: Account, folder: str) -> tuple[str, str]:
    """(Proton's id for FOLDER, its name), for one of Proton's own or
    one the user made."""

    name = str(folder or "INBOX").strip()
    wanted = name.casefold()
    if wanted in FOLDERS:
        found = FOLDERS[wanted]
        return found, FOLDER_NAMES.get(found, name)
    if re.fullmatch(r"\d{1,2}", name):
        return name, FOLDER_NAMES.get(name, name)
    for kind in (3, 1):  # folders, then labels
        try:
            labels = account.client.get("/core/v4/labels", Type=kind).get(
                "Labels") or []
        except api.APIError:
            labels = []
        for label in labels:
            for key in ("Path", "Name"):
                if str(label.get(key) or "").casefold() == wanted:
                    return str(label.get("ID")), str(label.get("Name"))
    raise MailError(f"There is no folder called {name!r}.")


# --- Reading -------------------------------------------------------------


def _page(account: Account, label: str, size: int, unread: bool = False,
          keyword: str = "", **more) -> list[dict]:
    body = {"Page": 0, "PageSize": size, "LabelID": label, "Desc": 1,
            "Sort": "Time", **more}
    if unread:
        body["Unread"] = 1
    if keyword:
        body["Keyword"] = keyword
    found = account.client.call(
        "POST", "/mail/v4/messages", body,
        headers={"X-HTTP-Method-Override": "GET"})
    return [m for m in found.get("Messages") or [] if isinstance(m, dict)]


def _certs_for(account: Account, address_id: str) -> list:
    found = account.keys.address_by_id(address_id)
    if found is not None and found.certs:
        return found.certs + account.keys.every_cert()
    return account.keys.every_cert()


def _open(account: Account, message: dict) -> tuple[str, list[str]]:
    """MESSAGE's words, opened, and the names of its attachments."""

    clear = pgp.decrypt(str(message.get("Body") or ""),
                        _certs_for(account, str(message.get("AddressID"))))
    text, inside = body_text(str(message.get("MIMEType") or "text/plain"),
                             clear)
    names = [str(a.get("Name") or "(unnamed)")
             for a in message.get("Attachments") or []]
    return text, names or inside


def _matches(meta: dict, query: str, text: str = "") -> bool:
    if not query:
        return True
    haystack = " ".join([
        str(meta.get("Subject") or ""), _who(meta.get("Sender")),
        _people(meta.get("ToList")), _people(meta.get("CCList")), text,
    ]).casefold()
    return all(word in haystack for word in query.casefold().split())


def inbox(account: Account, unread: bool = False, query: str = "",
          limit: int = LIST_LIMIT, folder: str = "INBOX") -> list[dict]:
    """The newest messages in FOLDER, newest first, as Flash lists them.
    Nothing is marked read."""

    limit = max(1, min(int(limit or LIST_LIMIT), MAX_LIST))
    query = " ".join(str(query or "").split())
    label, _ = folder_id(account, folder)
    # Proton searches what it can see, which is who and the subject; the
    # messages' words are encrypted, so those are searched here, in the
    # newest messages, once they are opened.
    size = MAX_LIST if (query or unread) else limit
    metas = _page(account, label, size, unread=unread, keyword=query)
    if query and not any(_matches(m, query) for m in metas):
        # A server that did not search: look through the newest instead.
        metas = _page(account, label, 100, unread=unread)
    if unread:
        metas = [m for m in metas if m.get("Unread")]
    opened: dict[str, str] = {}
    started = time.time()

    def one(meta: dict) -> tuple[str, str]:
        if time.time() - started > SNIPPET_SECONDS:
            return str(meta.get("ID")), ""
        try:
            full = account.client.get(f"/mail/v4/messages/{meta['ID']}")
            text, _ = _open(account, full.get("Message") or {})
        except (api.APIError, pgp.PGPError, SignInError, KeyError):
            return str(meta.get("ID")), ""
        return str(meta.get("ID")), text

    wanted = metas[:limit] if not query else metas[:MAX_LIST]
    if wanted:
        # The keys are opened once, before the messages are.
        account.keys
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            opened = dict(pool.map(one, wanted))
    found = []
    for meta in wanted:
        text = opened.get(str(meta.get("ID")), "")
        if not _matches(meta, query, text):
            continue
        when = float(meta.get("Time") or 0)
        found.append({
            "uid": str(meta.get("ID") or ""),
            "from": _who(meta.get("Sender")),
            "subject": " ".join(str(meta.get("Subject") or "").split())[
                :SUBJECT_CHARS],
            "date": _date(when),
            "unread": bool(meta.get("Unread")),
            "snippet": " ".join(text.split())[:SNIPPET_CHARS],
            "attachments": int(meta.get("NumAttachments") or 0),
            "link": link(meta),
            "at": when,
        })
    found.sort(key=lambda m: m["at"], reverse=True)
    return found[:limit]


def _headers(raw: str) -> email.message.Message:
    return email.message_from_string(
        (raw or "").strip() + "\r\n\r\n", policy=email.policy.default)


def read(account: Account, uid: str) -> dict:
    """The whole of message UID: who, what, its words and its
    attachments' names. It stays unread if it was."""

    uid = str(uid or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_=+/-]{1,200}", uid):
        raise MailError(f"{uid!r} is not a Proton message's id.")
    try:
        message = account.client.get(f"/mail/v4/messages/{uid}").get(
            "Message") or {}
    except api.APIError as exc:
        if exc.status in (404, 422):
            raise MailError(f"There is no message {uid}.") from None
        raise
    try:
        text, attached = _open(account, message)
    except pgp.PGPError as exc:
        text, attached = f"(Flash could not open this message: {exc})", []
    headers = _headers(str(message.get("Header") or ""))
    external = str(message.get("ExternalID") or "").strip().strip("<>")
    reply_to = [p for p in message.get("ReplyTos") or []
                if p and p.get("Address")]
    sender = message.get("Sender") or {}
    if len(reply_to) == 1 and str(reply_to[0].get("Address")).casefold() \
            == str(sender.get("Address") or "").casefold():
        reply_to = []
    return {
        "uid": uid,
        "from": _who(sender),
        "to": _people(message.get("ToList")),
        "cc": _people(message.get("CCList")),
        "subject": " ".join(str(message.get("Subject") or "").split()),
        "date": _date(float(message.get("Time") or 0)),
        "message_id": f"<{external}>" if external else "",
        "link": link(message),
        "references": " ".join(str(headers.get("References") or "").split()),
        "reply_to": _people(reply_to),
        "unread": bool(message.get("Unread")),
        "body": text,
        "attachments": attached,
    }


def latest(account: Account, folder: str = "INBOX") -> int:
    """A number that grows when mail comes into FOLDER: when the newest
    message there arrived. 0 with none."""

    label, _ = folder_id(account, folder)
    metas = _page(account, label, 1)
    return int(metas[0].get("Time") or 0) if metas else 0


def unread_count(account: Account) -> int:
    try:
        found = account.client.get("/mail/v4/messages/count")
        for entry in found.get("Counts") or []:
            if str(entry.get("LabelID")) == "0":
                return int(entry.get("Unread") or 0)
    except api.APIError:
        pass
    return sum(1 for m in _page(account, "0", 100) if m.get("Unread"))


def test(account: Account) -> str:
    me = account.me
    if not me.certs:
        raise MailError(f"Signed in, but {me.email}'s key would not open.")
    unread = unread_count(account)
    return (f"Connected to Proton Mail as {me.email}: {unread} unread "
            f"message{'' if unread == 1 else 's'} in the inbox.")


def trash(account: Account, uid: str) -> str:
    """Message UID moved to the trash, where it can still be got back."""

    uid = str(uid or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_=+/-]{1,200}", uid):
        raise MailError(f"{uid!r} is not a Proton message's id.")
    found = account.client.put("/mail/v4/messages/label",
                               {"LabelID": TRASH, "IDs": [uid]})
    for entry in found.get("Responses") or []:
        code = int((entry.get("Response") or {}).get("Code") or 1000)
        if code not in api.OK_CODES:
            said = (entry.get("Response") or {}).get("Error") or code
            raise MailError(f"Moving message {uid} to the trash failed: "
                            f"{said}")
    return "Trash"


# --- Sending -------------------------------------------------------------


def _address_list(message: email.message.Message, field: str) -> list[dict]:
    """Read structured RFC recipient headers without silently dropping an
    invalid recipient. Empty groups (such as undisclosed-recipients:;)
    are valid, including for blind-only mail."""
    recipients = []
    seen = set()
    for header in message.get_all(field, []):
        if header.defects:
            raise MailError(f"The {field} field has an invalid email address.")
        for address in header.addresses:
            if not address.username or not address.domain:
                raise MailError(f"The {field} field has an invalid email address.")
            key = address.addr_spec.casefold()
            if key not in seen:
                recipients.append({"Name": address.display_name,
                                   "Address": address.addr_spec})
                seen.add(key)
    return recipients


def _parent(account: Account, in_reply_to: str) -> str:
    """The id of the message IN_REPLY_TO (a Message-ID), if Proton has
    it, so the reply joins its conversation."""

    wanted = in_reply_to.strip().strip("<>")
    if not wanted:
        return ""
    try:
        metas = _page(account, "5", 5, ExternalID=wanted)
    except api.APIError:
        return ""
    for meta in metas:
        if str(meta.get("ExternalID") or "").strip("<>") == wanted:
            return str(meta.get("ID") or "")
    return ""


def _recipient_cert(account: Account, address: str) -> Optional[pgp.Cert]:
    """The key to encrypt to for ADDRESS, when it is on Proton too."""

    try:
        found = account.client.get("/core/v4/keys", Email=address)
    except api.APIError:
        return None
    if int(found.get("RecipientType") or 2) != RECIPIENT_INTERNAL:
        return None
    keys = [k for k in found.get("Keys") or [] if k.get("PublicKey")]
    # Bit 2: the key may be encrypted to.
    keys.sort(key=lambda k: not int(k.get("Flags") or 0) & 2)
    for key in keys:
        try:
            return pgp.read_keys(key["PublicKey"])[0]
        except pgp.PGPError:
            continue
    return None


def send(account: Account, raw: str) -> str:
    """Send RAW, a message as Flash made it, from its From address.
    Who it went to."""

    message = email.message_from_string(raw, policy=email.policy.default)
    sender_address = parseaddr(str(message.get("From") or ""))[1]
    me: Address = account.keys.address(sender_address) or account.me
    if not me.send:
        raise MailError(f"Proton does not let {me.email} send mail.")
    to = _address_list(message, "To")
    cc = _address_list(message, "Cc")
    bcc = _address_list(message, "Bcc")
    visible = {person["Address"].casefold() for person in to + cc}
    if any(person["Address"].casefold() in visible for person in bcc):
        raise MailError("A Bcc recipient is also in To or Cc. Remove the "
                        "visible address to keep that recipient private.")
    everyone = to + cc + bcc
    if not everyone:
        raise MailError("The email has nobody to go to.")
    try:
        text = str(message.get_content())
    except (KeyError, LookupError, ValueError):
        text = str(message.get_payload())
    body = text.replace("\r\n", "\n").encode("utf-8")
    subject = " ".join(str(message.get("Subject") or "").split())
    signer = me.signer

    draft_body = pgp.armor(pgp.encrypt(body, [signer], signer))
    request: dict = {
        "Message": {
            "Subject": subject,
            "Sender": {"Name": me.name, "Address": me.email},
            # Keep blind recipients in Proton's native envelope metadata,
            # never in visible recipient fields or the encrypted message body.
            "ToList": to, "CCList": cc, "BCCList": bcc,
            "Body": draft_body, "MIMEType": "text/plain", "Unread": 0,
        },
        "AttachmentKeyPackets": [],
    }
    parent = _parent(account, str(message.get("In-Reply-To") or ""))
    if parent:
        request["ParentID"] = parent
        request["Action"] = 0
    try:
        draft = account.client.post("/mail/v4/messages", request).get(
            "Message") or {}
    except api.APIError as exc:
        raise MailError(f"Proton would not take the email: {exc}") from None
    draft_id = str(draft.get("ID") or "")
    if not draft_id:
        raise MailError("Proton did not keep the email to send.")

    session = pgp.new_session()
    package: dict = {
        "Addresses": {}, "MIMEType": "text/plain", "Type": 0,
        # The encrypted words, apart from their key: each person's copy
        # of the key is added below.
        "Body": base64.b64encode(
            pgp.encrypt_data(body, session, signer)).decode(),
    }
    outside = False
    for person in everyone:
        address = person["Address"]
        cert = _recipient_cert(account, address)
        if cert is not None:
            key_packet = pgp.encrypt_session_key(cert, pgp.AES256, session)
            package["Addresses"][address] = {
                "Type": INTERNAL, "Signature": DETACHED,
                "BodyKeyPacket": base64.b64encode(key_packet).decode(),
            }
            package["Type"] |= INTERNAL
        else:
            package["Addresses"][address] = {"Type": CLEAR, "Signature": 0}
            package["Type"] |= CLEAR
            outside = True
    if outside:
        package["BodyKey"] = {"Key": base64.b64encode(session).decode(),
                              "Algorithm": "aes256"}
    try:
        response = account.client.post(f"/mail/v4/messages/{draft_id}",
                                       {"Packages": [package]})
    except api.APIError as exc:
        # An interrupted connection might have lost the acknowledgment.
        raise MailError(f"Proton would not confirm sending the email: {exc}. "
                        "Check Sent and Drafts before trying again.") from None
    # Proton's SendDraft response contains Sent, with the message's ID.
    # A successful HTTP status alone is not proof of sending: do not invite
    # another send when delivery could have happened but wasn't confirmed.
    sent = response.get("Sent") if isinstance(response, dict) else None
    if not isinstance(sent, dict) or str(sent.get("ID") or "") != draft_id:
        raise MailError("Proton did not confirm this email was sent. Check "
                        "Sent and Drafts before trying again.")
    return ", ".join(part for part in (str(message.get("To") or ""),
                                       str(message.get("Cc") or ""),
                                       str(message.get("Bcc") or ""))
                     if part)
