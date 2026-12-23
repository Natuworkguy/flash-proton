"""Proton Mail, as a mail provider for Flash.

Flash runs this for each thing it does with a Proton Mail account, with
JSON on stdin ({"action": ..., "address": ..., ...}) and reads one JSON
answer from stdout (see Flash's docs/EXTENSIONS.md, Mail providers):

  signin   sign in, with the password and, when Proton asks, a code
           from an authenticator app, the mailbox password, or a check
           in the browser that a person is there
  signout  end the session and forget it
  test     sign in with what is kept and count the unread mail
  inbox    list the newest messages, maybe only unread ones or ones
           that match a search
  read     one whole message
  send     send a message, as Flash made it
  trash    move a message to the trash
  latest   a number that grows when mail comes in

Nothing here is kept but the session, in Flash's vault (flash_proton/
store.py). Settings, from the extension's panel:
  app_version  how Flash names itself to Proton ("Other")
"""

from __future__ import annotations

import json
import sys

# Run as a script, its own folder is first on the path, so the package
# beside it is found.
from flash_proton import account, api, mailbox, pgp, store


def _account(request: dict) -> account.Account:
    return account.Account(str(request.get("address") or ""))


def handle(request: dict) -> dict:
    action = str(request.get("action") or "")
    address = str(request.get("address") or "").strip()
    if action == "signin":
        return account.sign_in(
            address, str(request.get("password") or ""),
            code=str(request.get("code") or ""),
            mailbox_password=str(request.get("mailbox_password") or ""),
            restart=bool(request.get("restart")))
    if action == "signout":
        return {"text": account.sign_out(address)}
    if action == "test":
        return {"text": mailbox.test(_account(request))}
    if action == "inbox":
        return {"messages": mailbox.inbox(
            _account(request), unread=bool(request.get("unread")),
            query=str(request.get("query") or ""),
            limit=int(request.get("limit") or mailbox.LIST_LIMIT),
            folder=str(request.get("folder") or "INBOX"))}
    if action == "read":
        return {"message": mailbox.read(_account(request),
                                        str(request.get("uid") or ""))}
    if action == "send":
        return {"text": mailbox.send(_account(request),
                                     str(request.get("raw") or ""))}
    if action == "trash":
        return {"folder": mailbox.trash(_account(request),
                                        str(request.get("uid") or ""))}
    if action == "latest":
        return {"next": mailbox.latest(
            _account(request), str(request.get("folder") or "INBOX"))}
    raise mailbox.MailError(f"Proton Mail cannot {action!r}.")


def main() -> int:
    try:
        request = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        request = {}
    if not isinstance(request, dict):
        request = {}
    try:
        answer = {"ok": True, **handle(request)}
    except (account.SignInError, mailbox.MailError, api.APIError,
            store.StoreError, pgp.PGPError) as exc:
        answer = {"ok": False, "error": str(exc)}
    print(json.dumps(answer))
    return 0


if __name__ == "__main__":
    sys.exit(main())
