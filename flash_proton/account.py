"""Signing in to Proton, and opening the account's keys.

Signing in takes the password, proves it with SRP, and, when the
account asks, a code from an authenticator app, the mailbox password
(for an account with two passwords), or a check in the browser that a
person is there. What is kept afterwards is the session and the
passphrase for the keys, in Flash's vault (store.py); the password is
not kept anywhere.
"""

from __future__ import annotations

import base64
import hmac
import os
from dataclasses import dataclass, field
from typing import Optional

from . import api, pgp, srp, store

FIDO2_ONLY = 2
TWO_PASSWORDS = 2


class SignInError(Exception):
    """Signing in failed, in words to tell the user."""


def settings() -> dict:
    """This extension's settings, as Flash hands them over."""

    import json

    try:
        found = json.loads(os.environ.get("FLASH_SETTINGS") or "{}")
    except ValueError:
        found = {}
    return found if isinstance(found, dict) else {}


def _client(session: Optional[dict] = None, refresh=None) -> api.Client:
    found = settings()
    return api.Client(
        base=os.environ.get("FLASH_PROTON_API_URL") or api.BASE_URL,
        app_version=str(found.get("app_version") or api.APP_VERSION),
        session=session, refresh=refresh)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _hv_headers(pending: Optional[dict]) -> dict:
    if not pending or pending.get("stage") != "verification":
        return {}
    return {
        "x-pm-human-verification-token": pending.get("token", ""),
        "x-pm-human-verification-token-type": pending.get("kinds", ""),
    }


def _result(needs: str, text: str, **more) -> dict:
    return {"needs": needs, "text": text, **more}


def sign_in(address: str, password: str, code: str = "",
            mailbox_password: str = "", restart: bool = False) -> dict:
    """Sign ADDRESS in. {"done": True, "address", "text"} once it is, or
    {"needs": "code" | "mailbox_password" | "verification", "text",
    "url"?} when it waits on the user, who answers by calling this
    again with the same password and what was asked for."""

    address = address.strip()
    if not address or "@" not in address:
        raise SignInError(f"{address!r} is not an email address.")
    if not password:
        raise SignInError("Proton needs the account's password to sign in.")
    if restart:
        store.drop_pending(address)
    pending = store.pending(address)
    client = _client()
    stage = (pending or {}).get("stage", "")

    if stage in ("", "verification"):
        hv = _hv_headers(pending)
        proving = False
        try:
            info = client.post("/auth/v4/info", {"Username": address},
                               headers=hv)
            proving = True
            proofs = srp.proofs(
                int(info.get("Version") or 0), password.encode(),
                str(info.get("Salt") or ""), str(info.get("Modulus") or ""),
                str(info.get("ServerEphemeral") or ""))
            auth = client.post("/auth/v4", {
                "Username": address,
                "ClientEphemeral": _b64(proofs.client_ephemeral),
                "ClientProof": _b64(proofs.client_proof),
                "SRPSession": info.get("SRPSession", ""),
            }, headers=hv)
        except srp.SRPError as exc:
            raise SignInError(str(exc)) from None
        except api.APIError as exc:
            if exc.code == api.HUMAN_VERIFICATION:
                link, token, kinds = api.verification_link(exc.details)
                store.save_pending(address, {
                    "stage": "verification", "token": token,
                    "kinds": kinds})
                return _result(
                    "verification",
                    "Proton wants to check that a person is signing in. "
                    "Open the link, finish the check there, then come back "
                    "and carry on.", url=link)
            # A proof that does not check out is a wrong password, said
            # with Proton's code for it or, by some servers, a bare 401.
            if exc.code == api.WRONG_PASSWORD or (
                    proving and exc.status == 401 and not exc.code):
                store.drop_pending(address)
                raise SignInError("Proton says the email or password is "
                                  "wrong.") from None
            if exc.code in (api.APP_VERSION_BAD, api.APP_VERSION_MISSING):
                raise SignInError(
                    "Proton turned away the app name Flash signs in with. "
                    "Set a different one in the extension's App version "
                    f"setting. Proton said: {exc}") from None
            raise SignInError(f"Proton would not sign in: {exc}") from None
        given = base64.b64decode(str(auth.get("ServerProof") or ""))
        if not hmac.compare_digest(given, proofs.expected_server_proof):
            raise SignInError("Proton's answer did not prove it was Proton, "
                              "so Flash stopped signing in.")
        pending = {
            "stage": "",
            "uid": auth.get("UID", ""),
            "access": auth.get("AccessToken", ""),
            "refresh": auth.get("RefreshToken", ""),
            "user_id": auth.get("UserID", ""),
            "two_factor": int((auth.get("2FA") or {}).get("Enabled") or 0),
            "password_mode": int(auth.get("PasswordMode") or 1),
        }
        if pending["two_factor"] == FIDO2_ONLY:
            _revoke(pending)
            store.drop_pending(address)
            raise SignInError(
                "This account's second step is a security key, which Flash "
                "cannot use. Add an authenticator app as a second step in "
                "Proton's settings, then try again.")
        if pending["two_factor"]:
            pending["stage"] = "code"
        elif pending["password_mode"] == TWO_PASSWORDS:
            pending["stage"] = "mailbox_password"
        else:
            pending["stage"] = "keys"
        store.save_pending(address, pending)
        stage = pending["stage"]

    session = {k: pending[k] for k in ("uid", "access", "refresh")}
    client = _client(session)

    if stage == "code":
        code = "".join(str(code or "").split())
        if not code:
            return _result("code", "Enter the code from your "
                           "authenticator app.")
        try:
            client.post("/auth/v4/2fa", {"TwoFactorCode": code})
        except api.APIError as exc:
            store.save_pending(address, pending)
            return _result("code", f"Proton did not take that code ({exc}). "
                           "Enter the code your authenticator app shows "
                           "now.")
        stage = "mailbox_password" \
            if pending["password_mode"] == TWO_PASSWORDS else "keys"
        pending["stage"] = stage
        store.save_pending(address, pending)

    if stage == "mailbox_password" and not mailbox_password:
        return _result("mailbox_password", "This account has a second "
                       "password for its mailbox. Enter it.")

    secret = mailbox_password if stage == "mailbox_password" else password
    try:
        keys = Keys.fetch(client, secret=secret)
    except SignInError as exc:
        if stage == "mailbox_password":
            return _result("mailbox_password", f"{exc} Enter the mailbox "
                           "password again.")
        raise
    except api.APIError as exc:
        raise SignInError(f"Proton would not hand over the account's keys: "
                          f"{exc}") from None
    found = keys.address(address)
    if found is None:
        listed = ", ".join(a.email for a in keys.addresses) or "none"
        _revoke(pending)
        store.drop_pending(address)
        raise SignInError(f"{address} is not one of this account's "
                          f"addresses ({listed}).")
    # Only what is secret goes in the vault, so each part can be taken out
    # of anything a tool says.
    store.save_session(address, {**session, "key_pass": keys.key_pass})
    store.drop_pending(address)
    return {"done": True, "address": found.email,
            "text": f"Signed in to Proton Mail as {found.email}."}


def _revoke(session: dict) -> None:
    try:
        _client({k: session.get(k, "") for k in ("uid", "access")}).delete(
            "/auth/v4")
    except api.APIError:
        pass


def sign_out(address: str) -> str:
    found = store.session(address)
    if found:
        _revoke(found)
    store.drop_session(address)
    return f"Signed out of Proton Mail as {address}."


# --- The keys ----------------------------------------------------------


@dataclass
class Address:
    id: str
    email: str
    name: str
    send: bool
    certs: list = field(default_factory=list)  # unlocked, primary first

    @property
    def signer(self) -> pgp.Cert:
        if not self.certs:
            raise SignInError(f"{self.email} has no key Flash could open.")
        return self.certs[0]


@dataclass
class Keys:
    key_pass: str
    user: list
    addresses: list

    @classmethod
    def fetch(cls, client: api.Client, secret: str = "",
              key_pass: str = "") -> Keys:
        """The account's keys, opened: with KEY_PASS as kept, or worked
        out from SECRET (the password, or the mailbox password)."""

        user = client.get("/core/v4/users").get("User") or {}
        user_keys = [k for k in user.get("Keys") or [] if k.get("Active",
                                                                1)]
        if not user_keys:
            raise SignInError("This account has no keys Flash can use.")
        primary = next((k for k in user_keys if k.get("Primary")),
                       user_keys[0])
        if not key_pass:
            salts = client.get("/core/v4/keys/salts").get("KeySalts") or []
            salt = next((s.get("KeySalt") for s in salts
                         if s.get("ID") == primary.get("ID")), "")
            if not salt:
                raise SignInError("Proton did not hand over the key's salt.")
            key_pass = srp.mailbox_password(
                secret.encode(), base64.b64decode(salt)).decode()
        certs = []
        for found in user_keys:
            try:
                cert = pgp.read_keys(found.get("PrivateKey") or "")[0]
                cert.unlock(key_pass)
            except pgp.PGPError as exc:
                if found is primary:
                    if "passphrase" in str(exc):
                        raise SignInError("That password does not open "
                                          "the mailbox's keys.") from None
                    raise SignInError(f"The account's key could not be "
                                      f"opened: {exc}") from None
                continue
            if found is primary:
                certs.insert(0, cert)
            else:
                certs.append(cert)
        addresses = []
        for entry in client.get("/core/v4/addresses").get("Addresses") or []:
            addresses.append(_address(entry, certs, key_pass))
        return cls(key_pass, certs, addresses)

    def address(self, email: str) -> Optional[Address]:
        wanted = email.strip().casefold()
        return next((a for a in self.addresses
                     if a.email.casefold() == wanted), None)

    def address_by_id(self, address_id: str) -> Optional[Address]:
        return next((a for a in self.addresses if a.id == address_id), None)

    def every_cert(self) -> list:
        return [c for a in self.addresses for c in a.certs] + self.user


def _address(entry: dict, user_certs: list, key_pass: str) -> Address:
    certs = []
    for key in entry.get("Keys") or []:
        if not key.get("Active", 1):
            continue
        try:
            cert = pgp.read_keys(key.get("PrivateKey") or "")[0]
            passphrase: bytes | str = key_pass
            token = key.get("Token")
            if token:
                passphrase = pgp.decrypt(token, user_certs)
                signature = key.get("Signature")
                if signature and not pgp.verify(passphrase, signature,
                                                user_certs):
                    # A token the account's own key did not sign is not
                    # trusted to open anything.
                    continue
            cert.unlock(passphrase)
        except pgp.PGPError:
            continue
        if key.get("Primary"):
            certs.insert(0, cert)
        else:
            certs.append(cert)
    return Address(
        id=str(entry.get("ID") or ""), email=str(entry.get("Email") or ""),
        name=str(entry.get("DisplayName") or ""),
        send=bool(entry.get("Send", 1)), certs=certs)


# --- A signed-in account -------------------------------------------------


class Account:
    """ADDRESS's session, ready to make requests and open its mail."""

    def __init__(self, address: str) -> None:
        self.address = address.strip()
        found = store.session(self.address)
        if not found or not found.get("uid"):
            raise SignInError(
                f"{self.address} is not signed in to Proton Mail. Sign in "
                "with /email connect, or Settings > Email.")
        self.kept = found
        self.client = _client(
            {k: found.get(k, "") for k in ("uid", "access", "refresh")},
            refresh=self._refresh)
        self._keys: Optional[Keys] = None

    def _refresh(self, client: api.Client) -> None:
        with store.locked(self.address):
            latest = store.session(self.address) or {}
            if latest.get("refresh") and \
                    latest.get("refresh") != client.session.get("refresh"):
                # Another program got a new pair first: use theirs.
                client.session = {k: latest.get(k, "")
                                  for k in ("uid", "access", "refresh")}
                self.kept = latest
                return
            try:
                fresh = client.refreshed()
            except api.APIError as exc:
                if isinstance(exc, api.SessionGone) or exc.status in (400,
                                                                      422):
                    store.drop_session(self.address)
                    raise api.SessionGone(
                        "The Proton session has ended. Sign in again with "
                        "/email connect, or Settings > Email.") from None
                raise
            client.session = fresh
            self.kept = {**latest, **fresh}
            store.save_session(self.address, self.kept)

    @property
    def keys(self) -> Keys:
        if self._keys is None:
            self._keys = Keys.fetch(self.client,
                                    key_pass=str(self.kept.get("key_pass")
                                                 or ""))
        return self._keys

    @property
    def me(self) -> Address:
        found = self.keys.address(self.address)
        if found is None:
            raise SignInError(f"{self.address} is no longer one of this "
                              "Proton account's addresses.")
        return found
