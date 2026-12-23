"""Where a Proton session is kept: in Flash's vault, out of sight.

The vault encrypts what it keeps with a key in the system's keychain.
What this keeps there is the session's tokens and the passphrase that
opens the account's keys (worked out from the password, never the
password itself), kept apart from the secrets the model can name, so it
never sees or uses them and they are taken out of anything a tool says.
The password is used while signing in, then dropped.

A sign-in that waits on the user (a code from their authenticator app,
their mailbox password, a check that they are a person) keeps its
half-made session for ten minutes, the same way.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Optional

OWNER = "proton"
PENDING_SECONDS = 600
HERE = Path(os.environ.get("FLASH_EXTENSION_DIR") or
            Path(__file__).resolve().parent.parent)


class StoreError(Exception):
    """The session could not be kept or read."""


def _vault():
    try:
        from flash import vault
    except ImportError:
        raise StoreError("This has to run from Flash, which keeps the "
                         "session in its vault.") from None
    if not hasattr(vault, "keep"):
        raise StoreError("This needs a newer Flash: update it with "
                         "flash update, then try again.")
    return vault


def _name(address: str, kind: str = "session") -> str:
    return f"{kind}:{address.strip().casefold()}"


def _get(name: str) -> Optional[dict]:
    try:
        found = _vault().kept(OWNER, name)
    except StoreError:
        raise
    except Exception as exc:  # noqa: BLE001  (the keychain said no)
        raise StoreError(f"Flash's vault could not be read: {exc}") from None
    if not found:
        return None
    try:
        data = json.loads(found)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _put(name: str, data: Optional[dict]) -> None:
    vault = _vault()
    try:
        if data is None:
            vault.unkeep(OWNER, name)
        else:
            vault.keep(OWNER, name, json.dumps(data))
    except Exception as exc:  # noqa: BLE001
        raise StoreError(f"Flash's vault could not keep the session: "
                         f"{exc}") from None


def session(address: str) -> Optional[dict]:
    return _get(_name(address))


def save_session(address: str, data: dict) -> None:
    _put(_name(address), data)


def drop_session(address: str) -> None:
    _put(_name(address), None)
    _put(_name(address, "pending"), None)


def pending(address: str) -> Optional[dict]:
    found = _get(_name(address, "pending"))
    if found and time.time() - float(found.get("at") or 0) < PENDING_SECONDS:
        return found
    if found:
        _put(_name(address, "pending"), None)
    return None


def save_pending(address: str, data: dict) -> None:
    _put(_name(address, "pending"), {**data, "at": time.time()})


def drop_pending(address: str) -> None:
    _put(_name(address, "pending"), None)


# --- A lock, so two programs do not refresh one session at once ---------


def _lock_path(address: str) -> Path:
    digest = hashlib.sha256(address.casefold().encode()).hexdigest()[:16]
    return HERE / ".state" / f"lock-{digest}"


@contextlib.contextmanager
def locked(address: str, wait: float = 20.0) -> Iterator[None]:
    path = _lock_path(address)
    path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.time() + wait
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            break
        except FileExistsError:
            # A lock left by a program that died is taken after a minute.
            with contextlib.suppress(OSError):
                if time.time() - path.stat().st_mtime > 60:
                    path.unlink()
                    continue
            if time.time() > deadline:
                raise StoreError("Another Flash program is busy with this "
                                 "Proton session; try again.") from None
            time.sleep(0.1)
    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            path.unlink()
