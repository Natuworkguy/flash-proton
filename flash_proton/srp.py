"""Proton's sign-in proof: SRP, the way Proton's own apps do it.

The password never goes to Proton. This proves it is known, with numbers
worked out from it and from what Proton sends back, and checks that
Proton's answer could only have come from Proton: the big number it
sends is signed with Proton's own key, and its proof of the session
has to match.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass
from typing import Optional

from . import bcrypt, pgp

BITS = 2048
SIZE = BITS // 8

# Proton's key for the number it signs in with (from Proton's own SRP
# library, go-srp).
MODULUS_KEY = """-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEXAHLgxYJKwYBBAHaRw8BAQdAFurWXXwjTemqjD7CXjXVyKf0of7n9Ctm
L8v9enkzggHNEnByb3RvbkBzcnAubW9kdWx1c8J3BBAWCgApBQJcAcuDBgsJ
BwgDAgkQNQWFxOlRjyYEFQgKAgMWAgECGQECGwMCHgEAAPGRAP9sauJsW12U
MnTQUZpsbJb53d0Wv55mZIIiJL2XulpWPQD/V6NglBd96lZKBmInSXX/kXat
Sv+y0io+LR8i2+jV+AbOOARcAcuDEgorBgEEAZdVAQUBAQdAeJHUz1c9+KfE
kSIgcBRE3WuXC4oj5a2/U3oASExGDW4DAQgHwmEEGBYIABMFAlwBy4MJEDUF
hcTpUY8mAhsMAAD/XQD8DxNI6E78meodQI+wLsrKLeHn32iLvUqJbVDhfWSU
WO4BAMcm1u02t4VKw++ttECPt+HUgPUq5pqQWe5Q2cW4TMsE
=Y4Mw
-----END PGP PUBLIC KEY BLOCK-----
"""


class SRPError(Exception):
    """Proton's side of the sign-in could not be trusted, or worked."""


@dataclass
class Proofs:
    client_ephemeral: bytes
    client_proof: bytes
    expected_server_proof: bytes


def _int(data: bytes) -> int:
    return int.from_bytes(data, "little")


def _bytes(number: int) -> bytes:
    return number.to_bytes(SIZE, "little")


def expand_hash(data: bytes) -> bytes:
    return b"".join(hashlib.sha512(data + bytes([n])).digest()
                    for n in range(4))


def modulus(signed: str) -> bytes:
    """The number in Proton's signed message, once its signature checks."""

    text, signature = pgp.read_clearsigned(signed)
    if not pgp.verify(text.encode(), signature, pgp.read_keys(MODULUS_KEY)):
        raise SRPError("Proton's sign-in number is not signed by Proton, so "
                       "Flash did not use it.")
    try:
        found = base64.b64decode(text.strip(), validate=True)
    except ValueError:
        raise SRPError("Proton's sign-in number is not readable") from None
    if len(found) != SIZE:
        raise SRPError("Proton's sign-in number is the wrong size")
    return found


def hash_password(version: int, password: bytes, salt: bytes,
                  number: bytes) -> bytes:
    if version not in (3, 4):
        raise SRPError(
            "This account signs in an older way. Sign in once on Proton's "
            "own site or app, which updates it, then try again.")
    setting = "$2y$10$" + bcrypt.b64encode(salt + b"proton")
    hashed = bcrypt.hashpw(password, setting).encode()
    return expand_hash(hashed + number)


def mailbox_password(password: bytes, salt: bytes) -> bytes:
    """The passphrase that opens the account's keys: bcrypt of the
    password with the key's salt, as Proton makes it."""

    setting = "$2y$10$" + bcrypt.b64encode(salt)
    return bcrypt.hashpw(password, setting)[29:].encode()


def _is_probably_prime(n: int, rounds: int = 10) -> bool:
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _check(server: int, n: int) -> None:
    if n.bit_length() != BITS or n % 8 != 3:
        raise SRPError("Proton's sign-in number is not one SRP can trust")
    if not 1 < server < n - 1:
        raise SRPError("Proton's sign-in answer is out of range")
    half = n >> 1
    if not _is_probably_prime(half) or pow(2, half, n) != n - 1:
        raise SRPError("Proton's sign-in number is not a safe prime")


def proofs(version: int, password: bytes, salt_b64: str, signed_modulus: str,
           server_ephemeral_b64: str,
           secret: Optional[int] = None) -> Proofs:
    """The proofs to sign in with, from what /auth/v4/info answered.
    SECRET is only for tests; a random one is made otherwise."""

    number = modulus(signed_modulus)
    try:
        salt = base64.b64decode(salt_b64, validate=True)
        server_bytes = base64.b64decode(server_ephemeral_b64, validate=True)
    except ValueError:
        raise SRPError("Proton's sign-in answer is not readable") from None
    n = _int(number)
    server = _int(server_bytes)
    _check(server, n)
    g = 2
    x = _int(hash_password(version, password, salt, number))
    k = _int(expand_hash(_bytes(g) + number)) % n
    if not 1 < k < n - 1:
        raise SRPError("Proton's sign-in number is not one SRP can trust")
    while secret is None or not BITS * 2 < secret < n - 1:
        secret = secrets.randbelow(n - 1)
    a = secret
    client = pow(g, a, n)
    client_bytes = _bytes(client)
    u = _int(expand_hash(client_bytes + _bytes(server)))
    if u == 0:
        raise SRPError("Proton's sign-in answer is not usable")
    base = (server - k * pow(g, x, n)) % n
    shared = _bytes(pow(base, (u * x + a) % (n - 1), n))
    client_proof = expand_hash(client_bytes + _bytes(server) + shared)
    server_proof = expand_hash(client_bytes + client_proof + shared)
    return Proofs(client_bytes, client_proof, server_proof)
