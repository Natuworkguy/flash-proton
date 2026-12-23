"""The part of OpenPGP that Proton Mail needs, on `cryptography`.

Proton keeps every message encrypted with OpenPGP, so reading one means
opening the account's keys and the message, and sending one means
encrypting it to each person it goes to. This does that much and no
more:

- keys: version 4, RSA, the 25519 curves (both the older and the newer
  way of writing them), unlocked with their passphrase;
- messages: a session key encrypted to a key, then the text, encrypted
  with an integrity check, maybe compressed;
- signatures: made with the address's key, and checked where a check
  matters (the number Proton signs in with, an address key's token).

Anything else, such as the newest key format, is refused by name
rather than guessed at.
"""

from __future__ import annotations

import base64
import bz2
import hashlib
import os
import struct
import time
import zlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    ed25519,
    padding,
    rsa,
    x25519,
)
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_wrap,
)

try:
    # Where newer versions of cryptography keep CFB, which OpenPGP uses.
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:  # older versions
    from cryptography.hazmat.primitives.ciphers.modes import CFB


class PGPError(Exception):
    """Something OpenPGP could not be read, opened or made."""


# Public key algorithms.
RSA_BOTH, RSA_ENCRYPT, RSA_SIGN = 1, 2, 3
ECDH, ECDSA, EDDSA_LEGACY = 18, 19, 22
X25519, X448, ED25519, ED448 = 25, 26, 27, 28

# Symmetric ciphers, by number: their key sizes.
AES_KEYS = {7: 16, 8: 24, 9: 32}
AES256 = 9

# Hashes, by number.
HASHES = {
    1: "md5", 2: "sha1", 3: "ripemd160", 8: "sha256", 9: "sha384",
    10: "sha512", 11: "sha224", 12: "sha3_256", 14: "sha3_512",
}
CRYPTO_HASHES = {
    2: hashes.SHA1, 8: hashes.SHA256, 9: hashes.SHA384, 10: hashes.SHA512,
    11: hashes.SHA224,
}
SHA256 = 8

OID_ED25519 = bytes.fromhex("2b06010401da470f01")
OID_CURVE25519 = bytes.fromhex("2b060104019755010501")

ENCRYPT_ALGOS = {RSA_BOTH, RSA_ENCRYPT, ECDH, X25519}
SIGN_ALGOS = {RSA_BOTH, RSA_SIGN, EDDSA_LEGACY, ED25519}

# Packet tags.
PKESK, SIGNATURE, SKESK, ONE_PASS = 1, 2, 3, 4
SECRET_KEY, PUBLIC_KEY, SECRET_SUBKEY = 5, 6, 7
COMPRESSED, SED, MARKER, LITERAL, TRUST = 8, 9, 10, 11, 12
USER_ID, PUBLIC_SUBKEY, USER_ATTRIBUTE, SEIPD, MDC = 13, 14, 17, 18, 19
PADDING = 21


# --- Armor -------------------------------------------------------------


def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def dearmor(text: str | bytes) -> bytes:
    """The bytes an armored block holds (the first, if there are more);
    bytes that are not armored are handed back as they are."""

    if isinstance(text, bytes):
        if not text.lstrip().startswith(b"-----BEGIN PGP"):
            return text
        text = text.decode("ascii", "replace")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    start = next((i for i, line in enumerate(lines)
                  if line.strip().startswith("-----BEGIN PGP")), None)
    if start is None:
        raise PGPError("not an armored OpenPGP block")
    i = start + 1
    # Headers ("Version: ..."), up to a blank line, when there are any.
    j = i
    while j < len(lines) and ":" in lines[j] and lines[j].strip():
        j += 1
    if j < len(lines) and not lines[j].strip():
        i = j + 1
    body: list[str] = []
    checksum = ""
    for line in lines[i:]:
        line = line.strip()
        if line.startswith("-----END PGP"):
            break
        if line.startswith("=") and len(line) == 5:
            checksum = line[1:]
            continue
        body.append(line)
    try:
        data = base64.b64decode("".join(body), validate=False)
    except ValueError as exc:
        raise PGPError(f"the armor is broken: {exc}") from None
    if checksum:
        try:
            given = int.from_bytes(base64.b64decode(checksum), "big")
        except ValueError:
            given = -1
        if given != _crc24(data):
            raise PGPError("the armor's checksum does not match")
    return data


def armor(data: bytes, kind: str = "MESSAGE") -> str:
    """DATA as an armored block of KIND (MESSAGE, SIGNATURE, ...)."""

    encoded = base64.b64encode(data).decode()
    lines = [encoded[i:i + 64] for i in range(0, len(encoded), 64)]
    crc = base64.b64encode(_crc24(data).to_bytes(3, "big")).decode()
    return (f"-----BEGIN PGP {kind}-----\n\n" + "\n".join(lines)
            + f"\n={crc}\n-----END PGP {kind}-----\n")


def read_clearsigned(text: str) -> tuple[str, bytes]:
    """The text a clearsigned message holds, as signed (its lines joined
    with CRLF, trailing spaces cut), and its signature's bytes."""

    lines = text.replace("\r\n", "\n").split("\n")
    try:
        start = lines.index("-----BEGIN PGP SIGNED MESSAGE-----")
        sig = lines.index("-----BEGIN PGP SIGNATURE-----", start)
    except ValueError:
        raise PGPError("not a clearsigned message") from None
    i = start + 1
    while i < sig and lines[i].strip():
        i += 1
    body = []
    for line in lines[i + 1:sig]:
        if line.startswith("- "):
            line = line[2:]
        body.append(line.rstrip(" \t"))
    end = next((k for k in range(len(lines) - 1, sig, -1)
                if lines[k].startswith("-----END PGP SIGNATURE-----")), None)
    if end is None:
        raise PGPError("the clearsigned message has no end")
    if any(line.strip() for line in lines[end + 1:]):
        raise PGPError("there is more after the clearsigned message")
    signature = dearmor("\n".join(lines[sig:end + 1]))
    return "\r\n".join(body), signature


# --- Packets -------------------------------------------------------------


@dataclass
class Packet:
    tag: int
    body: bytes


def _read_length(data: bytes, i: int) -> tuple[int, int, bool]:
    """(length, where the body starts, whether it is partial)."""

    first = data[i]
    if first < 192:
        return first, i + 1, False
    if first < 224:
        return ((first - 192) << 8) + data[i + 1] + 192, i + 2, False
    if first == 255:
        return struct.unpack(">I", data[i + 1:i + 5])[0], i + 5, False
    return 1 << (first & 0x1F), i + 1, True


def packets(data: bytes) -> list[Packet]:
    """Every packet in DATA, in order."""

    out: list[Packet] = []
    i = 0
    size = len(data)
    while i < size:
        head = data[i]
        if not head & 0x80:
            raise PGPError("this is not OpenPGP data")
        if head & 0x40:
            tag = head & 0x3F
            length, i, partial = _read_length(data, i + 1)
            if not partial:
                if i + length > size:
                    raise PGPError("a packet runs past the end of the data")
                body = data[i:i + length]
                i += length
            else:
                parts = []
                while partial:
                    parts.append(data[i:i + length])
                    i += length
                    length, i, partial = _read_length(data, i)
                parts.append(data[i:i + length])
                i += length
                body = b"".join(parts)
        else:
            tag = (head >> 2) & 0x0F
            kind = head & 3
            i += 1
            if kind == 3:
                body = data[i:]
                i = size
            else:
                width = (1, 2, 4)[kind]
                length = int.from_bytes(data[i:i + width], "big")
                i += width
                if i + length > size:
                    raise PGPError("a packet runs past the end of the data")
                body = data[i:i + length]
                i += length
        out.append(Packet(tag, body))
    return out


def packet(tag: int, body: bytes) -> bytes:
    """BODY as a packet of TAG, in the new format."""

    size = len(body)
    if size < 192:
        length = bytes([size])
    elif size < 8384:
        size -= 192
        length = bytes([(size >> 8) + 192, size & 0xFF])
    else:
        length = b"\xff" + struct.pack(">I", size)
    return bytes([0xC0 | tag]) + length + body


def _mpi(data: bytes, i: int) -> tuple[bytes, int]:
    bits = struct.unpack(">H", data[i:i + 2])[0]
    size = (bits + 7) // 8
    if i + 2 + size > len(data):
        raise PGPError("a number runs past the end of its packet")
    return data[i + 2:i + 2 + size], i + 2 + size


def mpi(value: bytes | int) -> bytes:
    """VALUE (big-endian bytes or a number) as an OpenPGP number."""

    if isinstance(value, int):
        value = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    value = value.lstrip(b"\0")
    bits = len(value) * 8 - (8 - value[0].bit_length()) if value else 0
    return struct.pack(">H", bits) + value


def _pad(value: bytes, size: int) -> bytes:
    if len(value) > size:
        raise PGPError("a number is longer than it can be")
    return b"\0" * (size - len(value)) + value


# --- Keys ----------------------------------------------------------------


@dataclass
class Key:
    """A key or subkey: its public half, and its secret once unlocked."""

    version: int
    created: int
    algo: int
    public: bytes  # the packet's public part, as fingerprinted
    fields: dict
    fingerprint: bytes
    subkey: bool
    secret_body: bytes = b""  # the secret part, as kept (maybe locked)
    secret: Optional[object] = None  # the private key, once unlocked
    flags: int = 0  # key flags, from its signature, when it has them

    @property
    def key_id(self) -> bytes:
        return self.fingerprint[-8:]

    @property
    def has_secret(self) -> bool:
        return bool(self.secret_body)

    def can_encrypt(self) -> bool:
        if self.algo not in ENCRYPT_ALGOS:
            return False
        return not self.flags or bool(self.flags & 0x0C)

    def can_sign(self) -> bool:
        if self.algo not in SIGN_ALGOS:
            return False
        return not self.flags or bool(self.flags & 0x02)


def _read_public(body: bytes, subkey: bool) -> tuple[Key, int]:
    version = body[0]
    if version == 6:
        raise PGPError("this key is in OpenPGP's newest format, which "
                       "Flash cannot open yet")
    if version != 4:
        raise PGPError(f"keys of version {version} are not supported")
    created = struct.unpack(">I", body[1:5])[0]
    algo = body[5]
    i = 6
    fields: dict = {}
    if algo in (RSA_BOTH, RSA_ENCRYPT, RSA_SIGN):
        fields["n"], i = _mpi(body, i)
        fields["e"], i = _mpi(body, i)
    elif algo in (ECDH, ECDSA, EDDSA_LEGACY):
        size = body[i]
        fields["oid"] = body[i + 1:i + 1 + size]
        i += 1 + size
        fields["point"], i = _mpi(body, i)
        if algo == ECDH:
            size = body[i]
            params = body[i + 1:i + 1 + size]
            if size < 3:
                raise PGPError("an encryption key has no key settings")
            fields["kdf_hash"], fields["kdf_cipher"] = params[1], params[2]
            i += 1 + size
    elif algo in (X25519, ED25519):
        fields["point"] = body[i:i + 32]
        i += 32
    elif algo == X448:
        i += 56
    elif algo == ED448:
        i += 57
    else:
        # A key of a kind this cannot use: kept, but never used.
        i = len(body)
    public = body[:i]
    fingerprint = hashlib.sha1(
        b"\x99" + struct.pack(">H", len(public)) + public).digest()
    return Key(version, created, algo, public, fields, fingerprint,
               subkey), i


def _s2k(spec: bytes, i: int) -> tuple[dict, int]:
    kind = spec[i]
    found: dict = {"type": kind}
    if kind == 0:
        found["hash"] = spec[i + 1]
        return found, i + 2
    if kind == 1:
        found["hash"] = spec[i + 1]
        found["salt"] = spec[i + 2:i + 10]
        return found, i + 10
    if kind == 3:
        found["hash"] = spec[i + 1]
        found["salt"] = spec[i + 2:i + 10]
        coded = spec[i + 10]
        found["count"] = (16 + (coded & 15)) << ((coded >> 4) + 6)
        return found, i + 11
    if kind == 4:
        found["salt"] = spec[i + 1:i + 17]
        found["passes"] = spec[i + 17]
        found["parallelism"] = spec[i + 18]
        found["memory"] = spec[i + 19]
        return found, i + 20
    raise PGPError(f"keys locked the way {kind} are not supported")


def _derive(s2k: dict, passphrase: bytes, size: int) -> bytes:
    if s2k["type"] == 4:
        try:
            from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        except ImportError:
            raise PGPError("this key needs Argon2, which this Python's "
                           "cryptography does not have") from None
        return Argon2id(
            salt=s2k["salt"], length=size, iterations=s2k["passes"],
            lanes=s2k["parallelism"],
            memory_cost=1 << (s2k["memory"] - 10),
        ).derive(passphrase)
    name = HASHES.get(s2k["hash"])
    if name is None:
        raise PGPError("a key is locked with a hash this does not know")
    out = b""
    preload = 0
    while len(out) < size:
        h = hashlib.new(name)
        h.update(b"\0" * preload)
        if s2k["type"] == 0:
            h.update(passphrase)
        else:
            data = s2k["salt"] + passphrase
            if s2k["type"] == 1:
                h.update(data)
            else:
                count = max(s2k["count"], len(data))
                whole, rest = divmod(count, len(data))
                # In pieces, so a key hashed many millions of times does
                # not need it all in memory at once.
                chunk = data * max(1, 65536 // len(data))
                each = len(chunk) // len(data)
                while whole >= each:
                    h.update(chunk)
                    whole -= each
                h.update(data * whole + data[:rest])
        out += h.digest()
        preload += 1
    return out[:size]


def _cfb(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    cipher = Cipher(algorithms.AES(key), CFB(iv))
    worker = cipher.encryptor() if encrypt else cipher.decryptor()
    return worker.update(data) + worker.finalize()


def _unlock(key: Key, passphrase: bytes) -> None:
    body = key.secret_body
    usage = body[0]
    i = 1
    if usage == 0:
        clear = body[1:]
        if len(clear) < 2 or \
                sum(clear[:-2]) & 0xFFFF != int.from_bytes(clear[-2:], "big"):
            raise PGPError("a key's secret is damaged")
        clear = clear[:-2]
    elif usage in (254, 255):
        cipher = body[1]
        size = AES_KEYS.get(cipher)
        if size is None:
            raise PGPError("a key is locked with a cipher this does not know")
        s2k, i = _s2k(body, 2)
        iv = body[i:i + 16]
        locked = body[i + 16:]
        opened = _cfb(_derive(s2k, passphrase, size), iv, locked, False)
        if usage == 254:
            clear, check = opened[:-20], opened[-20:]
            if hashlib.sha1(clear).digest() != check:
                raise PGPError("wrong passphrase for the key")
        else:
            clear, check = opened[:-2], opened[-2:]
            if sum(clear) & 0xFFFF != int.from_bytes(check, "big"):
                raise PGPError("wrong passphrase for the key")
    elif usage == 253:
        raise PGPError("this key is locked in OpenPGP's newest way, which "
                       "Flash cannot open yet")
    else:
        raise PGPError("this key is locked in a way this does not know")
    key.secret = _private(key, clear)


def _private(key: Key, clear: bytes):
    algo = key.algo
    if algo in (RSA_BOTH, RSA_ENCRYPT, RSA_SIGN):
        d, i = _mpi(clear, 0)
        p, i = _mpi(clear, i)
        q, i = _mpi(clear, i)
        n = int.from_bytes(key.fields["n"], "big")
        e = int.from_bytes(key.fields["e"], "big")
        d_, p_, q_ = (int.from_bytes(v, "big") for v in (d, p, q))
        numbers = rsa.RSAPrivateNumbers(
            p=p_, q=q_, d=d_, dmp1=d_ % (p_ - 1), dmq1=d_ % (q_ - 1),
            iqmp=pow(q_, -1, p_),
            public_numbers=rsa.RSAPublicNumbers(e, n))
        return numbers.private_key()
    if algo == ECDH:
        if key.fields.get("oid") != OID_CURVE25519:
            raise PGPError("only curve 25519 encryption keys are supported")
        scalar, _ = _mpi(clear, 0)
        # Kept as a number, the reverse of how X25519 writes it.
        return x25519.X25519PrivateKey.from_private_bytes(
            _pad(scalar, 32)[::-1])
    if algo == EDDSA_LEGACY:
        if key.fields.get("oid") != OID_ED25519:
            raise PGPError("only Ed25519 signing keys are supported")
        seed, _ = _mpi(clear, 0)
        return ed25519.Ed25519PrivateKey.from_private_bytes(_pad(seed, 32))
    if algo == X25519:
        return x25519.X25519PrivateKey.from_private_bytes(clear[:32])
    if algo == ED25519:
        return ed25519.Ed25519PrivateKey.from_private_bytes(clear[:32])
    raise PGPError(f"keys of algorithm {algo} are not supported")


@dataclass
class Cert:
    """A whole key as Proton hands it over: a primary key, its user IDs
    and its subkeys."""

    primary: Key
    subkeys: list = field(default_factory=list)
    user_ids: list = field(default_factory=list)

    @property
    def keys(self) -> list:
        return [self.primary, *self.subkeys]

    def unlock(self, passphrase: bytes | str) -> Cert:
        if isinstance(passphrase, str):
            passphrase = passphrase.encode()
        for key in self.keys:
            if key.has_secret and key.secret is None:
                _unlock(key, passphrase)
        return self

    def encryption_key(self) -> Key:
        for key in [*self.subkeys, self.primary]:
            if key.can_encrypt():
                return key
        raise PGPError("this key cannot be encrypted to")

    def signing_key(self) -> Key:
        for key in [self.primary, *self.subkeys]:
            if key.can_sign() and key.secret is not None:
                return key
        raise PGPError("this key cannot sign, or is not unlocked")


def _flags_of(sig_body: bytes) -> int:
    try:
        sig = Signature.read(sig_body)
    except PGPError:
        return 0
    found = sig.hashed.get(27)
    return found[0] if found else 0


def read_keys(data: str | bytes) -> list[Cert]:
    """Every key in DATA, armored or not, public or secret."""

    found: list[Cert] = []
    current: Optional[Key] = None
    for pkt in packets(dearmor(data)):
        if pkt.tag in (PUBLIC_KEY, SECRET_KEY, PUBLIC_SUBKEY, SECRET_SUBKEY):
            subkey = pkt.tag in (PUBLIC_SUBKEY, SECRET_SUBKEY)
            try:
                key, end = _read_public(pkt.body, subkey)
            except PGPError:
                if not subkey:
                    raise
                current = None
                continue
            if pkt.tag in (SECRET_KEY, SECRET_SUBKEY):
                key.secret_body = pkt.body[end:]
            if subkey:
                if found:
                    found[-1].subkeys.append(key)
            else:
                found.append(Cert(key))
            current = key
        elif pkt.tag == USER_ID and found:
            found[-1].user_ids.append(pkt.body.decode("utf-8", "replace"))
        elif pkt.tag == SIGNATURE and current is not None:
            flags = _flags_of(pkt.body)
            if flags and (current.subkey or not current.flags):
                current.flags = flags
    if not found:
        raise PGPError("there is no key in this")
    return found


# --- Signatures ----------------------------------------------------------


def _subpackets(data: bytes) -> dict:
    found: dict = {}
    i = 0
    while i < len(data):
        length, i, _ = _read_length(data, i)
        if length == 0 or i + length > len(data):
            break
        kind = data[i] & 0x7F
        found.setdefault(kind, data[i + 1:i + length])
        i += length
    return found


def _subpacket(kind: int, body: bytes) -> bytes:
    size = len(body) + 1
    if size < 192:
        length = bytes([size])
    else:
        length = b"\xff" + struct.pack(">I", size)
    return length + bytes([kind]) + body


@dataclass
class Signature:
    version: int
    kind: int
    algo: int
    hash_algo: int
    hashed_area: bytes  # version through hashed subpackets, as hashed
    hashed: dict
    unhashed: dict
    left16: bytes
    values: list

    @classmethod
    def read(cls, body: bytes) -> Signature:
        version = body[0]
        if version != 4:
            raise PGPError(f"signatures of version {version} are not "
                           "supported")
        kind, algo, hash_algo = body[1], body[2], body[3]
        size = struct.unpack(">H", body[4:6])[0]
        hashed = body[6:6 + size]
        i = 6 + size
        unsize = struct.unpack(">H", body[i:i + 2])[0]
        unhashed = body[i + 2:i + 2 + unsize]
        i += 2 + unsize
        left16 = body[i:i + 2]
        i += 2
        values = []
        if algo == ED25519:
            values.append(body[i:i + 64])
        else:
            while i < len(body):
                value, i = _mpi(body, i)
                values.append(value)
        return cls(version, kind, algo, hash_algo, body[:6 + size],
                   _subpackets(hashed), _subpackets(unhashed), left16,
                   values)

    @property
    def issuer(self) -> bytes:
        found = self.hashed.get(33) or self.unhashed.get(33)
        if found and found[0] == 4:
            return found[1:][-8:]
        return self.hashed.get(16) or self.unhashed.get(16) or b""

    def digest(self, data: bytes) -> bytes:
        name = HASHES.get(self.hash_algo)
        if name is None or self.hash_algo == 1:
            raise PGPError("the signature uses a hash this does not trust")
        h = hashlib.new(name)
        if self.kind == 1:
            data = _canonical(data)
        h.update(data)
        h.update(self.hashed_area)
        h.update(b"\x04\xff" + struct.pack(">I", len(self.hashed_area)))
        return h.digest()


def _canonical(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def verify(data: bytes, signature: bytes, certs: Iterable[Cert]) -> bool:
    """Whether one of SIGNATURE's signatures over DATA is good and made
    by a key in CERTS."""

    certs = list(certs)
    for pkt in packets(dearmor(signature)):
        if pkt.tag != SIGNATURE:
            continue
        try:
            sig = Signature.read(pkt.body)
        except PGPError:
            continue
        if sig.kind not in (0, 1):
            continue
        issuer = sig.issuer
        for cert in certs:
            for key in cert.keys:
                if issuer and key.key_id != issuer:
                    continue
                if _check(key, sig, data):
                    return True
    return False


def _check(key: Key, sig: Signature, data: bytes) -> bool:
    if sig.algo != key.algo:
        return False
    try:
        digest = sig.digest(data)
    except PGPError:
        return False
    if digest[:2] != sig.left16:
        return False
    try:
        if key.algo == EDDSA_LEGACY and len(sig.values) == 2:
            public = ed25519.Ed25519PublicKey.from_public_bytes(
                key.fields["point"][1:])
            public.verify(_pad(sig.values[0], 32)
                          + _pad(sig.values[1], 32), digest)
            return True
        if key.algo == ED25519:
            public = ed25519.Ed25519PublicKey.from_public_bytes(
                key.fields["point"])
            public.verify(sig.values[0], digest)
            return True
        if key.algo in (RSA_BOTH, RSA_SIGN):
            public = rsa.RSAPublicNumbers(
                int.from_bytes(key.fields["e"], "big"),
                int.from_bytes(key.fields["n"], "big")).public_key()
            size = (public.key_size + 7) // 8
            public.verify(_pad(sig.values[0], size), digest,
                          padding.PKCS1v15(),
                          Prehashed(CRYPTO_HASHES[sig.hash_algo]()))
            return True
    except Exception:  # noqa: BLE001  (any failure is a bad signature)
        return False
    return False


def sign(data: bytes, signer: Cert, kind: int = 0,
         when: Optional[int] = None) -> bytes:
    """A signature packet over DATA by SIGNER's signing key."""

    key = signer.signing_key()
    when = int(time.time()) if when is None else when
    hashed = (_subpacket(2, struct.pack(">I", when))
              + _subpacket(33, b"\x04" + key.fingerprint))
    unhashed = _subpacket(16, key.key_id)
    area = (bytes([4, kind, key.algo, SHA256])
            + struct.pack(">H", len(hashed)) + hashed)
    sig = Signature(4, kind, key.algo, SHA256, area, {}, {}, b"", [])
    digest = sig.digest(data)
    if key.algo == EDDSA_LEGACY:
        raw = key.secret.sign(digest)  # type: ignore[union-attr]
        values = mpi(raw[:32]) + mpi(raw[32:])
    elif key.algo == ED25519:
        values = key.secret.sign(digest)  # type: ignore[union-attr]
    else:
        raw = key.secret.sign(  # type: ignore[union-attr]
            digest, padding.PKCS1v15(), Prehashed(hashes.SHA256()))
        values = mpi(raw)
    return packet(SIGNATURE, area + struct.pack(">H", len(unhashed))
                  + unhashed + digest[:2] + values)


# --- Session keys --------------------------------------------------------


def _checksum(key: bytes) -> bytes:
    return struct.pack(">H", sum(key) & 0xFFFF)


def _ecdh_kek(key: Key, shared: bytes) -> bytes:
    fields = key.fields
    size = AES_KEYS.get(fields["kdf_cipher"])
    name = HASHES.get(fields["kdf_hash"])
    if size is None or name is None:
        raise PGPError("an encryption key uses settings this does not know")
    params = (bytes([len(fields["oid"])]) + fields["oid"] + bytes([ECDH])
              + bytes([3, 1, fields["kdf_hash"], fields["kdf_cipher"]])
              + b"Anonymous Sender    " + key.fingerprint)
    return hashlib.new(name, b"\0\0\0\1" + shared + params).digest()[:size]


def _x25519_kek(ephemeral: bytes, recipient: bytes, shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=16, salt=None,
                info=b"OpenPGP X25519").derive(ephemeral + recipient + shared)


def encrypt_session_key(cert_or_key, algo: int, session: bytes) -> bytes:
    """A packet holding SESSION (a key for cipher ALGO), encrypted to a
    key (or a whole key's encryption subkey)."""

    key = cert_or_key.encryption_key() if isinstance(cert_or_key, Cert) \
        else cert_or_key
    head = bytes([3]) + key.key_id + bytes([key.algo])
    if key.algo in (RSA_BOTH, RSA_ENCRYPT):
        public = rsa.RSAPublicNumbers(
            int.from_bytes(key.fields["e"], "big"),
            int.from_bytes(key.fields["n"], "big")).public_key()
        message = bytes([algo]) + session + _checksum(session)
        return packet(PKESK, head + mpi(public.encrypt(
            message, padding.PKCS1v15())))
    if key.algo == ECDH:
        if key.fields.get("oid") != OID_CURVE25519:
            raise PGPError("only curve 25519 encryption keys are supported")
        ephemeral = x25519.X25519PrivateKey.generate()
        theirs = x25519.X25519PublicKey.from_public_bytes(
            key.fields["point"][1:])
        shared = ephemeral.exchange(theirs)
        message = bytes([algo]) + session + _checksum(session)
        pad = 8 - len(message) % 8
        message += bytes([pad]) * pad
        wrapped = aes_key_wrap(_ecdh_kek(key, shared), message)
        point = b"\x40" + ephemeral.public_key().public_bytes_raw()
        return packet(PKESK, head + mpi(point) + bytes([len(wrapped)])
                      + wrapped)
    if key.algo == X25519:
        ephemeral = x25519.X25519PrivateKey.generate()
        mine = ephemeral.public_key().public_bytes_raw()
        theirs = x25519.X25519PublicKey.from_public_bytes(
            key.fields["point"])
        shared = ephemeral.exchange(theirs)
        wrapped = aes_key_wrap(
            _x25519_kek(mine, key.fields["point"], shared), session)
        return packet(PKESK, head + mine + bytes([len(wrapped) + 1, algo])
                      + wrapped)
    raise PGPError("this key cannot be encrypted to")


def _open_session(key: Key, pkesk: bytes) -> tuple[int, bytes]:
    algo = pkesk[9]
    body = pkesk[10:]
    if key.secret is None:
        raise PGPError("the key for this message is not unlocked")
    if algo in (RSA_BOTH, RSA_ENCRYPT):
        value, _ = _mpi(body, 0)
        size = (key.secret.key_size + 7) // 8  # type: ignore[union-attr]
        message = key.secret.decrypt(  # type: ignore[union-attr]
            _pad(value, size), padding.PKCS1v15())
    elif algo == ECDH:
        point, i = _mpi(body, 0)
        wrapped = body[i + 1:i + 1 + body[i]]
        theirs = x25519.X25519PublicKey.from_public_bytes(point[1:])
        shared = key.secret.exchange(theirs)  # type: ignore[union-attr]
        try:
            message = aes_key_unwrap(_ecdh_kek(key, shared), wrapped)
        except InvalidUnwrap:
            raise PGPError("the message's key would not open") from None
        pad = message[-1]
        if not 1 <= pad <= 8 or message[-pad:] != bytes([pad]) * pad:
            raise PGPError("the message's key is damaged")
        message = message[:-pad]
    elif algo == X25519:
        ephemeral = body[:32]
        size = body[32]
        cipher = body[33]
        wrapped = body[34:33 + size]
        theirs = x25519.X25519PublicKey.from_public_bytes(ephemeral)
        shared = key.secret.exchange(theirs)  # type: ignore[union-attr]
        try:
            session = aes_key_unwrap(
                _x25519_kek(ephemeral, key.fields["point"], shared), wrapped)
        except InvalidUnwrap:
            raise PGPError("the message's key would not open") from None
        return cipher, session
    else:
        raise PGPError("the message is encrypted to a kind of key this "
                       "does not know")
    cipher, session, check = message[0], message[1:-2], message[-2:]
    if _checksum(session) != check:
        raise PGPError("the message's key is damaged")
    return cipher, session


def decrypt_session_key(data: bytes, certs: Iterable[Cert]) -> tuple[int,
                                                                     bytes]:
    """(cipher, session key) from the first key packet in DATA that one
    of CERTS' unlocked keys opens."""

    certs = list(certs)
    tried = False
    for pkt in packets(dearmor(data)):
        if pkt.tag != PKESK:
            continue
        if pkt.body[0] != 3:
            raise PGPError("this message is encrypted in OpenPGP's newest "
                           "way, which Flash cannot open yet")
        tried = True
        wanted = pkt.body[1:9]
        for cert in certs:
            for key in cert.keys:
                if key.secret is None:
                    continue
                if wanted not in (key.key_id, b"\0" * 8):
                    continue
                try:
                    return _open_session(key, pkt.body)
                except (PGPError, ValueError):
                    continue
    if not tried:
        raise PGPError("the message holds no key to open it with")
    raise PGPError("none of this account's keys opens the message")


# --- Messages ------------------------------------------------------------


def decrypt_data(data: bytes, cipher: int, session: bytes) -> bytes:
    """What the encrypted data packet in DATA holds, opened with SESSION:
    the literal data inside (decompressed, signatures left out)."""

    for pkt in packets(data):
        if pkt.tag == SEIPD:
            return _literal(_open_seipd(pkt.body, cipher, session))
        if pkt.tag == SED:
            raise PGPError("this message has no integrity check, so it is "
                           "not opened")
    raise PGPError("there is no encrypted data in the message")


def _open_seipd(body: bytes, cipher: int, session: bytes) -> bytes:
    if body[0] == 2:
        raise PGPError("this message is encrypted in OpenPGP's newest "
                       "way, which Flash cannot open yet")
    if body[0] != 1:
        raise PGPError("encrypted data of an unknown version")
    if AES_KEYS.get(cipher) != len(session):
        raise PGPError("the message uses a cipher this does not know")
    clear = _cfb(session, b"\0" * 16, body[1:], False)
    if clear[16:18] != clear[14:16]:
        raise PGPError("the message's key is wrong")
    if len(clear) < 40 or clear[-22:-20] != b"\xd3\x14" or \
            hashlib.sha1(clear[:-20]).digest() != clear[-20:]:
        raise PGPError("the message was changed on its way")
    return clear[18:-22]


def _literal(data: bytes, depth: int = 0) -> bytes:
    if depth > 4:
        raise PGPError("the message is nested too deep")
    for pkt in packets(data):
        if pkt.tag == LITERAL:
            name = pkt.body[1]
            return pkt.body[2 + name + 4:]
        if pkt.tag == COMPRESSED:
            how = pkt.body[0]
            rest = pkt.body[1:]
            if how == 0:
                inner = rest
            elif how == 1:
                inner = zlib.decompress(rest, -15)
            elif how == 2:
                inner = zlib.decompress(rest)
            elif how == 3:
                inner = bz2.decompress(rest)
            else:
                raise PGPError("the message is compressed in a way this "
                               "does not know")
            return _literal(inner, depth + 1)
    raise PGPError("the message holds no text")


def decrypt(data: str | bytes, certs: Iterable[Cert]) -> bytes:
    """An encrypted message, armored or not, opened with CERTS."""

    raw = dearmor(data)
    certs = list(certs)
    cipher, session = decrypt_session_key(raw, certs)
    rest = b"".join(packet(p.tag, p.body) for p in packets(raw)
                    if p.tag in (SEIPD, SED))
    return decrypt_data(rest, cipher, session)


def _one_pass(key: Key, kind: int) -> bytes:
    return packet(ONE_PASS, bytes([3, kind, SHA256, key.algo]) + key.key_id
                  + b"\x01")


def encrypt_data(data: bytes, session: bytes,
                 signer: Optional[Cert] = None) -> bytes:
    """DATA as an encrypted data packet, under SESSION (an AES-256 key),
    signed by SIGNER when there is one."""

    when = int(time.time())
    literal = packet(LITERAL, b"b\0" + struct.pack(">I", when) + data)
    if signer is not None:
        key = signer.signing_key()
        inner = (_one_pass(key, 0) + literal
                 + sign(data, signer, 0, when))
    else:
        inner = literal
    prefix = os.urandom(16)
    prefix += prefix[-2:]
    clear = prefix + inner + b"\xd3\x14"
    clear += hashlib.sha1(clear).digest()
    return packet(SEIPD, b"\x01" + _cfb(session, b"\0" * 16, clear, True))


def new_session() -> bytes:
    return os.urandom(32)


def encrypt(data: bytes, recipients: Iterable[Cert],
            signer: Optional[Cert] = None) -> bytes:
    """DATA encrypted to every key in RECIPIENTS, signed by SIGNER."""

    session = new_session()
    keys = b"".join(encrypt_session_key(cert, AES256, session)
                    for cert in recipients)
    return keys + encrypt_data(data, session, signer)
