"""bcrypt, as Proton signs in with it.

Proton hashes the password with bcrypt before it ever leaves this
computer, both to prove it at sign-in and to open the mail keys. The
`bcrypt` package does it fastest, so it is used when the Python Flash
runs on has it; otherwise this module's own copy does it, in plain
Python, which takes some seconds. It runs only while signing in.

Blowfish's starting tables are the hex digits of pi, worked out here
rather than written out.
"""

from __future__ import annotations

import functools

ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_INDEX = {c: i for i, c in enumerate(ALPHABET)}
MASK = 0xFFFFFFFF


def b64encode(data: bytes) -> str:
    """DATA in bcrypt's base64 (its own alphabet, no padding)."""

    out = []
    bits = 0
    count = 0
    for byte in data:
        bits = (bits << 8) | byte
        count += 8
        while count >= 6:
            count -= 6
            out.append(ALPHABET[(bits >> count) & 63])
    if count:
        out.append(ALPHABET[(bits << (6 - count)) & 63])
    return "".join(out)


def b64decode(text: str, size: int) -> bytes:
    """The first SIZE bytes TEXT holds, in bcrypt's base64."""

    out = bytearray()
    bits = 0
    count = 0
    for char in text:
        if char not in _INDEX:
            raise ValueError(f"{char!r} is not in bcrypt's base64")
        bits = (bits << 6) | _INDEX[char]
        count += 6
        if count >= 8:
            count -= 8
            out.append((bits >> count) & 255)
            if len(out) == size:
                break
    if len(out) < size:
        raise ValueError("too short")
    return bytes(out)


@functools.lru_cache(maxsize=1)
def _pi_words() -> tuple[int, ...]:
    """The 1042 32-bit words of pi's hex fraction Blowfish starts from."""

    digits = 1042 * 8
    bits = digits * 4 + 64
    one = 1 << bits

    def arctan(inverse: int) -> int:
        total = term = one // inverse
        square = inverse * inverse
        n = 1
        while term:
            term //= square
            n += 2
            total += -(term // n) if n % 4 == 3 else term // n
        return total

    pi = 16 * arctan(5) - 4 * arctan(239)
    fraction = (pi - 3 * one) >> 64
    return tuple(
        (fraction >> (32 * (1041 - i))) & MASK for i in range(1042)
    )


def _words(data: bytes, count: int) -> list[int]:
    """COUNT words taken from DATA in turn, going round it again."""

    out = []
    j = 0
    size = len(data)
    for _ in range(count):
        word = 0
        for _ in range(4):
            word = (word << 8) | data[j]
            j = (j + 1) % size
        out.append(word)
    return out


def _encipher(p, s0, s1, s2, s3, left, right):
    for i in range(0, 16, 2):
        left ^= p[i]
        right ^= ((((s0[left >> 24] + s1[(left >> 16) & 255]) & MASK)
                   ^ s2[(left >> 8) & 255]) + s3[left & 255]) & MASK
        right ^= p[i + 1]
        left ^= ((((s0[right >> 24] + s1[(right >> 16) & 255]) & MASK)
                  ^ s2[(right >> 8) & 255]) + s3[right & 255]) & MASK
    return right ^ p[17], left ^ p[16]


def _expand(p, boxes, key_words, salt_words):
    """Blowfish's key schedule, mixing in KEY_WORDS and, cycling, the
    SALT_WORDS (all zero when it is None)."""

    for i in range(18):
        p[i] ^= key_words[i]
    s0, s1, s2, s3 = boxes
    left = right = 0
    k = 0
    salted = salt_words is not None
    for i in range(0, 18, 2):
        if salted:
            left ^= salt_words[k]
            right ^= salt_words[k + 1]
            k ^= 2
        left, right = _encipher(p, s0, s1, s2, s3, left, right)
        p[i] = left
        p[i + 1] = right
    for box in boxes:
        for i in range(0, 256, 2):
            if salted:
                left ^= salt_words[k]
                right ^= salt_words[k + 1]
                k ^= 2
            left, right = _encipher(p, s0, s1, s2, s3, left, right)
            box[i] = left
            box[i + 1] = right


def _raw(password: bytes, salt: bytes, cost: int) -> bytes:
    words = _pi_words()
    p = list(words[:18])
    boxes = [list(words[18 + 256 * n:18 + 256 * (n + 1)]) for n in range(4)]
    key = _words(password, 18)
    salt_words = _words(salt, 4)
    salt_key = _words(salt, 18)
    _expand(p, boxes, key, salt_words)
    for _ in range(1 << cost):
        _expand(p, boxes, key, None)
        _expand(p, boxes, salt_key, None)
    text = _words(b"OrpheanBeholderScryDoubt", 6)
    s0, s1, s2, s3 = boxes
    for i in range(0, 6, 2):
        left, right = text[i], text[i + 1]
        for _ in range(64):
            left, right = _encipher(p, s0, s1, s2, s3, left, right)
        text[i], text[i + 1] = left, right
    return b"".join(w.to_bytes(4, "big") for w in text)


def hashpw(password: bytes, setting: str) -> str:
    """bcrypt of PASSWORD with SETTING, "$2y$NN$" and a 22 character
    salt: the whole 60 character hash."""

    parts = setting.split("$")
    if len(parts) != 4 or parts[1] not in ("2a", "2b", "2y") or \
            not parts[2].isdigit() or len(parts[3]) < 22:
        raise ValueError("not a bcrypt setting")
    cost = int(parts[2])
    # The hash keeps the salt's 22 characters as they were given, as
    # Proton's bcrypt does: when the salt was made from more than 16
    # bytes, its last character is not what the 16 bytes would give.
    given = parts[3][:22]
    salt = b64decode(given, 16)
    try:
        import bcrypt as fast  # type: ignore[import-not-found]
    except ImportError:
        fast = None
    if fast is not None:
        made = fast.hashpw(password[:72],
                           f"$2b${cost:02d}${b64encode(salt)}".encode())
        return f"${parts[1]}${cost:02d}${given}" + made.decode()[29:]
    key = (password + b"\0")[:72]
    raw = _raw(key, salt, cost)
    return f"${parts[1]}${cost:02d}${given}{b64encode(raw[:23])}"
