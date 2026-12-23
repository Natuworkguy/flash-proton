"""The cryptography, against Proton's own test numbers (go-srp) and
messages from another OpenPGP program (openpgp.js)."""

import base64
import json
import sys
from pathlib import Path

import pytest

from flash_proton import bcrypt, pgp, srp

HERE = Path(__file__).resolve().parent

# From go-srp's srp_test.go and hash_test.go.
SERVER_EPHEMERAL = (
    "l13IQSVFBEV0ZZREuRQ4ZgP6OpGiIfIjbSDYQG3Yp39FkT2B/k3n1ZhwqrAdy+qv"
    "PPFq/le0b7UDtayoX4aOTJihoRvifas8Hr3icd9nAHqd0TUBbkZkT6Iy6UpzmirC"
    "XQtEhvGQIdOLuwvy+vZWh24G2ahBM75dAqwkP961EJMh67/I5PA5hJdQZjdPT5lu"
    "CyVa7BS1d9ZdmuR0/VCjUOdJbYjgtIH7BQoZs+KacjhUN8gybu+fsycvTK3eC+9m"
    "CN2Y6GdsuCMuR3pFB0RF9eKae7cA6RbJfF1bjm0nNfWLXzgKguKBOeF3GEAsnCgK"
    "68q82/pq9etiUDizUlUBcA=="
)
SERVER_PROOF = (
    "SLCSIClioSAtozauZZzcJuVPyY+MjnxfJSgEe9y6RafgjlPqnhQTZclRKPGsEhxV"
    "yWan7PIzhL+frPyZNaE1QaV5zbqz1yf9RXpGyTjZwU3FuVCJpkhp6iiCK3Wd2Sem"
    "xawFXC06dgAdJ7I3HKvfkXeMANOUUh5ofjnJtXg42OGp4x1lKoFcH+IbB/CvRNQC"
    "mRTyhOiBJmZyUFwxHXLT/h+PlD0XSehcyybIIBIsscQ7ZPVPxQw4BqlqoYzTjjXP"
    "JxLxeQUQm2g9bPzT+izuR0VOPDtjt+dXrWny90k2nzS0Bs2YvNIqbJn1aQwFZr42"
    "p/O1I9n5S3mYtMgGk/7b1g=="
)
CLIENT_PROOF = (
    "Qb+1+jEqHRqpJ3nEJX2FEj0kXgCIWHngO0eT4R2Idkwke/ceCIUmQa0RfTYU53yb"
    "O1AVergtb7N0W/3bathdHT9FAHhy0vDGQDg/yPnuUneqV76NuU+pQHnO83gcjmZj"
    "Dq/zvRRSD7dtIORRK97xhdR9W9bG5XRGr2c9Zev40YVcXgUiNUG/0zHSKQfEhUpM"
    "KxdauKtGC+dZnZzU6xaU0qvulYEsraawurRf0b1VXwohM6KE52Fj5xlS2FWZ3Mg0"
    "WIOC5KW5ziI6QirEUDK2pH/Rxvu4HcW9aMuppUmHk9Bm6kdg99o3vl0G7OgmEI7y"
    "6iyEYmXqH44XGORJ2sDMxQ=="
)
MODULUS = """-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==
-----BEGIN PGP SIGNATURE-----
Version: ProtonMail
Comment: https://protonmail.com

wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa
GO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N
kvNM7qIK
=q6vu
-----END PGP SIGNATURE-----"""
# The secret go-srp's seeded random reader gives, and its ephemeral.
SECRET = (
    "sZJW0Jr9ysC6dIn/J+1va1fjqD8CFsHUDkFE8/1HiUlhEI5lFzhuBSuOgiYjyQU/"
    "J15wKeGydFtawi3copbncXAcHKEA2ge2LGlfiC3N2gDhhygQDL79/hJXW0ngw3uu"
    "88TG4wztipcWBmJ4WkZDqjyQPO1CihBRp4IbiK6vCxuOx6LPeVV8h6IuzgSsGt0T"
    "rI9tVOrrHP5PjD7W6D6EutxM42+9S57ngY50TuWCb57aj+EpGfn0HbQCvHXTYT8I"
    "WAebcODLGoQ1hYhMFNbADFulOw2fnwx6YZtCdk2b199Snd0JupI+NNnJCVLyhBRb"
    "n+hytEufu5cbv2Sxln+MUw=="
)
CLIENT_EPHEMERAL = (
    "mK+eSMosfZO/Cs5s+vcbjpsN7F8UAObwlKKnCy/z9FpoMRM2PfTe5ywLBgffmLYa"
    "apPq7XOxaqaj08kcZLHcM1fIA2JQZZTKPnESN1qAQztJ3/YHMI0op6yBgzx9803O"
    "jIznjCD2B3XBSMOHIG4oG0UwocsIX32hiMnYlMMkt8NGrityPlnmEbxpRna3fu9L"
    "EZ+v0uo6PjKCrO7+9E3uaMi64HadXBfyx2raBFFwA+yh7FvE7U+hl3AJclEre4d8"
    "pmfhMdxXze1soJI8fMuqaa07rY0r0rF5mLLTuqTIGRFkU1qG9loq9+IMsSwgkt1P"
    "3ghW63JK7Y6LWdDy0d6cAg=="
)


def test_bcrypt_matches_protons_numbers(monkeypatch):
    want = "$2y$10$PTTsDBs/mlLnSk6VmtFgheNSiK/lSwtJsrBLLDK3kZYI7193nInqy"
    assert bcrypt.hashpw(b"test!!!", "$2y$10$PTTsDBs/mlLnSk6VmtFghe") == want


def test_bcrypt_without_the_bcrypt_package(monkeypatch):
    monkeypatch.setitem(sys.modules, "bcrypt", None)
    # Checked against the bcrypt package.
    want = "$2y$04$Zx1Ofx2b0bIMhpBsqd2IveRsQSGnTQV8APhbLAbmBdO4LdT4TrIpC"
    assert bcrypt.hashpw(b"flash", "$2y$04$Zx1Ofx2b0bIMhpBsqd2Ive") == want


def test_bcrypt_keeps_the_salt_as_given():
    # Proton's salt with "proton" after it can be more than 16 bytes;
    # Proton's bcrypt keeps the 22 characters it was given.
    setting = "$2y$04$" + bcrypt.b64encode(bytes(range(16)) + b"proton")
    assert bcrypt.hashpw(b"x", setting)[:29] == setting[:29]


def test_srp_proofs_match_protons_numbers():
    proofs = srp.proofs(
        4, b"abc123", "yKlc5/CvObfoiw==", MODULUS, SERVER_EPHEMERAL,
        secret=srp._int(base64.b64decode(SECRET)))
    assert base64.b64encode(proofs.client_ephemeral).decode() == \
        CLIENT_EPHEMERAL
    assert base64.b64encode(proofs.client_proof).decode() == CLIENT_PROOF
    assert base64.b64encode(proofs.expected_server_proof).decode() == \
        SERVER_PROOF


def test_a_modulus_with_a_bad_signature_is_refused():
    broken = MODULUS.replace("W2z5HBi8", "W2z5HBi9")
    with pytest.raises(srp.SRPError):
        srp.proofs(4, b"abc123", "yKlc5/CvObfoiw==", broken,
                   SERVER_EPHEMERAL)


def test_old_sign_in_versions_are_turned_away():
    with pytest.raises(srp.SRPError, match="older way"):
        srp.hash_password(2, b"x", b"salt", b"n")


KEYS = json.loads((HERE / "openpgpjs.json").read_text())


@pytest.mark.parametrize("kind", sorted(KEYS))
def test_openpgp_messages_both_ways(kind):
    made = KEYS[kind]
    cert = pgp.read_keys(made["privateKey"])[0]
    with pytest.raises(pgp.PGPError):
        cert.unlock("wrong")
    cert.unlock("pass " + kind)
    assert pgp.decrypt(made["msg"], [cert]) == f"hello {kind} é".encode()
    assert pgp.decrypt(made["comp"], [cert]) == f"zipped {kind}".encode()
    public = pgp.read_keys(made["publicKey"])[0]
    signed = f"signed {kind}".encode()
    assert pgp.verify(signed, pgp.dearmor(made["sig"]), [public])
    assert not pgp.verify(signed + b"!", pgp.dearmor(made["sig"]), [public])
    sealed = pgp.encrypt(b"from python", [public], cert)
    assert pgp.decrypt(sealed, [cert]) == b"from python"
    signature = pgp.sign(b"python signed", cert)
    assert pgp.verify(b"python signed", signature, [public])
