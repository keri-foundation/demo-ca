"""The seal digest must be the one arf-interop's governance check looks for (this.i @rvhv2gsf)."""

import json

from cryptography.hazmat.primitives import serialization
from keri.core import coring

from demo_ca import seal


def test_digest_matches_keripy_diger(iaca):
    """keripy's Diger over the DER is exactly what arf-interop's certificate_digest computes."""
    cert, _ = iaca
    der = cert.public_bytes(serialization.Encoding.DER)
    assert seal.certificate_digest(cert) == coring.Diger(ser=der).qb64


def test_digest_is_blake3_256_and_verifies_under_keripy(iaca):
    cert, _ = iaca
    digest = seal.certificate_digest(cert)
    diger = coring.Diger(qb64=digest)
    assert diger.code == coring.DigDex.Blake3_256
    assert diger.verify(cert.public_bytes(serialization.Encoding.DER))
    assert len(digest) == 44 and digest.startswith("E")


def test_distinct_certificates_have_distinct_digests(iaca, sdjwt_root):
    assert seal.certificate_digest(iaca[0]) != seal.certificate_digest(sdjwt_root[0])


def test_seal_is_a_digest_seal_under_d(iaca):
    cert, _ = iaca
    assert seal.seal(cert) == {"d": seal.certificate_digest(cert)}


def test_anchor_command_carries_the_seal_and_names_the_lockbox(iaca):
    cert, _ = iaca
    command = seal.anchor_command(cert, lockbox="/secure/box", alias="reissuer-p256")
    assert json.dumps(seal.seal(cert), separators=(",", ":")) in command
    assert "/secure/box" in command and "reissuer-p256" in command
    assert "facet(alias=" in command and ".anchor(seals=" in command
    assert "HETI_PASSCODE" in command, "the passcode never appears on a command line"


def test_anchor_command_quotes_hostile_arguments(iaca):
    cert, _ = iaca
    command = seal.anchor_command(cert, lockbox="/tmp/a b; rm -rf ~", alias="x'y")
    assert "'/tmp/a b; rm -rf ~'" in command
    assert "; rm -rf ~ " not in command.replace("'/tmp/a b; rm -rf ~'", "")
