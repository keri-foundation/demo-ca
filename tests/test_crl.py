"""CRLs for both roots: signed by the root, dated, numbered, and inside the root's window."""

import datetime
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID

from demo_ca import crl, errors, profiles

from .conftest import T0

DAY = datetime.timedelta(days=1)
ISS = "https://trust.bakobo.com/demo/reissuer"


def test_empty_crl_is_signed_by_the_root(iaca):
    cert, key = iaca
    issued = crl.issue(issuer=iaca, this_update=T0, number=1)
    assert issued.issuer == cert.subject
    assert issued.is_signature_valid(cert.public_key())
    assert issued.last_update_utc == T0
    assert issued.next_update_utc == T0 + 7 * DAY
    assert len(issued) == 0
    assert issued.signature_hash_algorithm.name == "sha256"


def test_crl_carries_aki_and_number(sdjwt_root):
    cert, key = sdjwt_root
    issued = crl.issue(issuer=sdjwt_root, this_update=T0, number=42)
    aki = issued.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
    assert aki.value.key_identifier == x509.SubjectKeyIdentifier.from_public_key(
        key.public_key()).digest
    assert issued.extensions.get_extension_for_oid(ExtensionOID.CRL_NUMBER).value.crl_number == 42


def test_crl_lists_revoked_serials(sdjwt_root, aid_key):
    leaf = profiles.sdjwt_leaf(issuer=sdjwt_root, subject_key=aid_key.public_key(), iss=ISS,
                               not_before=T0)
    issued = crl.issue(issuer=sdjwt_root, this_update=T0 + DAY, number=2,
                       revoked=[(leaf.serial_number, T0 + DAY)])
    entry = issued.get_revoked_certificate_by_serial_number(leaf.serial_number)
    assert entry is not None
    assert entry.revocation_date_utc == T0 + DAY


def test_openssl_honours_the_crl(tmp_path, sdjwt_root, aid_key):
    leaf = profiles.sdjwt_leaf(issuer=sdjwt_root, subject_key=aid_key.public_key(), iss=ISS,
                               not_before=T0)
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    (tmp_path / "root.pem").write_bytes(pem(sdjwt_root[0]))
    (tmp_path / "leaf.pem").write_bytes(pem(leaf))

    def verify(revoked):
        (tmp_path / "crl.pem").write_bytes(pem(crl.issue(
            issuer=sdjwt_root, this_update=T0 + DAY, number=3, revoked=revoked)))
        return subprocess.run(
            ["openssl", "verify", "-x509_strict", "-crl_check", "-attime",
             str(int((T0 + 2 * DAY).timestamp())), "-CAfile", str(tmp_path / "root.pem"),
             "-CRLfile", str(tmp_path / "crl.pem"), str(tmp_path / "leaf.pem")],
            capture_output=True, text=True)

    assert verify([]).returncode == 0
    refused = verify([(leaf.serial_number, T0 + DAY)])
    assert refused.returncode != 0 and "revoked" in refused.stdout + refused.stderr


def test_next_update_must_be_after_this_update(iaca, raises_code):
    for bad in (datetime.timedelta(0), -DAY):
        with raises_code(errors.LIFETIME_OUT_OF_RANGE):
            crl.issue(issuer=iaca, this_update=T0, number=1, next_update_after=bad)


def test_crl_may_not_outlive_its_root(iaca, raises_code):
    cert, _ = iaca
    with raises_code(errors.OUTLIVES_ISSUER):
        crl.issue(issuer=iaca, this_update=cert.not_valid_after_utc - DAY, number=1)
    with raises_code(errors.OUTLIVES_ISSUER):
        crl.issue(issuer=iaca, this_update=T0 - DAY, number=1)


def test_crl_number_must_be_positive(iaca, raises_code):
    with raises_code(errors.CRL_NUMBER_OUT_OF_RANGE):
        crl.issue(issuer=iaca, this_update=T0, number=0)


def test_naive_times_refused(iaca, raises_code):
    with raises_code(errors.NAIVE_TIME):
        crl.issue(issuer=iaca, this_update=datetime.datetime(2026, 10, 2), number=1)
    with raises_code(errors.NAIVE_TIME):
        crl.issue(issuer=iaca, this_update=T0, number=1,
                  revoked=[(5, datetime.datetime(2026, 10, 2))])


def test_only_a_root_issues_a_crl(iaca, aid_key, raises_code):
    ds = profiles.document_signer(issuer=iaca, subject_key=aid_key.public_key(), not_before=T0)
    with raises_code(errors.WRONG_ISSUER):
        crl.issue(issuer=(ds, aid_key), this_update=T0, number=1)


def test_issuer_key_must_match(iaca, raises_code):
    with raises_code(errors.ISSUER_KEY_MISMATCH):
        crl.issue(issuer=(iaca[0], ec.generate_private_key(ec.SECP256R1())), this_update=T0,
                  number=1)


@pytest.mark.parametrize("serial", [0, -1, 2 ** 159])
def test_a_serial_outside_rfc5280_is_a_coded_refusal(iaca, serial, raises_code):
    """Copilot on #1: cryptography raised a bare ValueError for these."""
    with raises_code(errors.SERIAL_OUT_OF_RANGE):
        crl.issue(issuer=iaca, this_update=T0, number=1, revoked=[(serial, T0)])


def test_the_largest_legal_serial_is_accepted(iaca):
    issued = crl.issue(issuer=iaca, this_update=T0, number=1, revoked=[(2 ** 159 - 1, T0)])
    assert issued.get_revoked_certificate_by_serial_number(2 ** 159 - 1) is not None
