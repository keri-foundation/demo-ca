"""CRLs for both roots: signed by the root, dated, numbered, and inside the root's window."""

import datetime
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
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


def test_a_renewed_crl_keeps_every_revocation_the_previous_one_listed(iaca):
    """Tick 2vva: a CRL held only the serials passed on that call, so renewing one without
    repeating them made revoked certificates look valid again."""
    first = crl.issue(issuer=iaca, this_update=T0, number=1, revoked=[(123, T0), (456, T0)])
    renewed = crl.issue(issuer=iaca, this_update=T0 + DAY, number=2, previous=first,
                        revoked=[(789, T0 + DAY)])
    assert sorted(r.serial_number for r in renewed) == [123, 456, 789]
    assert renewed.get_revoked_certificate_by_serial_number(123).revocation_date_utc == T0
    assert renewed.is_signature_valid(iaca[0].public_key())


def test_a_renewal_without_new_revocations_still_lists_the_old_ones(iaca):
    first = crl.issue(issuer=iaca, this_update=T0, number=1, revoked=[(123, T0)])
    renewed = crl.issue(issuer=iaca, this_update=T0 + DAY, number=2, previous=first)
    assert [r.serial_number for r in renewed] == [123]


def test_revoking_an_already_revoked_serial_keeps_its_original_date(iaca):
    first = crl.issue(issuer=iaca, this_update=T0, number=1, revoked=[(123, T0)])
    renewed = crl.issue(issuer=iaca, this_update=T0 + DAY, number=2, previous=first,
                        revoked=[(123, T0 + DAY)])
    assert [(r.serial_number, r.revocation_date_utc) for r in renewed] == [(123, T0)]


def test_a_previous_crl_from_another_root_is_refused(iaca_key, raises_code):
    """Two IACA roots share a name, so the previous CRL must also verify under this root's key."""
    a = (profiles.iaca_root(key=iaca_key, not_before=T0), iaca_key)
    other_key = ec.generate_private_key(ec.SECP256R1())
    b = (profiles.iaca_root(key=other_key, not_before=T0), other_key)
    assert a[0].subject == b[0].subject
    foreign = crl.issue(issuer=b, this_update=T0, number=1, revoked=[(123, T0)])
    with raises_code(errors.PREVIOUS_CRL_FOREIGN):
        crl.issue(issuer=a, this_update=T0 + DAY, number=2, previous=foreign)


def test_a_previous_crl_under_another_name_is_refused(iaca, sdjwt_root, raises_code):
    foreign = crl.issue(issuer=sdjwt_root, this_update=T0, number=1)
    with raises_code(errors.PREVIOUS_CRL_FOREIGN):
        crl.issue(issuer=iaca, this_update=T0 + DAY, number=2, previous=foreign)


@pytest.mark.parametrize("number", [6, 7])
def test_a_renewal_must_take_a_higher_number(iaca, number, raises_code):
    """Hostile pass on #2: with the previous CRL in hand, a stale number went unchecked, and a
    verifier holding the higher-numbered CRL may ignore the new one (RFC 5280 §5.2.3)."""
    first = crl.issue(issuer=iaca, this_update=T0, number=7, revoked=[(123, T0)])
    with raises_code(errors.CRL_NUMBER_NOT_INCREASING):
        crl.issue(issuer=iaca, this_update=T0 + DAY, number=number, previous=first)


def _signed(iaca, *extensions):
    cert, key = iaca
    builder = (x509.CertificateRevocationListBuilder().issuer_name(cert.subject)
               .last_update(T0).next_update(T0 + DAY))
    for extension in extensions:
        builder = builder.add_extension(extension, critical=True)
    builder = builder.add_revoked_certificate(
        x509.RevokedCertificateBuilder().serial_number(5).revocation_date(T0).build())
    return builder.sign(key, hashes.SHA256())


@pytest.mark.parametrize("extensions", [
    (x509.CRLNumber(2), x509.DeltaCRLIndicator(1)),  # a delta lists only changes since its base
    (),  # no CRL number, so there is no sequence to continue
])
def test_a_previous_crl_that_is_not_a_complete_numbered_one_is_refused(iaca, extensions,
                                                                       raises_code):
    """Hostile pass on #2: a root-signed delta CRL was taken as the whole revocation history."""
    with raises_code(errors.PREVIOUS_CRL_INCOMPLETE):
        crl.issue(issuer=iaca, this_update=T0 + DAY, number=3, previous=_signed(iaca, *extensions))


def test_the_number_refusal_names_both_numbers(iaca, raises_code):
    first = crl.issue(issuer=iaca, this_update=T0, number=7)
    with raises_code(errors.CRL_NUMBER_NOT_INCREASING) as caught:
        crl.issue(issuer=iaca, this_update=T0 + DAY, number=3, previous=first)
    assert "number 3" in str(caught.value) and "already 7" in str(caught.value)
    assert "{" not in caught.value.hint


def test_a_previous_crl_scoped_to_some_reasons_is_refused(iaca, raises_code):
    """Hostile fix pass on #2: a CRL limited by an IssuingDistributionPoint lists only some
    revocations, and was carried forward as if it listed all of them."""
    scoped = x509.IssuingDistributionPoint(
        full_name=None, relative_name=None, only_contains_user_certs=False,
        only_contains_ca_certs=False,
        only_some_reasons=frozenset({x509.ReasonFlags.key_compromise}), indirect_crl=False,
        only_contains_attribute_certs=False)
    with raises_code(errors.PREVIOUS_CRL_INCOMPLETE):
        crl.issue(issuer=iaca, this_update=T0 + DAY, number=6,
                  previous=_signed(iaca, x509.CRLNumber(5), scoped))


def test_a_previous_crl_with_a_malformed_extension_is_a_coded_refusal(iaca, raises_code):
    """Hostile fix pass on #2: a truncated CRLNumber raised a bare ValueError."""
    truncated = x509.UnrecognizedExtension(ExtensionOID.CRL_NUMBER, b"\x02")
    previous = x509.load_der_x509_crl(
        _signed(iaca, truncated).public_bytes(serialization.Encoding.DER))
    with raises_code(errors.PREVIOUS_CRL_INCOMPLETE):
        crl.issue(issuer=iaca, this_update=T0 + DAY, number=6, previous=previous)


@pytest.mark.parametrize("failure", [
    x509.DuplicateExtension("two CRL numbers", ExtensionOID.CRL_NUMBER),
    x509.UnsupportedGeneralNameType("an AKI issuer name of no known type"),
])
def test_extension_parse_failures_outside_valueerror_are_coded_too(iaca, failure, raises_code):
    """kimi on #2: cryptography raises these for a malformed extension, and neither is a
    ValueError. The builder will not make such a CRL, so the parse failure is injected."""

    class Unparseable:
        def __init__(self, real):
            self._real = real

        def __getattr__(self, name):
            return getattr(self._real, name)

        @property
        def extensions(self):
            raise failure

    previous = Unparseable(crl.issue(issuer=iaca, this_update=T0, number=1))
    with raises_code(errors.PREVIOUS_CRL_INCOMPLETE):
        crl.issue(issuer=iaca, this_update=T0 + DAY, number=2, previous=previous)


def test_a_carried_entry_keeps_its_extensions_and_their_criticality(iaca):
    """Copilot on #2: this.i @4xn5yyuq says entry extensions carry forward unchanged."""
    cert, key = iaca
    reason = x509.CRLReason(x509.ReasonFlags.key_compromise)
    previous = (
        x509.CertificateRevocationListBuilder().issuer_name(cert.subject)
        .last_update(T0).next_update(T0 + DAY)
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(123).revocation_date(T0)
            .add_extension(reason, critical=True).build())
        .sign(key, hashes.SHA256()))
    renewed = crl.issue(issuer=iaca, this_update=T0 + DAY, number=2, previous=previous)
    [carried] = renewed.get_revoked_certificate_by_serial_number(123).extensions
    assert carried.value == reason and carried.critical


def _with_entry_extension(iaca, extension):
    cert, key = iaca
    return (
        x509.CertificateRevocationListBuilder().issuer_name(cert.subject)
        .last_update(T0).next_update(T0 + DAY)
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(123).revocation_date(T0)
            .add_extension(extension, critical=False).build())
        .sign(key, hashes.SHA256()))


@pytest.mark.parametrize("extension", [
    x509.CRLReason(x509.ReasonFlags.remove_from_crl),  # means "no longer revoked", delta-only
    x509.CertificateIssuer([x509.DNSName("elsewhere.example")]),  # names another issuer
])
def test_an_entry_this_ca_could_not_have_meant_as_a_revocation_is_refused(iaca, extension,
                                                                           raises_code):
    """Hostile fix pass on #2: a removeFromCRL entry was copied into a complete CRL, where
    OpenSSL then treated the certificate as not revoked."""
    with raises_code(errors.PREVIOUS_CRL_INCOMPLETE):
        crl.issue(issuer=iaca, this_update=T0 + DAY, number=2,
                  previous=_with_entry_extension(iaca, extension))


def test_an_entry_with_an_invalidity_date_carries_forward(iaca):
    invalid = x509.InvalidityDate(datetime.datetime(2026, 9, 30))
    renewed = crl.issue(issuer=iaca, this_update=T0 + DAY, number=2,
                        previous=_with_entry_extension(iaca, invalid))
    [carried] = renewed.get_revoked_certificate_by_serial_number(123).extensions
    assert carried.value == invalid
