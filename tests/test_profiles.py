"""Every profile, extension by extension, criticality included (R6; ISO 18013-5 Annex B; HAIP §6.1.1)."""

import datetime
import pathlib
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

from demo_ca import errors, profiles

from .conftest import T0

DS_EKU = x509.ObjectIdentifier("1.0.18013.5.1.2")
ISS = "https://trust.bakobo.com/demo/reissuer"
DAY = datetime.timedelta(days=1)


def ext(cert, oid):
    return cert.extensions.get_extension_for_oid(oid)


def critical_oids(cert):
    return {e.oid for e in cert.extensions if e.critical}


def name(cert, oid):
    return [a.value for a in cert.subject.get_attributes_for_oid(oid)]


def assert_ecdsa_p256_sha256(cert):
    assert cert.signature_hash_algorithm.name == "sha256"
    assert cert.signature_algorithm_oid == x509.SignatureAlgorithmOID.ECDSA_WITH_SHA256
    assert isinstance(cert.public_key().curve, ec.SECP256R1)


def assert_demo_cn(cert):
    [cn] = name(cert, NameOID.COMMON_NAME)
    assert "DEMO" in cn and "not for production" in cn


def ski_of(key):
    return x509.SubjectKeyIdentifier.from_public_key(key)


# --- the IACA root ---

def test_iaca_subject_and_issuer(iaca):
    cert, _ = iaca
    assert cert.subject == cert.issuer, "a root is self-issued"
    assert name(cert, NameOID.COUNTRY_NAME) == ["US"]
    assert name(cert, NameOID.STATE_OR_PROVINCE_NAME) == ["US-UT"]
    assert name(cert, NameOID.ORGANIZATION_NAME) == ["Bakobo"]
    assert_demo_cn(cert)
    assert_ecdsa_p256_sha256(cert)
    assert cert.version == x509.Version.v3


def test_iaca_about_twelve_months(iaca):
    cert, _ = iaca
    assert cert.not_valid_before_utc == T0
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == datetime.timedelta(days=365)


def test_iaca_key_usage_is_critical_and_only_cert_and_crl_signing(iaca):
    cert, _ = iaca
    ku = ext(cert, ExtensionOID.KEY_USAGE)
    assert ku.critical
    assert ku.value.key_cert_sign and ku.value.crl_sign
    assert not any([ku.value.digital_signature, ku.value.content_commitment,
                    ku.value.key_encipherment, ku.value.data_encipherment,
                    ku.value.key_agreement])


def test_iaca_basic_constraints_ca_pathlen_zero_critical(iaca):
    cert, _ = iaca
    bc = ext(cert, ExtensionOID.BASIC_CONSTRAINTS)
    assert bc.critical
    assert bc.value.ca is True and bc.value.path_length == 0


def test_iaca_ski_matches_key(iaca):
    cert, key = iaca
    ski = ext(cert, ExtensionOID.SUBJECT_KEY_IDENTIFIER)
    assert not ski.critical
    assert ski.value == ski_of(key.public_key())


def test_iaca_issuer_alt_name(iaca):
    cert, _ = iaca
    ian = ext(cert, ExtensionOID.ISSUER_ALTERNATIVE_NAME)
    assert not ian.critical
    assert ian.value.get_values_for_type(x509.UniformResourceIdentifier) == [
        "https://trust.bakobo.com/demo/"]


def test_iaca_crl_distribution_point_has_no_reasons_or_crl_issuer(iaca):
    cert, _ = iaca
    cdp = ext(cert, ExtensionOID.CRL_DISTRIBUTION_POINTS)
    assert not cdp.critical
    [point] = cdp.value
    assert [n.value for n in point.full_name] == ["https://trust.bakobo.com/demo/iaca.crl"]
    assert point.reasons is None and point.crl_issuer is None and point.relative_name is None


def test_iaca_criticality_is_exactly_ku_and_bc(iaca):
    cert, _ = iaca
    assert critical_oids(cert) == {ExtensionOID.KEY_USAGE, ExtensionOID.BASIC_CONSTRAINTS}


def test_iaca_extension_set_is_exact(iaca):
    cert, _ = iaca
    assert {e.oid for e in cert.extensions} == {
        ExtensionOID.KEY_USAGE, ExtensionOID.BASIC_CONSTRAINTS,
        ExtensionOID.SUBJECT_KEY_IDENTIFIER, ExtensionOID.ISSUER_ALTERNATIVE_NAME,
        ExtensionOID.CRL_DISTRIBUTION_POINTS,
    }


def test_iaca_serial_is_positive_and_at_most_20_octets(iaca):
    cert, _ = iaca
    assert 0 < cert.serial_number < 2 ** 159


def test_iaca_self_signature_verifies(iaca):
    cert, _ = iaca
    cert.verify_directly_issued_by(cert)


# --- the document signer ---

@pytest.fixture
def ds(iaca, aid_key):
    return profiles.document_signer(issuer=iaca, subject_key=aid_key.public_key(), not_before=T0)


def test_ds_certifies_the_supplied_key(ds, aid_key):
    assert ds.public_key() == aid_key.public_key()


def test_ds_copies_country_and_state_from_the_iaca(ds, iaca):
    assert name(ds, NameOID.COUNTRY_NAME) == name(iaca[0], NameOID.COUNTRY_NAME)
    assert name(ds, NameOID.STATE_OR_PROVINCE_NAME) == name(iaca[0], NameOID.STATE_OR_PROVINCE_NAME)
    assert_demo_cn(ds)
    assert ds.issuer == iaca[0].subject
    assert_ecdsa_p256_sha256(ds)


def test_ds_about_thirty_days(ds):
    assert ds.not_valid_after_utc - ds.not_valid_before_utc == datetime.timedelta(days=30)


def test_ds_eku_is_the_mdl_ds_oid_and_critical(ds):
    eku = ext(ds, ExtensionOID.EXTENDED_KEY_USAGE)
    assert eku.critical
    assert list(eku.value) == [DS_EKU]


def test_ds_key_usage_is_digital_signature_only_and_critical(ds):
    ku = ext(ds, ExtensionOID.KEY_USAGE)
    assert ku.critical
    assert ku.value.digital_signature
    assert not any([ku.value.key_cert_sign, ku.value.crl_sign, ku.value.content_commitment,
                    ku.value.key_encipherment, ku.value.data_encipherment,
                    ku.value.key_agreement])


def test_ds_aki_names_the_iaca_and_ski_names_the_aid_key(ds, iaca, aid_key):
    aki = ext(ds, ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
    assert not aki.critical
    assert aki.value.key_identifier == ski_of(iaca[1].public_key()).digest
    assert ext(ds, ExtensionOID.SUBJECT_KEY_IDENTIFIER).value == ski_of(aid_key.public_key())


def test_ds_issuer_alt_name_and_crl_point(ds):
    assert ext(ds, ExtensionOID.ISSUER_ALTERNATIVE_NAME).value.get_values_for_type(
        x509.UniformResourceIdentifier) == ["https://trust.bakobo.com/demo/"]
    [point] = ext(ds, ExtensionOID.CRL_DISTRIBUTION_POINTS).value
    assert [n.value for n in point.full_name] == ["https://trust.bakobo.com/demo/iaca.crl"]


def test_ds_criticality_is_exactly_ku_and_eku(ds):
    assert critical_oids(ds) == {ExtensionOID.KEY_USAGE, ExtensionOID.EXTENDED_KEY_USAGE}
    assert {e.oid for e in ds.extensions} == {
        ExtensionOID.KEY_USAGE, ExtensionOID.EXTENDED_KEY_USAGE,
        ExtensionOID.AUTHORITY_KEY_IDENTIFIER, ExtensionOID.SUBJECT_KEY_IDENTIFIER,
        ExtensionOID.ISSUER_ALTERNATIVE_NAME, ExtensionOID.CRL_DISTRIBUTION_POINTS,
    }


def test_ds_is_signed_by_the_iaca(ds, iaca):
    ds.verify_directly_issued_by(iaca[0])


def test_ds_refuses_the_sdjwt_root_as_issuer(sdjwt_root, aid_key, raises_code):
    with raises_code(errors.WRONG_ISSUER):
        profiles.document_signer(issuer=sdjwt_root, subject_key=aid_key.public_key(),
                                 not_before=T0)


# --- the SD-JWT VC root and its leaf ---

def test_sdjwt_root_profile(sdjwt_root):
    cert, key = sdjwt_root
    assert cert.subject == cert.issuer
    assert name(cert, NameOID.COUNTRY_NAME) == ["US"]
    assert name(cert, NameOID.ORGANIZATION_NAME) == ["Bakobo"]
    assert_demo_cn(cert)
    assert cert.subject != profiles.iaca_root(key=key, not_before=T0).subject
    assert_ecdsa_p256_sha256(cert)
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == datetime.timedelta(days=365)
    bc = ext(cert, ExtensionOID.BASIC_CONSTRAINTS)
    assert bc.critical and bc.value.ca and bc.value.path_length == 0
    ku = ext(cert, ExtensionOID.KEY_USAGE)
    assert ku.critical and ku.value.key_cert_sign and ku.value.crl_sign
    assert not ku.value.digital_signature
    assert ext(cert, ExtensionOID.SUBJECT_KEY_IDENTIFIER).value == ski_of(key.public_key())
    [point] = ext(cert, ExtensionOID.CRL_DISTRIBUTION_POINTS).value
    assert [n.value for n in point.full_name] == ["https://trust.bakobo.com/demo/sdjwt-root.crl"]
    assert critical_oids(cert) == {ExtensionOID.KEY_USAGE, ExtensionOID.BASIC_CONSTRAINTS}
    assert {e.oid for e in cert.extensions} == {
        ExtensionOID.KEY_USAGE, ExtensionOID.BASIC_CONSTRAINTS,
        ExtensionOID.SUBJECT_KEY_IDENTIFIER, ExtensionOID.CRL_DISTRIBUTION_POINTS,
    }


@pytest.fixture
def leaf(sdjwt_root, aid_key):
    return profiles.sdjwt_leaf(issuer=sdjwt_root, subject_key=aid_key.public_key(), iss=ISS,
                               not_before=T0)


def test_leaf_certifies_the_supplied_key_and_is_not_self_signed(leaf, aid_key, sdjwt_root):
    assert leaf.public_key() == aid_key.public_key()
    assert leaf.issuer == sdjwt_root[0].subject != leaf.subject
    leaf.verify_directly_issued_by(sdjwt_root[0])
    assert_demo_cn(leaf)
    assert_ecdsa_p256_sha256(leaf)


def test_leaf_lives_a_few_weeks(leaf):
    assert leaf.not_valid_after_utc - leaf.not_valid_before_utc == datetime.timedelta(days=21)


def test_leaf_is_not_a_ca(leaf):
    bc = ext(leaf, ExtensionOID.BASIC_CONSTRAINTS)
    assert bc.critical and bc.value.ca is False and bc.value.path_length is None


def test_leaf_key_usage_is_digital_signature_only(leaf):
    ku = ext(leaf, ExtensionOID.KEY_USAGE)
    assert ku.critical and ku.value.digital_signature
    assert not any([ku.value.key_cert_sign, ku.value.crl_sign])


def test_leaf_san_uri_is_iss(leaf):
    san = ext(leaf, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    assert not san.critical
    assert san.value.get_values_for_type(x509.UniformResourceIdentifier) == [ISS]
    assert len(list(san.value)) == 1


def test_leaf_aki_ski_and_crl_point(leaf, sdjwt_root, aid_key):
    assert ext(leaf, ExtensionOID.AUTHORITY_KEY_IDENTIFIER).value.key_identifier == ski_of(
        sdjwt_root[1].public_key()).digest
    assert ext(leaf, ExtensionOID.SUBJECT_KEY_IDENTIFIER).value == ski_of(aid_key.public_key())
    [point] = ext(leaf, ExtensionOID.CRL_DISTRIBUTION_POINTS).value
    assert [n.value for n in point.full_name] == ["https://trust.bakobo.com/demo/sdjwt-root.crl"]


def test_leaf_criticality_and_extension_set(leaf):
    assert critical_oids(leaf) == {ExtensionOID.KEY_USAGE, ExtensionOID.BASIC_CONSTRAINTS}
    assert {e.oid for e in leaf.extensions} == {
        ExtensionOID.KEY_USAGE, ExtensionOID.BASIC_CONSTRAINTS,
        ExtensionOID.AUTHORITY_KEY_IDENTIFIER, ExtensionOID.SUBJECT_KEY_IDENTIFIER,
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME, ExtensionOID.CRL_DISTRIBUTION_POINTS,
    }


def test_leaf_refuses_the_iaca_as_issuer(iaca, aid_key, raises_code):
    with raises_code(errors.WRONG_ISSUER):
        profiles.sdjwt_leaf(issuer=iaca, subject_key=aid_key.public_key(), iss=ISS, not_before=T0)


@pytest.mark.parametrize("iss", [
    "http://trust.bakobo.com/demo/reissuer",
    "https://trust.bakobo.com/reissuer",
    "https://evil.example/demo/reissuer",
    "https://trust.bakobo.com/demo/",
])
def test_leaf_refuses_an_iss_outside_the_demo_space(sdjwt_root, aid_key, iss, raises_code):
    with raises_code(errors.ISS_OUT_OF_SCOPE):
        profiles.sdjwt_leaf(issuer=sdjwt_root, subject_key=aid_key.public_key(), iss=iss,
                            not_before=T0)


# --- refusals every issuance shares ---

def test_subject_key_must_be_p256(iaca, sdjwt_root, raises_code):
    p384 = ec.generate_private_key(ec.SECP384R1()).public_key()
    edkey = ed25519.Ed25519PrivateKey.generate().public_key()
    for bad in (p384, edkey):
        with raises_code(errors.WRONG_CURVE):
            profiles.document_signer(issuer=iaca, subject_key=bad, not_before=T0)
        with raises_code(errors.WRONG_CURVE):
            profiles.sdjwt_leaf(issuer=sdjwt_root, subject_key=bad, iss=ISS, not_before=T0)


def test_subject_key_must_be_public(iaca, aid_key, raises_code):
    """A private key handed in is a caller who has the reissuer's key outside heti."""
    with raises_code(errors.WRONG_CURVE):
        profiles.document_signer(issuer=iaca, subject_key=aid_key, not_before=T0)


def test_root_key_must_be_p256(raises_code):
    with raises_code(errors.WRONG_CURVE):
        profiles.iaca_root(key=ec.generate_private_key(ec.SECP384R1()), not_before=T0)
    with raises_code(errors.WRONG_CURVE):
        profiles.sdjwt_root(key=ed25519.Ed25519PrivateKey.generate(), not_before=T0)


def test_issuer_key_must_match_issuer_certificate(iaca, aid_key, raises_code):
    other = ec.generate_private_key(ec.SECP256R1())
    with raises_code(errors.ISSUER_KEY_MISMATCH):
        profiles.document_signer(issuer=(iaca[0], other), subject_key=aid_key.public_key(),
                                 not_before=T0)


def test_leaf_as_issuer_is_refused(sdjwt_root, leaf, aid_key, raises_code):
    with raises_code(errors.WRONG_ISSUER):
        profiles.sdjwt_leaf(issuer=(leaf, aid_key), subject_key=aid_key.public_key(), iss=ISS,
                            not_before=T0)


def test_naive_time_is_refused(iaca_key, raises_code):
    with raises_code(errors.NAIVE_TIME):
        profiles.iaca_root(key=iaca_key, not_before=datetime.datetime(2026, 10, 1))


@pytest.mark.parametrize("make,ceiling", [
    ("iaca", datetime.timedelta(days=7305)),
    ("sdjwt_root", datetime.timedelta(days=7305)),
])
def test_root_lifetime_ceiling(make, ceiling, iaca_key, raises_code):
    maker = {"iaca": profiles.iaca_root, "sdjwt_root": profiles.sdjwt_root}[make]
    maker(key=iaca_key, not_before=T0, lifetime=ceiling)
    for bad in (ceiling + DAY, datetime.timedelta(0), -DAY):
        with raises_code(errors.LIFETIME_OUT_OF_RANGE):
            maker(key=iaca_key, not_before=T0, lifetime=bad)


def test_ds_lifetime_ceiling_is_457_days(iaca_key, aid_key, raises_code):
    long_iaca = (profiles.iaca_root(key=iaca_key, not_before=T0,
                                    lifetime=datetime.timedelta(days=1000)), iaca_key)
    pub = aid_key.public_key()
    profiles.document_signer(issuer=long_iaca, subject_key=pub, not_before=T0,
                             lifetime=datetime.timedelta(days=457))
    for bad in (datetime.timedelta(days=458), datetime.timedelta(0)):
        with raises_code(errors.LIFETIME_OUT_OF_RANGE):
            profiles.document_signer(issuer=long_iaca, subject_key=pub, not_before=T0,
                                     lifetime=bad)


def test_leaf_lifetime_ceiling_is_90_days(sdjwt_root, aid_key, raises_code):
    pub = aid_key.public_key()
    profiles.sdjwt_leaf(issuer=sdjwt_root, subject_key=pub, iss=ISS, not_before=T0,
                        lifetime=datetime.timedelta(days=90))
    with raises_code(errors.LIFETIME_OUT_OF_RANGE):
        profiles.sdjwt_leaf(issuer=sdjwt_root, subject_key=pub, iss=ISS, not_before=T0,
                            lifetime=datetime.timedelta(days=91))


def test_child_may_not_start_before_its_issuer(iaca, aid_key, raises_code):
    with raises_code(errors.OUTLIVES_ISSUER):
        profiles.document_signer(issuer=iaca, subject_key=aid_key.public_key(),
                                 not_before=T0 - DAY)


def test_child_may_not_end_after_its_issuer(iaca, aid_key, raises_code):
    cert, _ = iaca
    late = cert.not_valid_after_utc - datetime.timedelta(days=10)
    profiles.document_signer(issuer=iaca, subject_key=aid_key.public_key(), not_before=late,
                             lifetime=datetime.timedelta(days=10))
    with raises_code(errors.OUTLIVES_ISSUER):
        profiles.document_signer(issuer=iaca, subject_key=aid_key.public_key(), not_before=late,
                                 lifetime=datetime.timedelta(days=11))


# --- an implementation nobody here wrote: openssl verify -x509_strict ---

def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def openssl_verify(tmp_path: pathlib.Path, root, cert, at: datetime.datetime):
    (tmp_path / "root.pem").write_bytes(_pem(root))
    (tmp_path / "cert.pem").write_bytes(_pem(cert))
    return subprocess.run(
        ["openssl", "verify", "-x509_strict", "-attime", str(int(at.timestamp())),
         "-CAfile", str(tmp_path / "root.pem"), str(tmp_path / "cert.pem")],
        capture_output=True, text=True,
    )


def test_openssl_accepts_the_ds_under_the_iaca(tmp_path, ds, iaca):
    result = openssl_verify(tmp_path, iaca[0], ds, T0 + DAY)
    assert result.returncode == 0, result.stderr + result.stdout


def test_openssl_accepts_the_leaf_under_the_sdjwt_root(tmp_path, leaf, sdjwt_root):
    result = openssl_verify(tmp_path, sdjwt_root[0], leaf, T0 + DAY)
    assert result.returncode == 0, result.stderr + result.stdout


def test_openssl_rejects_the_leaf_after_it_expires(tmp_path, leaf, sdjwt_root):
    result = openssl_verify(tmp_path, sdjwt_root[0], leaf, T0 + datetime.timedelta(days=22))
    assert result.returncode != 0
    assert "expired" in (result.stdout + result.stderr)


def test_openssl_rejects_the_leaf_under_the_wrong_root(tmp_path, leaf, iaca):
    result = openssl_verify(tmp_path, iaca[0], leaf, T0 + DAY)
    assert result.returncode != 0


def test_openssl_accepts_the_roots_themselves(tmp_path, iaca, sdjwt_root):
    for root, _ in (iaca, sdjwt_root):
        result = openssl_verify(tmp_path, root, root, T0 + DAY)
        assert result.returncode == 0, result.stderr + result.stdout


def test_a_certificate_without_ca_extensions_is_not_an_issuer(aid_key, raises_code):
    key = ec.generate_private_key(ec.SECP256R1())
    bare_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bare")])
    bare = (x509.CertificateBuilder().subject_name(bare_name).issuer_name(bare_name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(T0).not_valid_after(T0 + 400 * DAY)
            .sign(key, hashes.SHA256()))
    with raises_code(errors.WRONG_ISSUER):
        profiles.document_signer(issuer=(bare, key), subject_key=aid_key.public_key(),
                                 not_before=T0)


def _impostor(*, subject_key, issuer_cert, issuer_key, path_length, self_issued, crl,
              key_cert_sign=True):
    """A CA certificate advertising a root's CRL point without being that root (Copilot on #1)."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "impostor")])
    return (x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject if self_issued else issuer_cert.subject)
            .public_key(subject_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(T0).not_valid_after(T0 + 300 * DAY)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=key_cert_sign,
                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
            .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier(crl)], relative_name=None,
                reasons=None, crl_issuer=None)]), critical=False)
            .sign(subject_key if self_issued else issuer_key, hashes.SHA256()))


@pytest.mark.parametrize("path_length,self_issued,key_cert_sign", [
    (None, True, True),    # a CA with no path limit
    (1, True, True),       # a CA that may issue sub-CAs
    (0, False, True),      # a subordinate, issued by the real root
    (0, True, False),      # a CA that may not sign certificates
])
def test_an_impostor_root_is_not_an_issuer(iaca, aid_key, path_length, self_issued,
                                           key_cert_sign, raises_code):
    key = ec.generate_private_key(ec.SECP256R1())
    impostor = _impostor(subject_key=key, issuer_cert=iaca[0], issuer_key=iaca[1],
                         path_length=path_length, self_issued=self_issued,
                         crl=profiles.IACA_CRL, key_cert_sign=key_cert_sign)
    with raises_code(errors.WRONG_ISSUER):
        profiles.document_signer(issuer=(impostor, key), subject_key=aid_key.public_key(),
                                 not_before=T0)


def test_a_self_issued_root_whose_signature_does_not_verify_is_not_an_issuer(
        iaca, aid_key, raises_code):
    """Self-issued by name but signed by another key: a forged root."""
    key = ec.generate_private_key(ec.SECP256R1())
    forged = _impostor(subject_key=key, issuer_cert=iaca[0], issuer_key=iaca[1],
                       path_length=0, self_issued=True, crl=profiles.IACA_CRL)
    # Re-sign under a stranger's key while keeping subject == issuer.
    stranger = ec.generate_private_key(ec.SECP256R1())
    builder = (x509.CertificateBuilder().subject_name(forged.subject).issuer_name(forged.issuer)
               .public_key(key.public_key()).serial_number(forged.serial_number)
               .not_valid_before(forged.not_valid_before_utc)
               .not_valid_after(forged.not_valid_after_utc))
    for extension in forged.extensions:
        builder = builder.add_extension(extension.value, critical=extension.critical)
    forged = builder.sign(stranger, hashes.SHA256())
    with raises_code(errors.WRONG_ISSUER):
        profiles.document_signer(issuer=(forged, key), subject_key=aid_key.public_key(),
                                 not_before=T0)


def _root_shaped(*, key, subject, crl, extra=None, ian=True, digital_signature=False,
                 points=None):
    """Everything a real root has, so only the named difference can refuse it (Copilot on #1)."""
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(T0).not_valid_after(T0 + 300 * DAY)
               .add_extension(x509.KeyUsage(
                   digital_signature=digital_signature, content_commitment=False,
                   key_encipherment=False, data_encipherment=False, key_agreement=False,
                   key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False),
                   critical=True)
               .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                              critical=False)
               .add_extension(x509.CRLDistributionPoints(points or [x509.DistributionPoint(
                   full_name=[x509.UniformResourceIdentifier(crl)], relative_name=None,
                   reasons=None, crl_issuer=None)]), critical=False))
    if ian:
        builder = builder.add_extension(x509.IssuerAlternativeName(
            [x509.UniformResourceIdentifier(profiles.DEMO_BASE)]), critical=False)
    if extra is not None:
        builder = builder.add_extension(*extra)
    return builder.sign(key, hashes.SHA256())


def test_the_control_a_root_shaped_certificate_is_accepted(aid_key):
    key = ec.generate_private_key(ec.SECP256R1())
    good = _root_shaped(key=key, subject=profiles.iaca_root(key=key, not_before=T0).subject,
                        crl=profiles.IACA_CRL)
    profiles.document_signer(issuer=(good, key), subject_key=aid_key.public_key(), not_before=T0)


@pytest.mark.parametrize("difference", [
    "wrong subject", "missing state", "extra critical", "extra non-critical", "no IAN",
    "digital signature",
])
def test_a_root_shaped_impostor_is_refused_as_wrong_issuer(aid_key, difference, raises_code):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = profiles.iaca_root(key=key, not_before=T0).subject
    options = {}
    if difference == "wrong subject":
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "impostor")])
    elif difference == "missing state":
        subject = x509.Name([a for a in subject
                             if a.oid != NameOID.STATE_OR_PROVINCE_NAME])
    elif difference == "extra critical":
        options["extra"] = (x509.PolicyConstraints(require_explicit_policy=0,
                                                   inhibit_policy_mapping=None), True)
    elif difference == "extra non-critical":
        options["extra"] = (x509.PolicyConstraints(require_explicit_policy=0,
                                                   inhibit_policy_mapping=None), False)
    elif difference == "no IAN":
        options["ian"] = False
    else:
        options["digital_signature"] = True
    impostor = _root_shaped(key=key, subject=subject, crl=profiles.IACA_CRL, **options)
    with raises_code(errors.WRONG_ISSUER):
        profiles.document_signer(issuer=(impostor, key), subject_key=aid_key.public_key(),
                                 not_before=T0)


def test_an_sdjwt_root_shaped_like_an_iaca_is_refused(aid_key, raises_code):
    """The SD-JWT root's profile has no IssuerAltName and no state; an IACA-shaped one is not it."""
    key = ec.generate_private_key(ec.SECP256R1())
    impostor = _root_shaped(key=key, subject=profiles.sdjwt_root(key=key, not_before=T0).subject,
                            crl=profiles.SDJWT_ROOT_CRL, ian=True)
    with raises_code(errors.WRONG_ISSUER):
        profiles.sdjwt_leaf(issuer=(impostor, key), subject_key=aid_key.public_key(),
                            iss="https://trust.bakobo.com/demo/reissuer", not_before=T0)


def test_a_root_whose_ski_is_not_its_key_is_refused(aid_key, raises_code):
    key = ec.generate_private_key(ec.SECP256R1())
    other = ec.generate_private_key(ec.SECP256R1())
    subject = profiles.iaca_root(key=key, not_before=T0).subject
    good = _root_shaped(key=key, subject=subject, crl=profiles.IACA_CRL)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
               .public_key(key.public_key()).serial_number(good.serial_number)
               .not_valid_before(T0).not_valid_after(T0 + 300 * DAY))
    for extension in good.extensions:
        value = extension.value
        if isinstance(value, x509.SubjectKeyIdentifier):
            value = x509.SubjectKeyIdentifier.from_public_key(other.public_key())
        builder = builder.add_extension(value, critical=extension.critical)
    with raises_code(errors.WRONG_ISSUER):
        profiles.document_signer(issuer=(builder.sign(key, hashes.SHA256()), key),
                                 subject_key=aid_key.public_key(), not_before=T0)


def test_a_root_shaped_certificate_signed_by_another_key_is_refused(aid_key, raises_code):
    """Right subject, right extensions, right SKI; the self-signature is a stranger's."""
    key = ec.generate_private_key(ec.SECP256R1())
    good = _root_shaped(key=key, subject=profiles.iaca_root(key=key, not_before=T0).subject,
                        crl=profiles.IACA_CRL)
    builder = (x509.CertificateBuilder().subject_name(good.subject).issuer_name(good.issuer)
               .public_key(key.public_key()).serial_number(good.serial_number)
               .not_valid_before(T0).not_valid_after(T0 + 300 * DAY))
    for extension in good.extensions:
        builder = builder.add_extension(extension.value, critical=extension.critical)
    forged = builder.sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    with raises_code(errors.WRONG_ISSUER):
        profiles.document_signer(issuer=(forged, key), subject_key=aid_key.public_key(),
                                 not_before=T0)


def test_an_iaca_whose_issuer_alt_name_is_not_the_demo_base_is_refused(aid_key, raises_code):
    """Copilot on #1: IssuerAltName was checked for presence only."""
    key = ec.generate_private_key(ec.SECP256R1())
    good = _root_shaped(key=key, subject=profiles.iaca_root(key=key, not_before=T0).subject,
                        crl=profiles.IACA_CRL)
    builder = (x509.CertificateBuilder().subject_name(good.subject).issuer_name(good.issuer)
               .public_key(key.public_key()).serial_number(good.serial_number)
               .not_valid_before(T0).not_valid_after(T0 + 300 * DAY))
    for extension in good.extensions:
        value = extension.value
        if isinstance(value, x509.IssuerAlternativeName):
            value = x509.IssuerAlternativeName(
                [x509.UniformResourceIdentifier("https://evil.example/")])
        builder = builder.add_extension(value, critical=extension.critical)
    with raises_code(errors.WRONG_ISSUER):
        profiles.document_signer(issuer=(builder.sign(key, hashes.SHA256()), key),
                                 subject_key=aid_key.public_key(), not_before=T0)


def _point(*names, reasons=None, crl_issuer=None):
    return x509.DistributionPoint(full_name=list(names), relative_name=None, reasons=reasons,
                                  crl_issuer=crl_issuer)


URI = x509.UniformResourceIdentifier


@pytest.mark.parametrize("points", [
    [_point(x509.DNSName(profiles.IACA_CRL))],
    [_point(URI(profiles.IACA_CRL), URI("https://trust.bakobo.com/demo/other.crl"))],
    [_point(URI(profiles.IACA_CRL)), _point(URI("https://trust.bakobo.com/demo/other.crl"))],
    [_point(URI(profiles.IACA_CRL), reasons=frozenset({x509.ReasonFlags.key_compromise}))],
    [_point(URI(profiles.IACA_CRL), crl_issuer=[URI(profiles.DEMO_BASE)])],
], ids=["dns-name", "two-names", "two-points", "reasons", "crl-issuer"])
def test_a_root_whose_crl_point_is_not_exactly_the_profiles_is_refused(aid_key, points,
                                                                        raises_code):
    """Copilot on #1: flattening GeneralNames to strings let a DNSName holding the URL through."""
    key = ec.generate_private_key(ec.SECP256R1())
    impostor = _root_shaped(key=key, subject=profiles.iaca_root(key=key, not_before=T0).subject,
                            crl=profiles.IACA_CRL, points=points)
    with raises_code(errors.WRONG_ISSUER):
        profiles.document_signer(issuer=(impostor, key), subject_key=aid_key.public_key(),
                                 not_before=T0)
