"""The four certificate profiles, and the rules every issuance shares.

Profiles are from R6 of the summit research (sedi-summit-nov26 docs/research/R5-R8.md), which reads
ISO 18013-5 Annex B through the WG10 draft and AAMVA's guidelines v1.6, and HAIP 1.0 §6.1.1 for the
SD-JWT chain. Criticality is part of each profile: only keyUsage, basicConstraints and the document
signer's extendedKeyUsage are marked critical, which is exactly the set mdoc-interop accepts as
critical (its SignerTrustVerifier, measured against 21 real AAMVA IACAs).
"""

from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import errors

DEMO_BASE = "https://trust.bakobo.com/demo/"
"""Everything the summit mints lives below this (R6, D1): abandonable in a way a hostname is not."""

IACA_CRL = DEMO_BASE + "iaca.crl"
SDJWT_ROOT_CRL = DEMO_BASE + "sdjwt-root.crl"

MDL_DS_EKU = x509.ObjectIdentifier("1.0.18013.5.1.2")
"""ISO 18013-5's document-signer key purpose."""

ORGANIZATION = "Bakobo"
COUNTRY = "US"
STATE = "US-UT"
"""AAMVA makes stateOrProvinceName mandatory in an IACA. R6 flags the risk that US-UT under Bakobo
reads as claiming a Utah issuing authority; D3 keeps the mDL doctype out of it, and the CN says DEMO."""

IACA_CN = "Bakobo DEMO IACA (not for production)"
DS_CN = "Bakobo DEMO document signer (not for production)"
SDJWT_ROOT_CN = "Bakobo DEMO SD-JWT VC root (not for production)"
LEAF_CN = "Bakobo DEMO reissuer (not for production)"

DAYS = datetime.timedelta(days=1)
ROOT_LIFETIME = 365 * DAYS
DS_LIFETIME = 30 * DAYS
LEAF_LIFETIME = 21 * DAYS

ROOT_CEILING = 7305 * DAYS
"""Annex B's 20 years, counted as mdoc-interop counts it: twenty calendar years hold five leap days."""
DS_CEILING = 457 * DAYS
"""Annex B's document-signer ceiling, as walt.id and mdoc-interop enforce it."""
LEAF_CEILING = 90 * DAYS
"""HAIP leaves this to policy. A few weeks is the plan; ninety days is the most this repo allows."""


def iaca_root(*, key, not_before: datetime.datetime,
              lifetime: datetime.timedelta = ROOT_LIFETIME) -> x509.Certificate:
    """The ISO 18013-5 IACA: a CA whose only children are document signers."""
    _demand_p256_private(key, role="IACA root")
    not_after = _window(not_before, lifetime, profile="IACA root", ceiling=ROOT_CEILING)
    subject = _name(COUNTRY, STATE, IACA_CN)
    return (
        _root_builder(subject, key, not_before, not_after, crl=IACA_CRL)
        .add_extension(_issuer_alt_name(), critical=False)
        .sign(key, hashes.SHA256())
    )


def sdjwt_root(*, key, not_before: datetime.datetime,
               lifetime: datetime.timedelta = ROOT_LIFETIME) -> x509.Certificate:
    """The SD-JWT VC issuer root: separate from the IACA by decision (this.i @3z2hbjmz)."""
    _demand_p256_private(key, role="SD-JWT VC root")
    not_after = _window(not_before, lifetime, profile="SD-JWT VC root", ceiling=ROOT_CEILING)
    subject = _name(COUNTRY, None, SDJWT_ROOT_CN)
    return _root_builder(subject, key, not_before, not_after, crl=SDJWT_ROOT_CRL).sign(
        key, hashes.SHA256())


def document_signer(*, issuer, subject_key, not_before: datetime.datetime,
                    lifetime: datetime.timedelta = DS_LIFETIME) -> x509.Certificate:
    """An mDoc document signer over the reissuer AID's key, under the IACA.

    Country and state are copied from the IACA rather than restated, because isomdl refuses a
    document signer whose country or state differs from its IACA's, and copying cannot drift.
    """
    issuer_cert, issuer_key = _demand_issuer(issuer, crl=IACA_CRL, profile="document signer",
                                             wanted="IACA")
    _demand_p256_public(subject_key)
    not_after = _window(not_before, lifetime, profile="document signer", ceiling=DS_CEILING)
    demand_inside(issuer_cert, not_before, not_after)

    country = issuer_cert.subject.get_attributes_for_oid(NameOID.COUNTRY_NAME)[0].value
    state = issuer_cert.subject.get_attributes_for_oid(NameOID.STATE_OR_PROVINCE_NAME)[0].value
    return (
        _child_builder(_name(country, state, DS_CN), issuer_cert, issuer_key, subject_key,
                       not_before, not_after, crl=IACA_CRL)
        .add_extension(x509.ExtendedKeyUsage([MDL_DS_EKU]), critical=True)
        .add_extension(_issuer_alt_name(), critical=False)
        .sign(issuer_key, hashes.SHA256())
    )


def sdjwt_leaf(*, issuer, subject_key, iss: str, not_before: datetime.datetime,
               lifetime: datetime.timedelta = LEAF_LIFETIME) -> x509.Certificate:
    """The SD-JWT VC issuer's signing certificate, over the reissuer AID's key.

    Its SAN URI is the token's ``iss``, which is what arf-interop's verifier and the EU oracle's
    ``san-bound-to-iss`` check bind the two by. SD-JWT VC -19 §2.5 makes the issuer the subject of
    this certificate, so the binding is the stricter reading and worth keeping (R5).
    """
    issuer_cert, issuer_key = _demand_issuer(issuer, crl=SDJWT_ROOT_CRL, profile="SD-JWT leaf",
                                             wanted="SD-JWT VC root")
    _demand_p256_public(subject_key)
    if not (iss.startswith(DEMO_BASE) and len(iss) > len(DEMO_BASE)):
        raise errors.ISS_OUT_OF_SCOPE(iss=iss, base=DEMO_BASE)
    not_after = _window(not_before, lifetime, profile="SD-JWT leaf", ceiling=LEAF_CEILING)
    demand_inside(issuer_cert, not_before, not_after)

    return (
        _child_builder(_name(COUNTRY, None, LEAF_CN), issuer_cert, issuer_key, subject_key,
                       not_before, not_after, crl=SDJWT_ROOT_CRL, ca=False)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(iss)]),
                       critical=False)
        .sign(issuer_key, hashes.SHA256())
    )


# --- shared construction ---

def _name(country: str, state: str | None, cn: str) -> x509.Name:
    attributes = [x509.NameAttribute(NameOID.COUNTRY_NAME, country)]
    if state is not None:
        attributes.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state))
    attributes += [x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANIZATION),
                   x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    return x509.Name(attributes)


def _crl_point(url: str) -> x509.CRLDistributionPoints:
    """A full-name point with no reasons and no cRLIssuer, which is what Annex B allows."""
    return x509.CRLDistributionPoints([x509.DistributionPoint(
        full_name=[x509.UniformResourceIdentifier(url)], relative_name=None, reasons=None,
        crl_issuer=None)])


def _issuer_alt_name() -> x509.IssuerAlternativeName:
    return x509.IssuerAlternativeName([x509.UniformResourceIdentifier(DEMO_BASE)])


def _key_usage(*, signs_certificates: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not signs_certificates, content_commitment=False,
        key_encipherment=False, data_encipherment=False, key_agreement=False,
        key_cert_sign=signs_certificates, crl_sign=signs_certificates,
        encipher_only=False, decipher_only=False)


def _root_builder(subject, key, not_before, not_after, *, crl) -> x509.CertificateBuilder:
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(_key_usage(signs_certificates=True), critical=True)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(_crl_point(crl), critical=False)
    )


def _child_builder(subject, issuer_cert, issuer_key, subject_key, not_before, not_after, *, crl,
                   ca: bool | None = None) -> x509.CertificateBuilder:
    """A certificate one level under a root.

    ``ca=False`` adds basicConstraints; ``None`` leaves it out, because Annex B's document-signer
    profile does not list it and mdoc-interop's critical set is measured against certificates that
    follow Annex B.
    """
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject)
        .public_key(subject_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(_key_usage(signs_certificates=False), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                       critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key), critical=False)
        .add_extension(_crl_point(crl), critical=False)
    )
    if ca is False:
        builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None),
                                        critical=True)
    return builder


# --- refusals ---

def _found(key) -> str:
    curve = getattr(key, "curve", None)
    return f"{type(key).__name__}" + (f" on {curve.name}" if curve is not None else "")


def _demand_p256_private(key, *, role: str) -> None:
    if not (isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1)):
        raise errors.WRONG_CURVE(role=f"{role} private", found=_found(key))


def _demand_p256_public(key) -> None:
    if not (isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)):
        raise errors.WRONG_CURVE(role="subject public", found=_found(key))


def demand_aware(moment: datetime.datetime, field: str) -> None:
    if moment.tzinfo is None:
        raise errors.NAIVE_TIME(field=field)


def _window(not_before, lifetime, *, profile: str, ceiling) -> datetime.datetime:
    demand_aware(not_before, "not_before")
    if not (datetime.timedelta(0) < lifetime <= ceiling):
        raise errors.LIFETIME_OUT_OF_RANGE(profile=profile, lifetime=lifetime, ceiling=ceiling)
    return not_before + lifetime


ROOT_CRLS = {IACA_CRL: "IACA", SDJWT_ROOT_CRL: "SD-JWT VC root"}


def demand_root(issuer, *, profile: str):
    """The issuer pair, checked to be either of the two roots and to hold its own key."""
    cert = issuer[0]
    for crl, wanted in ROOT_CRLS.items():
        if _is_root_for(cert, crl):
            return _demand_issuer(issuer, crl=crl, profile=profile, wanted=wanted)
    raise errors.WRONG_ISSUER(profile=profile, wanted=" or ".join(ROOT_CRLS.values()),
                              issuer=cert.subject.rfc4514_string())


def _demand_issuer(issuer, *, crl: str, profile: str, wanted: str):
    """The issuer pair, checked to be the root this profile belongs under and to hold its own key.

    A root is recognised by its CRL distribution point, which is fixed per profile, together with
    CA=TRUE, so a document signer (which points at the IACA's CRL) is not mistaken for the IACA.
    """
    cert, key = issuer
    if not _is_root_for(cert, crl):
        raise errors.WRONG_ISSUER(profile=profile, wanted=wanted,
                                  issuer=cert.subject.rfc4514_string())
    _demand_p256_private(key, role=f"{wanted} issuing")
    if key.public_key() != cert.public_key():
        raise errors.ISSUER_KEY_MISMATCH(issuer=cert.subject.rfc4514_string())
    return cert, key


ROOT_PROFILES = {
    IACA_CRL: (lambda: _name(COUNTRY, STATE, IACA_CN), frozenset({
        x509.KeyUsage.oid, x509.BasicConstraints.oid, x509.SubjectKeyIdentifier.oid,
        x509.CRLDistributionPoints.oid, x509.IssuerAlternativeName.oid})),
    SDJWT_ROOT_CRL: (lambda: _name(COUNTRY, None, SDJWT_ROOT_CN), frozenset({
        x509.KeyUsage.oid, x509.BasicConstraints.oid, x509.SubjectKeyIdentifier.oid,
        x509.CRLDistributionPoints.oid})),
}
"""Per root, the subject it must carry and the exact extension set its profile issues."""

ROOT_CRITICAL = frozenset({x509.KeyUsage.oid, x509.BasicConstraints.oid})


def _is_root_for(cert: x509.Certificate, crl: str) -> bool:
    """Whether ``cert`` is a root of this CA's own profile, the one pointing at ``crl``.

    Checked against the profile rather than against the properties of roots in general: the exact
    subject, the exact extension set and criticality, keyUsage exactly keyCertSign and cRLSign,
    pathLen 0, the SKI of its own key, and a self-signature that verifies. Anything looser admits a
    lookalike that later fails for a reason nobody would connect to the issuer (Copilot on #1).
    """
    subject, extensions = ROOT_PROFILES[crl]
    present = {extension.oid for extension in cert.extensions}
    critical = {extension.oid for extension in cert.extensions if extension.critical}
    if cert.subject != subject() or cert.issuer != cert.subject:
        return False
    if present != extensions or critical != ROOT_CRITICAL:
        return False
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    urls = [name.value for point in points for name in point.full_name or ()]
    if x509.IssuerAlternativeName.oid in extensions:
        ian = cert.extensions.get_extension_for_class(x509.IssuerAlternativeName).value
        if list(ian) != list(_issuer_alt_name()):
            return False
    if not (constraints.ca and constraints.path_length == 0
            and usage == _key_usage(signs_certificates=True) and urls == [crl]
            and ski == x509.SubjectKeyIdentifier.from_public_key(cert.public_key())):
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def demand_inside(issuer_cert: x509.Certificate, start: datetime.datetime,
                  end: datetime.datetime) -> None:
    """Refuse a window that is not inside the issuer's (this.i @36bb2dvc)."""
    issuer_start, issuer_end = issuer_cert.not_valid_before_utc, issuer_cert.not_valid_after_utc
    if start < issuer_start or end > issuer_end:
        raise errors.OUTLIVES_ISSUER(start=start.isoformat(), end=end.isoformat(),
                                     issuer_start=issuer_start.isoformat(),
                                     issuer_end=issuer_end.isoformat())


