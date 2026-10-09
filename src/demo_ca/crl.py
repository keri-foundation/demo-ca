"""CRLs for the two roots. The IACA and document-signer profiles make a distribution point
mandatory, and a point that serves nothing is a fetch every strict verifier fails on."""

from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import CRLEntryExtensionOID, ExtensionOID

from . import errors, profiles

NEXT_UPDATE_AFTER = datetime.timedelta(days=7)

MAX_SERIAL = 2 ** 159
"""RFC 5280 §4.1.2.2 allows at most 20 octets, and a DER INTEGER spends its top bit on the sign."""


def issue(*, issuer, this_update: datetime.datetime, number: int, revoked=(),
          next_update_after: datetime.timedelta = NEXT_UPDATE_AFTER,
          previous: x509.CertificateRevocationList | None = None) -> x509.CertificateRevocationList:
    """A CRL from one of the roots, listing ``revoked`` as ``(serial, revocation time)`` pairs.

    ``number`` is the CRL number RFC 5280 §5.2.3 requires to increase; the caller owns the sequence,
    because only the caller knows which CRL it published last.

    ``previous`` is the CRL this one replaces. A CRL is the whole revocation state, not a delta, so
    every entry it listed is carried forward unchanged, and a serial it already revoked keeps its
    original entry (this.i @4xn5yyuq). It must be this root's own CRL.
    """
    cert, key = profiles.demand_root(issuer, profile="CRL")
    profiles.demand_aware(this_update, "this_update")
    if number < 1:
        raise errors.CRL_NUMBER_OUT_OF_RANGE(number=number)
    if next_update_after <= datetime.timedelta(0):
        raise errors.LIFETIME_OUT_OF_RANGE(profile="CRL", lifetime=next_update_after,
                                           ceiling="the issuer's remaining validity")
    next_update = this_update + next_update_after
    profiles.demand_inside(cert, this_update, next_update)
    carried = () if previous is None else _demand_own(previous, cert, number)

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert.subject)
        .last_update(this_update)
        .next_update(next_update)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                       critical=False)
        .add_extension(x509.CRLNumber(number), critical=False)
    )
    for entry in carried:
        builder = builder.add_revoked_certificate(entry)
    already = {entry.serial_number for entry in carried}
    for serial, when in revoked:
        if not 0 < serial < MAX_SERIAL:
            raise errors.SERIAL_OUT_OF_RANGE(serial=serial)
        profiles.demand_aware(when, "revocation time")
        if serial in already:
            continue
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(when).build())
    return builder.sign(key, hashes.SHA256())


def _demand_own(previous: x509.CertificateRevocationList, root: x509.Certificate,
                number: int) -> list:
    """The entries of ``previous``, once it is shown to be ``root``'s own complete CRL and
    ``number`` to come after it.

    Its issuer is checked by name and by signature, since two roots of one profile share a name. It
    may carry only the extensions this module issues: anything else, a delta indicator or an
    issuing distribution point that scopes it to some certificates or reasons, means it does not
    list every revocation, and carrying it forward would drop the rest. One with no number has no
    sequence to continue, and one whose extensions or entries do not parse is refused with a code.
    """
    if previous.issuer != root.subject or not previous.is_signature_valid(root.public_key()):
        raise errors.PREVIOUS_CRL_FOREIGN(found=previous.issuer.rfc4514_string(),
                                          issuer=root.subject.rfc4514_string())
    try:
        extensions = previous.extensions
        entries = list(previous)
        for entry in entries:
            _demand_revocation(entry)
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        raise errors.PREVIOUS_CRL_INCOMPLETE(
            problem="has an extension that does not parse") from None
    extra = {e.oid.dotted_string for e in extensions} - _ISSUED_EXTENSIONS
    if extra:
        raise errors.PREVIOUS_CRL_INCOMPLETE(
            problem=f"carries extensions this CA never issues ({', '.join(sorted(extra))}), so it "
                    "may not list every revocation")
    try:
        before = extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        raise errors.PREVIOUS_CRL_INCOMPLETE(problem="carries no CRL number") from None
    if number <= before:
        raise errors.CRL_NUMBER_NOT_INCREASING(number=number, previous=before)
    return entries


def _demand_revocation(entry: x509.RevokedCertificate) -> None:
    """Refuse an entry that, copied into a complete CRL, would not mean "this serial is revoked
    by this root": removeFromCRL means the opposite and belongs only in a delta CRL, and any
    extension beyond a reason or an invalidity date, such as a certificate issuer, changes what
    the entry refers to."""
    for extension in entry.extensions:
        if extension.oid.dotted_string not in _ENTRY_EXTENSIONS or (
                extension.value == x509.CRLReason(x509.ReasonFlags.remove_from_crl)):
            raise errors.PREVIOUS_CRL_INCOMPLETE(
                problem=f"lists serial {entry.serial_number:x} with an entry this CA would not "
                        "carry forward as a revocation")


_ENTRY_EXTENSIONS = {CRLEntryExtensionOID.CRL_REASON.dotted_string,
                     CRLEntryExtensionOID.INVALIDITY_DATE.dotted_string}

_ISSUED_EXTENSIONS = {ExtensionOID.AUTHORITY_KEY_IDENTIFIER.dotted_string,
                      ExtensionOID.CRL_NUMBER.dotted_string}
"""What ``issue`` puts on a CRL. A previous CRL with anything more was not made here as a complete
CRL, and is not carried forward."""
