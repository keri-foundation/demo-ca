"""CRLs for the two roots. The IACA and document-signer profiles make a distribution point
mandatory, and a point that serves nothing is a fetch every strict verifier fails on."""

from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from . import errors, profiles

NEXT_UPDATE_AFTER = datetime.timedelta(days=7)

MAX_SERIAL = 2 ** 159
"""RFC 5280 §4.1.2.2 allows at most 20 octets, and a DER INTEGER spends its top bit on the sign."""


def issue(*, issuer, this_update: datetime.datetime, number: int, revoked=(),
          next_update_after: datetime.timedelta = NEXT_UPDATE_AFTER) -> x509.CertificateRevocationList:
    """A CRL from one of the roots, listing ``revoked`` as ``(serial, revocation time)`` pairs.

    ``number`` is the CRL number RFC 5280 §5.2.3 requires to increase; the caller owns the sequence,
    because only the caller knows which CRL it published last.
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

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert.subject)
        .last_update(this_update)
        .next_update(next_update)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                       critical=False)
        .add_extension(x509.CRLNumber(number), critical=False)
    )
    for serial, when in revoked:
        if not 0 < serial < MAX_SERIAL:
            raise errors.SERIAL_OUT_OF_RANGE(serial=serial)
        profiles.demand_aware(when, "revocation time")
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(when).build())
    return builder.sign(key, hashes.SHA256())
