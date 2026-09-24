"""A certificate's digest as a KERI seal, and the command that anchors it (this.i @rvhv2gsf).

The digest is a CESR Blake3-256 over the certificate's DER: byte for byte what keripy's
``Diger(ser=der).qb64`` produces, and therefore what arf-interop's ``certificate_digest`` computes
when it later walks the reissuer's KEL looking for the anchor. Computed here with blake3 alone, so a
CA that needs one hash function does not inherit a KERI stack; the suite checks it against keripy.
"""

from __future__ import annotations

import json
import os
import shlex
from base64 import urlsafe_b64encode

import blake3
from cryptography import x509
from cryptography.hazmat.primitives import serialization

SEAL_FIELD = "d"
"""A KERI digest seal keys its digest under ``d``, which is what an interaction event carries."""

BLAKE3_256 = "E"
"""CESR's one-character code for a Blake3-256 digest."""

HETI_PROJECT = "../arf-interop"
"""Where ``uv run`` finds a heti to open the lockbox with: arf-interop, because it pins the heti that
signs with the reissuer's facet, and a lockbox is only as readable as the heti that wrote it."""

_ANCHOR = (
    "import asyncio, json, os, sys; "
    "from heti.anchored.produce import Lockbox; "
    'box = Lockbox.open(path=sys.argv[1], passcode=os.environ["HETI_PASSCODE"]); '
    "state = asyncio.run(box.facet(alias=sys.argv[2]).anchor(seals=[json.loads(sys.argv[3])])); "
    "box.close(); print(state)"
)


def certificate_digest(cert: x509.Certificate) -> str:
    """The CESR qb64 Blake3-256 digest of the certificate's DER.

    CESR pads a 32-byte value with one leading zero byte so it encodes to whole base64 quanta, then
    puts the code where the pad's single character would have been.
    """
    raw = blake3.blake3(cert.public_bytes(serialization.Encoding.DER)).digest()
    return BLAKE3_256 + urlsafe_b64encode(b"\x00" + raw).decode("ascii")[1:]


def seal(cert: x509.Certificate) -> dict:
    """The seal an interaction event carries for this certificate."""
    return {SEAL_FIELD: certificate_digest(cert)}


def anchor_command(cert: x509.Certificate, *, lockbox: str, alias: str,
                   project: str = HETI_PROJECT) -> str:
    """The one shell command that anchors this certificate's seal in the reissuer's KEL.

    The lockbox passcode is read from ``HETI_PASSCODE`` and never appears on the command line,
    where it would land in shell history and in every process listing. Every argument is quoted,
    the project path included, and ``~`` is expanded here because quoting stops the shell doing it.
    """
    sealed = json.dumps(seal(cert), separators=(",", ":"))
    return " ".join([
        "uv", "run", "--project", shlex.quote(os.path.expanduser(project)), "python", "-c",
        shlex.quote(_ANCHOR),
        shlex.quote(lockbox), shlex.quote(alias), shlex.quote(sealed),
    ])
