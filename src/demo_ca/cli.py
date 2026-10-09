"""``demo-ca``: the summit's two roots, their certificates and CRLs, from a shell.

Every issuing command prints the new certificate's serial and its KERI seal, and, given the
reissuer's lockbox and alias, the one command that anchors the seal (this.i @rvhv2gsf). Nothing is
written until every check has passed, so a refusal leaves the disk as it was.

The root-key passphrase comes from ``DEMO_CA_PASSPHRASE`` or, failing that, a prompt.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import getpass
import json
import os
import pathlib
import stat
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import crl, errors, keys, profiles, seal

PASSPHRASE_ENV = "DEMO_CA_PASSPHRASE"


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        arguments.handler(arguments)
    except errors.BakoboError as refusal:
        print(f"demo-ca: {refusal.code}: {refusal}", file=sys.stderr)
        return 2
    return 0


# --- commands ---

def _root(a) -> None:
    out = _fresh(a.out)
    if pathlib.Path(a.key).expanduser().resolve() == out.expanduser().resolve():
        raise errors.PATHS_COLLIDE(path=str(out.expanduser().resolve()))
    passphrase = _passphrase(confirm=True)
    key = keys.generate()
    make = profiles.iaca_root if a.kind == "iaca" else profiles.sdjwt_root
    cert = make(key=key, not_before=_moment(a.not_before, "--not-before"),
                lifetime=_days(a.days, profiles.ROOT_LIFETIME))
    # The certificate first, so a path that cannot be written stops before the key exists; and
    # if the key then cannot be saved, the certificate goes too, since nothing can sign under it.
    _write(cert, out)
    try:
        keys.save(key, a.key, passphrase)
    except BaseException:
        out.unlink()
        raise
    _report(cert, out, a)


def _ds(a) -> None:
    out = _fresh(a.out)
    cert = profiles.document_signer(
        issuer=_issuer(a), subject_key=_subject_key(a.subject_key),
        not_before=_moment(a.not_before, "--not-before"),
        lifetime=_days(a.days, profiles.DS_LIFETIME))
    _publish(cert, out, a)


def _leaf(a) -> None:
    out = _fresh(a.out)
    cert = profiles.sdjwt_leaf(
        issuer=_issuer(a), subject_key=_subject_key(a.subject_key), iss=a.iss,
        not_before=_moment(a.not_before, "--not-before"),
        lifetime=_days(a.days, profiles.LEAF_LIFETIME))
    _publish(cert, out, a)


def _crl(a) -> None:
    this_update = _moment(a.this_update, "--this-update")
    issuer = _issuer(a)
    # The CRL being replaced is read first, so its revocations carry into the new one rather than
    # vanishing from it (this.i @4xn5yyuq).
    # Two runs at once can still each read the same CRL and the later rename wins ~66ev.
    previous = _demand_replaceable_crl(pathlib.Path(a.out), issuer[0])
    issued = crl.issue(
        issuer=issuer, this_update=this_update, number=a.number,
        revoked=[(_serial(text), this_update) for text in a.revoke],
        next_update_after=datetime.timedelta(days=a.days), previous=previous)
    _replace_atomically(pathlib.Path(a.out), issued.public_bytes(serialization.Encoding.PEM))
    print(f"wrote {a.out}")


def _seal(a) -> None:
    _announce(_certificate(a.cert), a)


# --- reading and writing ---

def _publish(cert: x509.Certificate, out: pathlib.Path, a) -> None:
    _write(cert, out)
    _report(cert, out, a)


def _replace_atomically(out: pathlib.Path, data: bytes) -> None:
    """Publish ``data`` at ``out`` so that a crash or failure leaves the old CRL or the new one,
    never a mix and never a partial file.

    The data goes to a 0600 temporary file beside ``out``. Once it is complete it is made 0644 (a
    CRL is public) through its descriptor, fsynced, and renamed over ``out``, and the directory,
    opened before anything was published, is fsynced so the rename survives a crash. Every
    descriptor is closed on every path.
    """
    try:
        descriptor, temporary = tempfile.mkstemp(dir=out.parent, prefix=f".{out.name}.",
                                                 suffix=".tmp")
    except OSError as cause:
        raise errors.OUTPUT_UNWRITABLE(path=str(out), cause=cause.strerror) from None
    with contextlib.ExitStack() as closing:
        try:
            try:
                handle = os.fdopen(descriptor, "wb")
            except OSError:
                os.close(descriptor)
                raise
            with handle:
                # The directory is opened before anything is published, so a failure there is
                # reported while the old CRL is still in place.
                directory = _open_directory(out.parent)
                closing.callback(os.close, directory)
                handle.write(data)
                handle.flush()
                # The final mode goes on the open descriptor, before the fsync that makes it
                # durable; a path-based chmod could follow a symlink swapped in meanwhile.
                os.fchmod(handle.fileno(), 0o644)
                os.fsync(handle.fileno())
            os.replace(temporary, out)
            os.fsync(directory)
        except OSError as cause:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise errors.OUTPUT_UNWRITABLE(path=str(out), cause=cause.strerror) from None


def _open_directory(path: pathlib.Path) -> int:
    """A read-only descriptor on ``path``, which must be a directory.

    O_DIRECTORY makes the kernel refuse anything else. Where the platform lacks it, the check is
    made on the opened descriptor instead, and the descriptor is closed before refusing.
    """
    flag = getattr(os, "O_DIRECTORY", None)
    if flag is not None:
        return os.open(path, os.O_RDONLY | flag)
    descriptor = os.open(path, os.O_RDONLY)
    if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise NotADirectoryError(20, "Not a directory", str(path))
    return descriptor


def _write(cert: x509.Certificate, out: pathlib.Path) -> None:
    try:
        with open(out, "xb") as handle:
            handle.write(cert.public_bytes(serialization.Encoding.PEM))
    except OSError as cause:
        raise errors.OUTPUT_UNWRITABLE(path=str(out), cause=cause.strerror) from None


def _report(cert: x509.Certificate, out: pathlib.Path, a) -> None:
    print(f"wrote {out}")
    print(f"serial {cert.serial_number:x}")
    _announce(cert, a)


def _announce(cert: x509.Certificate, a) -> None:
    print("seal " + json.dumps(seal.seal(cert), separators=(",", ":")))
    if a.lockbox and a.alias:
        print("anchor " + seal.anchor_command(cert, lockbox=a.lockbox, alias=a.alias))


def _fresh(path) -> pathlib.Path:
    out = pathlib.Path(path)
    if out.exists():
        raise errors.OUTPUT_EXISTS(path=str(out))
    return out


def _demand_replaceable_crl(out: pathlib.Path,
                            root: x509.Certificate) -> x509.CertificateRevocationList | None:
    """The CRL already at ``out``, or None if there is none.

    A CRL is republished, so its file may be replaced, but only by a CRL from the same root: same
    issuer name and signed by the same key, since two roots of one profile share a name. Anything
    else at that path, a root key or a certificate most dangerously, is refused before a byte is
    written.
    """
    if not out.exists():
        return None
    try:
        existing = x509.load_pem_x509_crl(out.read_bytes())
    except (OSError, ValueError):
        raise errors.OUTPUT_EXISTS(path=str(out)) from None
    if existing.issuer != root.subject or not existing.is_signature_valid(root.public_key()):
        raise errors.OUTPUT_EXISTS(path=str(out))
    return existing


def _passphrase(*, confirm: bool = False) -> bytes:
    given = os.environ.get(PASSPHRASE_ENV)
    if given is not None:
        return given.encode()
    first = getpass.getpass("Root key passphrase: ")
    if confirm and getpass.getpass("Again, to confirm: ") != first:
        raise errors.PASSPHRASE_MISMATCH()
    return first.encode()


def _issuer(a):
    cert = _certificate(a.root_cert)
    return cert, keys.load(a.root_key, _passphrase())


def _certificate(path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(pathlib.Path(path).read_bytes())
    except (OSError, ValueError) as cause:
        raise errors.CERTIFICATE_UNREADABLE(path=str(path), cause=str(cause)) from None


def _subject_key(path):
    try:
        return serialization.load_pem_public_key(pathlib.Path(path).read_bytes())
    except (OSError, ValueError) as cause:
        raise errors.SUBJECT_KEY_UNREADABLE(path=str(path), cause=str(cause)) from None


def _moment(text: str | None, field: str) -> datetime.datetime:
    if text is None:
        return datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    try:
        moment = datetime.datetime.fromisoformat(text)
    except ValueError:
        raise errors.MALFORMED_TIME(field=field, text=text) from None
    profiles.demand_aware(moment, field)
    return moment


def _serial(text: str) -> int:
    try:
        return int(text, 0)
    except ValueError:
        raise errors.MALFORMED_SERIAL(text=text) from None


def _days(days: int | None, default: datetime.timedelta) -> datetime.timedelta:
    return default if days is None else datetime.timedelta(days=days)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="demo-ca",
        description="The SEDI Summit demo CA. Every name says DEMO; nothing here is for production.")
    commands = parser.add_subparsers(required=True)

    def anchoring(p):
        p.add_argument("--lockbox", help="the reissuer's heti lockbox, to print the anchor command")
        p.add_argument("--alias", help="the reissuer facet's alias in that lockbox")

    def issuing(p, days_help):
        p.add_argument("--root-key", required=True, help="the root's encrypted PKCS#8 key")
        p.add_argument("--root-cert", required=True, help="the root's PEM certificate")
        p.add_argument("--subject-key", required=True,
                       help="the reissuer AID's P-256 public key, PEM")
        p.add_argument("--out", required=True, help="where to write the PEM certificate")
        p.add_argument("--not-before", help="ISO 8601 with an offset; default now")
        p.add_argument("--days", type=int, help=days_help)
        anchoring(p)

    root = commands.add_parser("root", help="make a root: a new key and its self-signed certificate")
    root.add_argument("kind", choices=["iaca", "sdjwt"])
    root.add_argument("--key", required=True, help="where to write the encrypted key, outside git")
    root.add_argument("--out", required=True, help="where to write the PEM certificate")
    root.add_argument("--not-before", help="ISO 8601 with an offset; default now")
    root.add_argument("--days", type=int, help="lifetime in days; default 365")
    anchoring(root)
    root.set_defaults(handler=_root)

    ds = commands.add_parser("ds", help="issue an mDoc document signer under the IACA")
    issuing(ds, "lifetime in days; default 30, at most 457")
    ds.set_defaults(handler=_ds)

    leaf = commands.add_parser("leaf", help="issue the SD-JWT VC issuer leaf under its root")
    issuing(leaf, "lifetime in days; default 21, at most 90")
    leaf.add_argument("--iss", required=True, help="the token's iss, carried as the SAN URI")
    leaf.set_defaults(handler=_leaf)

    revocations = commands.add_parser("crl", help="issue a CRL from either root")
    revocations.add_argument("--root-key", required=True)
    revocations.add_argument("--root-cert", required=True)
    revocations.add_argument("--number", type=int, required=True,
                             help="the CRL number; each published CRL takes the next")
    revocations.add_argument("--revoke", action="append", default=[],
                             help="a serial to list as revoked (hex with 0x, or decimal)")
    revocations.add_argument("--this-update", help="ISO 8601 with an offset; default now")
    revocations.add_argument("--days", type=int, default=7, help="until nextUpdate; default 7")
    revocations.add_argument("--out", required=True, help="where to write the PEM CRL")
    revocations.set_defaults(handler=_crl)

    sealing = commands.add_parser("seal", help="print a certificate's KERI seal")
    sealing.add_argument("cert")
    anchoring(sealing)
    sealing.set_defaults(handler=_seal)
    return parser
