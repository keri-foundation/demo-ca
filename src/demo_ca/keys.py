"""Root keys at rest: passphrase-encrypted PKCS#8, never inside a git working tree (this.i @bcuzqrrc)."""

from __future__ import annotations

import os
import pathlib
import stat

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import errors

MINIMUM_PASSPHRASE = 12


def generate() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def git_tree_of(path) -> pathlib.Path | None:
    """The git working tree containing ``path``, or ``None``.

    Resolved first, so a symlink pointing into a repo counts as inside it. A ``.git`` that is a
    file marks a linked worktree or a submodule, which is just as committable as a directory.
    Checked by walking up rather than by asking git, so the answer does not depend on git being
    installed or on the caller's environment variables.
    """
    here = pathlib.Path(path).expanduser().resolve()
    for candidate in (here, *here.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _demand_outside_git(path) -> pathlib.Path:
    resolved = pathlib.Path(path).expanduser().resolve()
    tree = git_tree_of(resolved)
    if tree is not None:
        raise errors.KEY_IN_GIT_TREE(path=str(resolved), tree=str(tree))
    return resolved


def save(key: ec.EllipticCurvePrivateKey, path, passphrase: bytes) -> pathlib.Path:
    """Write ``key`` encrypted under ``passphrase``, owner-read-write only, never overwriting.

    The file is created with O_EXCL and mode 0600 in one call, so there is no moment at which it
    exists with wider permissions or replaces something already there.
    """
    resolved = _demand_outside_git(path)
    if len(passphrase) < MINIMUM_PASSPHRASE:
        raise errors.WEAK_PASSPHRASE(length=len(passphrase), minimum=MINIMUM_PASSPHRASE)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(passphrase))
    try:
        resolved.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(resolved, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if resolved.exists():
            raise errors.KEY_EXISTS(path=str(resolved)) from None
        raise errors.OUTPUT_UNWRITABLE(path=str(resolved),
                                       cause="its parent is not a directory") from None
    except OSError as cause:
        raise errors.OUTPUT_UNWRITABLE(path=str(resolved), cause=cause.strerror) from None
    try:
        try:
            out = os.fdopen(descriptor, "wb")
        except OSError:
            os.close(descriptor)
            raise
        with out:
            out.write(pem)
    except OSError as cause:
        # Removing the partial file is best effort. If that fails too, the coded error is still
        # the one raised, and it says a partial file was left behind.
        reason = cause.strerror
        try:
            resolved.unlink()
        except OSError as leftover:
            reason = (f"{reason}, and the partial file could not be removed "
                      f"({leftover.strerror})")
        raise errors.OUTPUT_UNWRITABLE(path=str(resolved), cause=reason) from None
    return resolved


def load(path, passphrase: bytes) -> ec.EllipticCurvePrivateKey:
    """Read an encrypted root key, refusing an unencrypted one and anything that is not P-256.

    The file's mode is checked before a byte is read, and only 0600 or 0400 is accepted: save()
    only ever writes 0600, so any other mode means the file was copied or changed by something
    else.
    """
    resolved = _demand_outside_git(path)
    try:
        mode = stat.S_IMODE(os.stat(resolved).st_mode)
    except FileNotFoundError:
        raise errors.KEY_MISSING(path=str(resolved)) from None
    if mode not in (0o600, 0o400):
        raise errors.KEY_PERMISSIONS(path=str(resolved), mode=oct(mode))
    pem = resolved.read_bytes()
    if not pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise errors.KEY_UNREADABLE(path=str(resolved), cause="it is not an encrypted PKCS#8 PEM")
    try:
        key = serialization.load_pem_private_key(pem, password=passphrase)
    except ValueError as cause:
        # cryptography says "Incorrect password" for a failed decrypt and "Could not deserialize"
        # for a structure it cannot parse; only the first means the passphrase was wrong.
        if str(cause).startswith("Incorrect password"):
            raise errors.WRONG_PASSPHRASE(path=str(resolved)) from None
        raise errors.KEY_UNREADABLE(path=str(resolved), cause=str(cause)) from None
    if not (isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1)):
        raise errors.WRONG_CURVE(role="root private", found=type(key).__name__)
    return key
