"""Root keys at rest: encrypted PKCS#8, never in a git working tree (this.i @bcuzqrrc)."""

import os
import stat
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from demo_ca import errors, keys

PASS = b"correct horse battery staple"


@pytest.fixture
def outside(tmp_path):
    """A directory known not to be inside any git working tree."""
    d = tmp_path / "keys"
    d.mkdir()
    assert keys.git_tree_of(d) is None
    return d


def test_round_trip(outside):
    key = keys.generate()
    path = outside / "iaca.key"
    keys.save(key, path, PASS)
    loaded = keys.load(path, PASS)
    assert loaded.private_numbers() == key.private_numbers()
    assert isinstance(loaded.curve, ec.SECP256R1)


def test_file_is_encrypted_pkcs8_and_owner_only(outside):
    path = outside / "iaca.key"
    keys.save(keys.generate(), path, PASS)
    pem = path.read_bytes()
    assert pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    with pytest.raises(TypeError):
        serialization.load_pem_private_key(pem, password=None)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_refuses_to_overwrite(outside, raises_code):
    path = outside / "iaca.key"
    keys.save(keys.generate(), path, PASS)
    before = path.read_bytes()
    with raises_code(errors.KEY_EXISTS):
        keys.save(keys.generate(), path, PASS)
    assert path.read_bytes() == before


def test_refuses_a_short_passphrase(outside, raises_code):
    with raises_code(errors.WEAK_PASSPHRASE):
        keys.save(keys.generate(), outside / "k", b"short")
    assert not (outside / "k").exists()


def test_wrong_passphrase(outside, raises_code):
    path = outside / "k"
    keys.save(keys.generate(), path, PASS)
    with raises_code(errors.WRONG_PASSPHRASE):
        keys.load(path, b"not the passphrase at all")


def test_missing_key(outside, raises_code):
    with raises_code(errors.KEY_MISSING):
        keys.load(outside / "absent", PASS)


def test_unencrypted_key_is_refused_on_read(outside, raises_code):
    path = outside / "plain"
    path.write_bytes(keys.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    path.chmod(0o600)
    with raises_code(errors.KEY_UNREADABLE):
        keys.load(path, PASS)


def test_garbage_is_refused_on_read(outside, raises_code):
    path = outside / "junk"
    path.write_bytes(b"not a key")
    path.chmod(0o600)
    with raises_code(errors.KEY_UNREADABLE):
        keys.load(path, PASS)


def test_non_p256_key_is_refused_on_read(outside, raises_code):
    path = outside / "p384"
    path.write_bytes(ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(PASS)))
    path.chmod(0o600)
    with raises_code(errors.WRONG_CURVE):
        keys.load(path, PASS)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "somerepo"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def test_refuses_to_save_inside_a_git_tree(repo, raises_code):
    nested = repo / "secrets" / "deep"
    nested.mkdir(parents=True)
    with raises_code(errors.KEY_IN_GIT_TREE):
        keys.save(keys.generate(), nested / "iaca.key", PASS)
    assert not (nested / "iaca.key").exists()


def test_refuses_a_directory_that_does_not_exist_yet_inside_a_git_tree(repo, raises_code):
    with raises_code(errors.KEY_IN_GIT_TREE):
        keys.save(keys.generate(), repo / "not" / "yet" / "iaca.key", PASS)


def test_refuses_to_load_from_inside_a_git_tree(repo, outside, raises_code):
    keys.save(keys.generate(), outside / "k", PASS)
    (repo / "k").write_bytes((outside / "k").read_bytes())
    with raises_code(errors.KEY_IN_GIT_TREE):
        keys.load(repo / "k", PASS)


def test_a_worktree_is_a_git_tree(repo, tmp_path, raises_code):
    """A linked worktree carries .git as a file, not a directory, and is just as committable."""
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                    "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    tree = tmp_path / "wt"
    subprocess.run(["git", "-C", str(repo), "worktree", "add", "-q", str(tree)], check=True)
    assert (tree / ".git").is_file()
    with raises_code(errors.KEY_IN_GIT_TREE):
        keys.save(keys.generate(), tree / "k", PASS)


def test_a_symlink_into_a_git_tree_is_followed(repo, outside, raises_code):
    link = outside / "link"
    link.symlink_to(repo)
    with raises_code(errors.KEY_IN_GIT_TREE):
        keys.save(keys.generate(), link / "k", PASS)


def test_encrypted_header_over_garbage_is_unreadable_not_a_wrong_passphrase(outside, raises_code):
    path = outside / "junk"
    path.write_bytes(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n"
                     b"-----END ENCRYPTED PRIVATE KEY-----\n")
    path.chmod(0o600)
    with raises_code(errors.KEY_UNREADABLE):
        keys.load(path, PASS)


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660, 0o620, 0o700, 0o500, 0o200])
def test_a_key_readable_by_anyone_else_is_refused(outside, mode, raises_code):
    """Copilot on #1: a copied root key keeps whatever mode the copy gave it."""
    path = outside / "k"
    keys.save(keys.generate(), path, PASS)
    path.chmod(mode)
    with raises_code(errors.KEY_PERMISSIONS):
        keys.load(path, PASS)


def test_owner_read_only_is_accepted(outside):
    path = outside / "k"
    keys.save(keys.generate(), path, PASS)
    path.chmod(0o400)
    assert isinstance(keys.load(path, PASS), ec.EllipticCurvePrivateKey)


def test_a_key_path_under_a_file_is_a_coded_refusal(outside, raises_code):
    """Copilot on #1: mkdir, open and write failures escaped as bare OSErrors."""
    (outside / "afile").write_text("x")
    with raises_code(errors.OUTPUT_UNWRITABLE):
        keys.save(keys.generate(), outside / "afile" / "sub" / "k", PASS)


def test_an_unwritable_key_directory_is_a_coded_refusal(outside, raises_code):
    locked = outside / "locked"
    locked.mkdir(mode=0o500)
    try:
        with raises_code(errors.OUTPUT_UNWRITABLE):
            keys.save(keys.generate(), locked / "k", PASS)
    finally:
        locked.chmod(0o700)


def test_a_failed_write_leaves_no_partial_key(outside, monkeypatch, raises_code):
    class Full:
        def __init__(self, descriptor, mode):
            os.close(descriptor)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def write(self, data):
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys.os, "fdopen", Full)
    with raises_code(errors.OUTPUT_UNWRITABLE):
        keys.save(keys.generate(), outside / "k", PASS)
    assert not (outside / "k").exists()


def test_a_key_whose_parent_is_a_file_is_a_coded_refusal(outside, raises_code):
    (outside / "afile").write_text("x")
    with raises_code(errors.OUTPUT_UNWRITABLE):
        keys.save(keys.generate(), outside / "afile" / "k", PASS)


def test_a_failing_cleanup_does_not_mask_the_coded_error(outside, monkeypatch, raises_code):
    """Codex on #1: an unlink failure during cleanup replaced OUTPUT_UNWRITABLE."""
    class Full:
        def __init__(self, descriptor, mode):
            os.close(descriptor)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def write(self, data):
            raise OSError(28, "No space left on device")

    def refuse(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(keys.os, "fdopen", Full)
    monkeypatch.setattr(keys.pathlib.Path, "unlink", refuse)
    with raises_code(errors.OUTPUT_UNWRITABLE) as caught:
        keys.save(keys.generate(), outside / "k", PASS)
    assert (outside / "k").exists(), "the partial file is left, and the error says so"
    assert "could not be removed" in str(caught.value)
    assert "Permission denied" in str(caught.value)


def test_a_failing_fdopen_closes_the_key_descriptor(outside, monkeypatch, raises_code):
    """Codex on #1: a fake fdopen that neither opens nor closes must not leak the descriptor."""
    opened = []
    real_open = keys.os.open

    def open_(path, flags, *args):
        descriptor = real_open(path, flags, *args)
        opened.append(descriptor)
        return descriptor

    def refuse(descriptor, mode):
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(keys.os, "open", open_)
    monkeypatch.setattr(keys.os, "fdopen", refuse)
    with raises_code(errors.OUTPUT_UNWRITABLE):
        keys.save(keys.generate(), outside / "k", PASS)
    with pytest.raises(OSError):
        os.fstat(opened[0])
    assert not (outside / "k").exists()
