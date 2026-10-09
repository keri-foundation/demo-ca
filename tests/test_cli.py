"""The command line: the whole demo CA from a shell, with keys outside any git tree."""

import datetime
import json
import pathlib
import os
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from demo_ca import cli, errors, keys, seal

PASS = "correct horse battery staple"
NB = "2026-10-01T00:00:00+00:00"
ISS = "https://trust.bakobo.com/demo/reissuer"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_CA_PASSPHRASE", PASS)
    home = tmp_path / "ca"
    home.mkdir()
    assert keys.git_tree_of(home) is None
    return home


@pytest.fixture
def subject_pem(env):
    path = env / "aid.pub.pem"
    path.write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return path


def run(capsys, *argv):
    code = cli.main([str(a) for a in argv])
    out, err = capsys.readouterr()
    return code, out, err


def cert_at(path):
    return x509.load_pem_x509_certificate(path.read_bytes())


def seal_line(out):
    [line] = [l for l in out.splitlines() if l.startswith("seal ")]
    return json.loads(line.removeprefix("seal "))


def make_root(capsys, env, kind):
    code, out, err = run(capsys, "root", kind, "--key", env / f"{kind}.key",
                         "--out", env / f"{kind}.pem", "--not-before", NB)
    assert code == 0, err
    return out


def test_root_writes_an_encrypted_key_and_a_certificate_and_prints_its_seal(capsys, env):
    out = make_root(capsys, env, "iaca")
    cert = cert_at(env / "iaca.pem")
    assert "DEMO IACA" in cert.subject.rfc4514_string()
    assert (env / "iaca.key").read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY")
    assert seal_line(out) == seal.seal(cert)
    assert keys.load(env / "iaca.key", PASS.encode()).public_key() == cert.public_key()


def test_root_days_sets_the_lifetime(capsys, env):
    code, _, err = run(capsys, "root", "sdjwt", "--key", env / "k", "--out", env / "c.pem",
                       "--not-before", NB, "--days", 200)
    assert code == 0, err
    c = cert_at(env / "c.pem")
    assert (c.not_valid_after_utc - c.not_valid_before_utc).days == 200


def test_ds_and_leaf_chain_and_print_seals(capsys, env, subject_pem):
    make_root(capsys, env, "iaca")
    make_root(capsys, env, "sdjwt")
    code, out, err = run(capsys, "ds", "--root-key", env / "iaca.key", "--root-cert",
                         env / "iaca.pem", "--subject-key", subject_pem, "--out", env / "ds.pem",
                         "--not-before", NB)
    assert code == 0, err
    ds = cert_at(env / "ds.pem")
    ds.verify_directly_issued_by(cert_at(env / "iaca.pem"))
    assert seal_line(out) == seal.seal(ds)

    code, out, err = run(capsys, "leaf", "--root-key", env / "sdjwt.key", "--root-cert",
                         env / "sdjwt.pem", "--subject-key", subject_pem, "--iss", ISS,
                         "--out", env / "leaf.pem", "--not-before", NB, "--days", 14)
    assert code == 0, err
    leaf = cert_at(env / "leaf.pem")
    leaf.verify_directly_issued_by(cert_at(env / "sdjwt.pem"))
    assert (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days == 14
    assert f"serial {leaf.serial_number:x}" in out


def test_anchor_command_printed_when_lockbox_and_alias_are_given(capsys, env):
    code, out, err = run(capsys, "root", "iaca", "--key", env / "k", "--out", env / "c.pem",
                         "--not-before", NB, "--lockbox", "/secure/box", "--alias", "reissuer")
    assert code == 0, err
    [line] = [l for l in out.splitlines() if l.startswith("anchor ")]
    assert line.removeprefix("anchor ") == seal.anchor_command(
        cert_at(env / "c.pem"), lockbox="/secure/box", alias="reissuer")


def test_seal_subcommand(capsys, env):
    make_root(capsys, env, "iaca")
    code, out, _ = run(capsys, "seal", env / "iaca.pem", "--lockbox", "/b", "--alias", "a")
    assert code == 0
    assert seal_line(out) == seal.seal(cert_at(env / "iaca.pem"))
    assert "anchor uv run" in out


def test_crl_with_a_revocation(capsys, env, subject_pem):
    make_root(capsys, env, "sdjwt")
    run(capsys, "leaf", "--root-key", env / "sdjwt.key", "--root-cert", env / "sdjwt.pem",
        "--subject-key", subject_pem, "--iss", ISS, "--out", env / "leaf.pem", "--not-before", NB)
    serial = cert_at(env / "leaf.pem").serial_number
    code, _, err = run(capsys, "crl", "--root-key", env / "sdjwt.key", "--root-cert",
                       env / "sdjwt.pem", "--number", 7, "--revoke", hex(serial),
                       "--this-update", "2026-10-02T00:00:00+00:00", "--out", env / "root.crl")
    assert code == 0, err
    issued = x509.load_pem_x509_crl((env / "root.crl").read_bytes())
    assert issued.get_revoked_certificate_by_serial_number(serial) is not None
    assert issued.next_update_utc.isoformat() == "2026-10-09T00:00:00+00:00"
    # A CRL is republished, so its file may be replaced.
    code, _, err = run(capsys, "crl", "--root-key", env / "sdjwt.key", "--root-cert",
                       env / "sdjwt.pem", "--number", 8, "--this-update",
                       "2026-10-03T00:00:00+00:00", "--out", env / "root.crl")
    assert code == 0, err
    # Tick 2vva: republishing without repeating --revoke must not unrevoke the serial.
    renewed = x509.load_pem_x509_crl((env / "root.crl").read_bytes())
    assert renewed.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 8
    entry = renewed.get_revoked_certificate_by_serial_number(serial)
    assert entry is not None
    assert entry.revocation_date_utc.isoformat() == "2026-10-02T00:00:00+00:00"


def test_certificate_output_is_never_overwritten(capsys, env):
    make_root(capsys, env, "iaca")
    before = (env / "iaca.pem").read_bytes()
    code, _, err = run(capsys, "root", "iaca", "--key", env / "other.key",
                       "--out", env / "iaca.pem", "--not-before", NB)
    assert code == 2
    assert errors.OUTPUT_EXISTS.code in err
    assert (env / "iaca.pem").read_bytes() == before
    assert not (env / "other.key").exists(), "nothing is written when the refusal comes first"


def test_refusals_print_the_code_and_exit_2(capsys, env, subject_pem):
    make_root(capsys, env, "iaca")
    code, out, err = run(capsys, "leaf", "--root-key", env / "iaca.key", "--root-cert",
                         env / "iaca.pem", "--subject-key", subject_pem, "--iss", ISS,
                         "--out", env / "leaf.pem", "--not-before", NB)
    assert code == 2 and out == ""
    assert errors.WRONG_ISSUER.code in err
    assert not (env / "leaf.pem").exists()


def test_naive_not_before_is_refused(capsys, env):
    code, _, err = run(capsys, "root", "iaca", "--key", env / "k", "--out", env / "c",
                       "--not-before", "2026-10-01T00:00:00")
    assert code == 2 and errors.NAIVE_TIME.code in err


def test_unreadable_inputs(capsys, env):
    make_root(capsys, env, "iaca")
    (env / "junk").write_text("junk")
    code, _, err = run(capsys, "ds", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--subject-key", env / "junk", "--out", env / "ds.pem")
    assert code == 2 and errors.SUBJECT_KEY_UNREADABLE.code in err
    code, _, err = run(capsys, "ds", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--subject-key", env / "absent", "--out", env / "ds.pem")
    assert code == 2 and errors.SUBJECT_KEY_UNREADABLE.code in err
    code, _, err = run(capsys, "seal", env / "junk")
    assert code == 2 and errors.CERTIFICATE_UNREADABLE.code in err
    code, _, err = run(capsys, "seal", env / "absent")
    assert code == 2 and errors.CERTIFICATE_UNREADABLE.code in err


def test_default_not_before_is_now(capsys, env):
    import datetime
    before = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    code, _, err = run(capsys, "root", "iaca", "--key", env / "k", "--out", env / "c.pem")
    assert code == 0, err
    assert before <= cert_at(env / "c.pem").not_valid_before_utc <= datetime.datetime.now(
        datetime.UTC)


def test_passphrase_is_prompted_when_not_in_the_environment(capsys, env, monkeypatch):
    monkeypatch.delenv("DEMO_CA_PASSPHRASE")
    answers = iter([PASS, PASS, PASS])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(answers))
    code, _, err = run(capsys, "root", "iaca", "--key", env / "k", "--out", env / "c.pem",
                       "--not-before", NB)
    assert code == 0, err
    code, _, err = run(capsys, "crl", "--root-key", env / "k", "--root-cert", env / "c.pem",
                       "--number", 1, "--this-update", NB, "--out", env / "x.crl")
    assert code == 0, err


def test_a_mistyped_confirmation_writes_nothing(capsys, env, monkeypatch):
    monkeypatch.delenv("DEMO_CA_PASSPHRASE")
    answers = iter([PASS, PASS + "x"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(answers))
    code, _, err = run(capsys, "root", "iaca", "--key", env / "k", "--out", env / "c.pem",
                       "--not-before", NB)
    assert code == 2 and errors.PASSPHRASE_MISMATCH.code in err
    assert not (env / "k").exists() and not (env / "c.pem").exists()


def test_console_script_is_installed(env):
    result = subprocess.run(["demo-ca", "--help"], capture_output=True, text=True)
    assert result.returncode == 0 and "root" in result.stdout


def test_malformed_time_is_a_coded_refusal(capsys, env):
    code, _, err = run(capsys, "root", "iaca", "--key", env / "k", "--out", env / "c",
                       "--not-before", "next tuesday")
    assert code == 2 and errors.MALFORMED_TIME.code in err


def test_crl_out_refuses_to_replace_a_key_or_certificate(capsys, env):
    """Copilot on #1: --out on crl truncated whatever was there, root keys included."""
    make_root(capsys, env, "iaca")
    for victim in ("iaca.key", "iaca.pem"):
        before = (env / victim).read_bytes()
        code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                           env / "iaca.pem", "--number", 1, "--this-update", NB,
                           "--out", env / victim)
        assert code == 2 and errors.OUTPUT_EXISTS.code in err
        assert (env / victim).read_bytes() == before


def test_crl_out_refuses_to_replace_another_roots_crl(capsys, env):
    make_root(capsys, env, "iaca")
    make_root(capsys, env, "sdjwt")
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 1, "--this-update", NB,
                       "--out", env / "shared.crl")
    assert code == 0, err
    before = (env / "shared.crl").read_bytes()
    code, _, err = run(capsys, "crl", "--root-key", env / "sdjwt.key", "--root-cert",
                       env / "sdjwt.pem", "--number", 1, "--this-update", NB,
                       "--out", env / "shared.crl")
    assert code == 2 and errors.OUTPUT_EXISTS.code in err
    assert (env / "shared.crl").read_bytes() == before


def test_key_and_out_may_not_name_the_same_file(capsys, env):
    """Copilot on #1: the key was written first, then the certificate write failed on it."""
    code, _, err = run(capsys, "root", "iaca", "--key", env / "same", "--out", env / "same",
                       "--not-before", NB)
    assert code == 2 and errors.PATHS_COLLIDE.code in err
    assert not (env / "same").exists()


def test_key_and_out_collide_through_a_symlinked_directory(capsys, env):
    (env / "real").mkdir()
    (env / "alias").symlink_to(env / "real")
    code, _, err = run(capsys, "root", "iaca", "--key", env / "real" / "x", "--out",
                       env / "alias" / "x", "--not-before", NB)
    assert code == 2 and errors.PATHS_COLLIDE.code in err
    assert not (env / "real" / "x").exists()


def test_crl_serial_zero_is_a_coded_refusal(capsys, env):
    make_root(capsys, env, "iaca")
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 1, "--revoke", "0", "--this-update", NB,
                       "--out", env / "x.crl")
    assert code == 2 and errors.SERIAL_OUT_OF_RANGE.code in err
    assert not (env / "x.crl").exists()


def test_an_unwritable_output_leaves_no_root_key(capsys, env):
    """Copilot on #1: the key was saved before the certificate path was known to be writable."""
    code, _, err = run(capsys, "root", "iaca", "--key", env / "iaca.key",
                       "--out", env / "missing-dir" / "iaca.pem", "--not-before", NB)
    assert code == 2 and errors.OUTPUT_UNWRITABLE.code in err
    assert not (env / "iaca.key").exists()


def test_a_refused_key_leaves_no_certificate(capsys, env, tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path / "repo")], check=True)
    code, _, err = run(capsys, "root", "iaca", "--key", tmp_path / "repo" / "iaca.key",
                       "--out", env / "iaca.pem", "--not-before", NB)
    assert code == 2 and errors.KEY_IN_GIT_TREE.code in err
    assert not (env / "iaca.pem").exists()


def test_without_this_update_every_revocation_carries_the_crls_own_time(capsys, env,
                                                                         monkeypatch):
    """Copilot on #1: the clock was read once per revoked serial, so dates drifted past it."""
    code, _, err = run(capsys, "root", "iaca", "--key", env / "k", "--out", env / "c.pem",
                       "--not-before", "2026-09-01T00:00:00+00:00")
    assert code == 0, err
    real, ticks = cli._moment, []

    def drifting(text, field):
        ticks.append(field)
        return real(text, field) + datetime.timedelta(seconds=len(ticks))

    monkeypatch.setattr(cli, "_moment", drifting)
    code, _, err = run(capsys, "crl", "--root-key", env / "k", "--root-cert", env / "c.pem",
                       "--number", 1, "--revoke", "5", "--revoke", "6", "--out", env / "x.crl")
    assert code == 0, err
    issued = x509.load_pem_x509_crl((env / "x.crl").read_bytes())
    assert {r.revocation_date_utc for r in issued} == {issued.last_update_utc}


def test_crl_out_refuses_a_crl_from_another_root_with_the_same_name(capsys, env):
    """Copilot on #1: two IACA roots share a DN, so comparing the issuer name was not enough."""
    for name in ("a", "b"):
        code, _, err = run(capsys, "root", "iaca", "--key", env / f"{name}.key",
                           "--out", env / f"{name}.pem", "--not-before", NB)
        assert code == 0, err
    assert cert_at(env / "a.pem").subject == cert_at(env / "b.pem").subject
    code, _, err = run(capsys, "crl", "--root-key", env / "a.key", "--root-cert", env / "a.pem",
                       "--number", 1, "--this-update", NB, "--out", env / "x.crl")
    assert code == 0, err
    before = (env / "x.crl").read_bytes()
    code, _, err = run(capsys, "crl", "--root-key", env / "b.key", "--root-cert", env / "b.pem",
                       "--number", 2, "--this-update", NB, "--out", env / "x.crl")
    assert code == 2 and errors.OUTPUT_EXISTS.code in err
    assert (env / "x.crl").read_bytes() == before


@pytest.mark.parametrize("serial", ["twelve", "0xzz", ""])
def test_a_non_numeric_revoke_is_a_coded_refusal(capsys, env, serial):
    """Copilot on #1: argparse refused it with a usage message and no error code."""
    make_root(capsys, env, "iaca")
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 1, "--revoke", serial, "--this-update", NB,
                       "--out", env / "x.crl")
    assert code == 2 and errors.MALFORMED_SERIAL.code in err
    assert not (env / "x.crl").exists()


def test_revoke_accepts_hex_and_decimal(capsys, env):
    make_root(capsys, env, "iaca")
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 1, "--revoke", "0x1f", "--revoke", "31",
                       "--revoke", "32", "--this-update", NB, "--out", env / "x.crl")
    assert code == 0, err
    issued = x509.load_pem_x509_crl((env / "x.crl").read_bytes())
    assert sorted(r.serial_number for r in issued) == [31, 31, 32]


def test_an_unwritable_crl_output_is_a_coded_refusal(capsys, env):
    """Copilot on #1: the CRL write raised a bare OSError, where certificates were coded."""
    make_root(capsys, env, "iaca")
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 1, "--this-update", NB,
                       "--out", env / "missing-dir" / "x.crl")
    assert code == 2 and errors.OUTPUT_UNWRITABLE.code in err


def test_a_directory_at_the_crl_output_is_a_coded_refusal(capsys, env):
    make_root(capsys, env, "iaca")
    (env / "adir").mkdir()
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 1, "--this-update", NB,
                       "--out", env / "adir")
    assert code == 2 and errors.OUTPUT_EXISTS.code in err


class _FailingWrite:
    """Stands in for os.fdopen: writes half the bytes, then the disk fills (Codex on #1)."""

    def __init__(self, descriptor, mode):
        self._file = open(descriptor, mode)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._file.close()
        return False

    def write(self, data):
        self._file.write(data[: len(data) // 2])
        raise OSError(28, "No space left on device")


def test_a_failed_crl_write_leaves_the_existing_crl_intact(capsys, env, monkeypatch):
    make_root(capsys, env, "iaca")
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 1, "--this-update", NB,
                       "--out", env / "x.crl")
    assert code == 0, err
    before = (env / "x.crl").read_bytes()
    monkeypatch.setattr(cli.os, "fdopen", _FailingWrite)
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 2, "--this-update", NB,
                       "--out", env / "x.crl")
    assert code == 2 and errors.OUTPUT_UNWRITABLE.code in err
    assert (env / "x.crl").read_bytes() == before
    assert sorted(p.name for p in env.iterdir()) == ["iaca.key", "iaca.pem", "x.crl"]


def test_a_failed_new_crl_write_leaves_nothing(capsys, env, monkeypatch):
    make_root(capsys, env, "iaca")
    monkeypatch.setattr(cli.os, "fdopen", _FailingWrite)
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 1, "--this-update", NB,
                       "--out", env / "x.crl")
    assert code == 2 and errors.OUTPUT_UNWRITABLE.code in err
    assert sorted(p.name for p in env.iterdir()) == ["iaca.key", "iaca.pem"]


def test_a_published_crl_is_world_readable(capsys, env):
    import stat

    make_root(capsys, env, "iaca")
    code, _, err = run(capsys, "crl", "--root-key", env / "iaca.key", "--root-cert",
                       env / "iaca.pem", "--number", 1, "--this-update", NB,
                       "--out", env / "x.crl")
    assert code == 0, err
    assert stat.S_IMODE((env / "x.crl").stat().st_mode) == 0o644


def _crl_args(env, number=1):
    return ["crl", "--root-key", env / "iaca.key", "--root-cert", env / "iaca.pem",
            "--number", number, "--this-update", NB, "--out", env / "x.crl"]


def test_a_crl_is_fsynced_then_renamed_then_its_directory_fsynced(capsys, env, monkeypatch):
    """Codex on #1: the final mode is set on the open descriptor before its fsync, and the
    directory is opened before the rename, so no path-based chmod follows a swapped symlink and a
    directory failure is reported before publication."""
    import stat

    make_root(capsys, env, "iaca")
    events = []
    real_fsync, real_replace, real_open = cli.os.fsync, cli.os.replace, cli.os.open
    real_chmod = cli.os.chmod

    def fsync(descriptor):
        mode = os.fstat(descriptor).st_mode
        events.append("fsync-dir" if stat.S_ISDIR(mode) else f"fsync-file-{stat.S_IMODE(mode):o}")
        real_fsync(descriptor)

    def replace(source, target):
        events.append(f"replace-{stat.S_IMODE(os.stat(source).st_mode):o}")
        real_replace(source, target)

    def open_(path, flags, *args):
        descriptor = real_open(path, flags, *args)
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            events.append("open-dir")
        return descriptor

    def chmod(*args, **kwargs):
        events.append("path-chmod")
        real_chmod(*args, **kwargs)

    monkeypatch.setattr(cli.os, "fsync", fsync)
    monkeypatch.setattr(cli.os, "replace", replace)
    monkeypatch.setattr(cli.os, "open", open_)
    monkeypatch.setattr(cli.os, "chmod", chmod)
    code, _, err = run(capsys, *_crl_args(env))
    assert code == 0, err
    assert events == ["open-dir", "fsync-file-644", "replace-644", "fsync-dir"]


def test_a_directory_that_cannot_be_opened_stops_publication(capsys, env, monkeypatch):
    make_root(capsys, env, "iaca")
    code, _, err = run(capsys, *_crl_args(env))
    assert code == 0, err
    before = (env / "x.crl").read_bytes()

    real_open = cli.os.open

    def refuse(path, flags, *args):
        if pathlib.Path(path) == env:
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args)

    monkeypatch.setattr(cli.os, "open", refuse)
    code, _, err = run(capsys, *_crl_args(env, number=2))
    assert code == 2 and errors.OUTPUT_UNWRITABLE.code in err
    assert (env / "x.crl").read_bytes() == before
    assert sorted(p.name for p in env.iterdir()) == ["iaca.key", "iaca.pem", "x.crl"]


def test_without_o_directory_a_crl_still_publishes(capsys, env, monkeypatch):
    make_root(capsys, env, "iaca")
    monkeypatch.delattr(cli.os, "O_DIRECTORY")
    code, _, err = run(capsys, *_crl_args(env))
    assert code == 0, err


def test_without_o_directory_a_non_directory_is_refused_and_closed(env, monkeypatch):
    monkeypatch.delattr(cli.os, "O_DIRECTORY")
    (env / "afile").write_text("x")
    before = len(os.listdir("/proc/self/fd"))
    with pytest.raises(NotADirectoryError):
        cli._open_directory(env / "afile")
    assert len(os.listdir("/proc/self/fd")) == before


def test_a_failing_fdopen_closes_the_descriptor_and_leaves_nothing(capsys, env, monkeypatch):
    """Codex on #1: a failure before the file object owned the descriptor leaked it."""
    make_root(capsys, env, "iaca")
    opened = []
    real_mkstemp = cli.tempfile.mkstemp

    def mkstemp(**kwargs):
        descriptor, path = real_mkstemp(**kwargs)
        opened.append(descriptor)
        return descriptor, path

    def refuse(descriptor, mode):
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(cli.tempfile, "mkstemp", mkstemp)
    monkeypatch.setattr(cli.os, "fdopen", refuse)
    code, _, err = run(capsys, *_crl_args(env))
    assert code == 2 and errors.OUTPUT_UNWRITABLE.code in err
    with pytest.raises(OSError):
        os.fstat(opened[0])
    assert sorted(p.name for p in env.iterdir()) == ["iaca.key", "iaca.pem"]


def test_a_failing_directory_fsync_is_a_coded_refusal(capsys, env, monkeypatch):
    import stat

    make_root(capsys, env, "iaca")
    real_fsync = cli.os.fsync

    def fsync(descriptor):
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError(5, "Input/output error")
        real_fsync(descriptor)

    monkeypatch.setattr(cli.os, "fsync", fsync)
    code, _, err = run(capsys, *_crl_args(env))
    assert code == 2 and errors.OUTPUT_UNWRITABLE.code in err
