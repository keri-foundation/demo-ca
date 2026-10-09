"""This repo's error registry.

The grammar is Bakobo's: ``<sorter>.<descriptor>[.<sub>].<disposition>``, classified by what the
obstacle was, with retryability in the trailing token. Full standard: ``dev/standards/error-codes.md``.

Everything here is ``.f``. A key on the wrong curve does not change curve on a retry, and a
certificate that would outlive its issuer goes on outliving it.

Every leaf carries ``ca`` as its first sub-descriptor, which keeps these codes apart from
arf-interop's, several of which name the same obstacle (a naive time, a wrong curve) in a
different repo.
"""

from __future__ import annotations

from bakobo.errors import BakoboError, ErrorCode

__all__ = ["BakoboError"]

# --- what a caller hands in ---

WRONG_CURVE = ErrorCode(
    "e.input.format.ca.key.curve.f",
    "That key is not a P-256 key of the kind this needs.",
    detail="Expected a P-256 {role} key, and got {found}.",
    args=("role", "found"),
    hint="Every key in this CA is P-256, because the EU crypto profile and ISO 18013-5 both allow "
         "it and the reissuer AID's X.509 key is P-256 (plan D6). A subject key is a public key: "
         "the CA never sees the reissuer's private key, which stays in heti's lockbox.",
)

NAIVE_TIME = ErrorCode(
    "e.input.format.ca.time.naive.f",
    "That timestamp carries no timezone, so I cannot tell what moment it names.",
    detail="{field} has no tzinfo.",
    args=("field",),
    hint="Pass an aware datetime, such as datetime.now(datetime.UTC). A naive one would move every "
         "validity window by the machine's offset.",
)

LIFETIME_OUT_OF_RANGE = ErrorCode(
    "e.input.range.ca.lifetime.f",
    "That lifetime is outside what this profile allows.",
    detail="A {profile} lifetime of {lifetime} is outside the permitted range: it must be "
           "positive and no more than {ceiling}.",
    args=("profile", "lifetime", "ceiling"),
    hint="The ceilings are ISO 18013-5 Annex B's for the IACA and document signer, and this repo's "
         "own for the SD-JWT leaf (this.i @36bb2dvc).",
)

ISSUER_KEY_MISMATCH = ErrorCode(
    "e.input.multi.ca.issuer-key.f",
    "The issuer's private key does not belong to the issuer's certificate.",
    detail="The key supplied for {issuer} is not the key that certificate certifies.",
    args=("issuer",),
    hint="A certificate signed with the wrong key names an issuer whose key cannot verify it, so "
         "it would fail every chain check while looking correct.",
)

SUBJECT_KEY_UNREADABLE = ErrorCode(
    "e.input.format.ca.subject-key.f",
    "That file does not hold a PEM public key.",
    detail="{path} does not read as a PEM SubjectPublicKeyInfo: {cause}.",
    args=("path", "cause"),
    hint="Export the reissuer AID's current P-256 key as a PEM public key.",
)

CERTIFICATE_UNREADABLE = ErrorCode(
    "e.input.format.ca.certificate.f",
    "That file does not hold a PEM certificate.",
    detail="{path} does not read as a PEM certificate: {cause}.",
    args=("path", "cause"),
)

# --- the rules this CA keeps ---

WRONG_ISSUER = ErrorCode(
    "e.rule.ca.issuer.profile.f",
    "That certificate is not the root this profile is issued under.",
    detail="A {profile} is issued only under the {wanted}, and {issuer} is not it.",
    args=("profile", "wanted", "issuer"),
    hint="Two roots, one per format, never shared (this.i @3z2hbjmz). An IACA issues document "
         "signers only, and a leaf is never an issuer.",
)

ISS_OUT_OF_SCOPE = ErrorCode(
    "e.rule.ca.iss.scope.f",
    "That issuer identifier is outside the demo's namespace.",
    detail="{iss} is not an https URL below {base}.",
    args=("iss", "base"),
    hint="Everything the summit mints lives under a /demo/ path, which is abandonable in a way a "
         "hostname is not (R6, D1). The URL names a specific issuer, so it cannot be the base.",
)

OUTLIVES_ISSUER = ErrorCode(
    "e.rule.ca.validity.outlives.f",
    "That would reach outside its issuer's validity window.",
    detail="It would run from {start} to {end}, and its issuer runs from {issuer_start} to "
           "{issuer_end}.",
    args=("start", "end", "issuer_start", "issuer_end"),
    hint="Path validation fails anything outside its issuer's window, so the result would be "
         "dead from the issuer's expiry while every field in it said otherwise (this.i @36bb2dvc).",
)

# --- root keys at rest ---

KEY_IN_GIT_TREE = ErrorCode(
    "e.rule.ca.key.git-tree.f",
    "I will not keep a root key inside a git working tree.",
    detail="{path} is inside the git working tree at {tree}.",
    args=("path", "tree"),
    hint="One `git add -A` would commit it, and a .gitignore protects only the repo that has one "
         "(this.i @bcuzqrrc). Keep root keys somewhere like ~/.local/share/demo-ca/.",
)

KEY_EXISTS = ErrorCode(
    "e.state.conflict.ca.key.exists.f",
    "There is already a key at that path, and I will not overwrite it.",
    detail="{path} already exists.",
    args=("path",),
    hint="Overwriting a root key orphans every certificate issued under it. Move the old one "
         "first if replacing it is really what you want.",
)

KEY_MISSING = ErrorCode(
    "e.state.missing.ca.key.f",
    "There is no key at that path.",
    detail="{path} does not exist.",
    args=("path",),
)

KEY_UNREADABLE = ErrorCode(
    "e.input.format.ca.key.pkcs8.f",
    "That file is not an encrypted PKCS#8 private key.",
    detail="{path} does not read as encrypted PKCS#8: {cause}.",
    args=("path", "cause"),
    hint="Root keys are stored only as passphrase-encrypted PKCS#8; an unencrypted key is refused "
         "on read as well as on write.",
)

WRONG_PASSPHRASE = ErrorCode(
    "e.id.invalid.ca.passphrase.f",
    "That passphrase does not open the key.",
    detail="The passphrase does not decrypt {path}.",
    args=("path",),
)

WEAK_PASSPHRASE = ErrorCode(
    "e.input.range.ca.passphrase.f",
    "That passphrase is too short to protect a root key.",
    detail="The passphrase is {length} characters, and the minimum is {minimum}.",
    args=("length", "minimum"),
)

CRL_NUMBER_OUT_OF_RANGE = ErrorCode(
    "e.input.range.ca.crl-number.f",
    "A CRL number has to be a positive integer.",
    detail="The CRL number {number} is not positive.",
    args=("number",),
    hint="RFC 5280 §5.2.3: CRL numbers increase monotonically, so each published CRL takes the "
         "next one.",
)

PREVIOUS_CRL_FOREIGN = ErrorCode(
    "e.input.multi.ca.crl.previous.f",
    "The CRL being replaced was not issued by this root.",
    detail="The previous CRL names {found}, and it must both name {issuer} and verify under that "
           "root's key.",
    args=("found", "issuer"),
    hint="A renewed CRL carries forward every revocation the one it replaces listed (this.i "
         "@4xn5yyuq), so that CRL must be this root's own; two IACA roots share a name, which is "
         "why its signature is checked as well.",
)

PREVIOUS_CRL_INCOMPLETE = ErrorCode(
    "e.rule.ca.crl.previous.complete.f",
    "The CRL being replaced is not a complete, numbered CRL, so I cannot carry it forward.",
    detail="The previous CRL {problem}.",
    args=("problem",),
    hint="A renewal copies every entry of the CRL it replaces (this.i @4xn5yyuq). A delta CRL "
         "lists only the changes since its base, so copying it would drop the base's "
         "revocations, and a CRL with no number has no sequence for the new one to continue.",
)

CRL_NUMBER_NOT_INCREASING = ErrorCode(
    "e.state.conflict.ca.crl-number.f",
    "That CRL number does not follow the CRL it replaces.",
    detail="The new CRL would be number {number}, and the one it replaces is already {previous}.",
    args=("number", "previous"),
    hint="RFC 5280 §5.2.3: CRL numbers increase monotonically, and a verifier holding a "
         "higher-numbered CRL may ignore a lower one, revocations and all. Use a number above "
         "the previous CRL's.",
)

# --- the command line ---

OUTPUT_EXISTS = ErrorCode(
    "e.state.conflict.ca.output.exists.f",
    "There is already a certificate at that path, and I will not overwrite it.",
    detail="{path} already exists.",
    args=("path",),
    hint="A certificate that has been published or anchored should stay where it is. Choose a new "
         "path. CRLs are the exception, because they are meant to be republished.",
)

PASSPHRASE_MISMATCH = ErrorCode(
    "e.input.multi.ca.passphrase.f",
    "The two passphrases you typed do not match, so I wrote nothing.",
    hint="A mistyped passphrase on a new root key would lock it for good, which is why it is "
         "asked for twice.",
)

MALFORMED_TIME = ErrorCode(
    "e.input.format.ca.time.iso.f",
    "That is not an ISO 8601 timestamp.",
    detail="{field} is {text!r}, which does not parse as ISO 8601.",
    args=("field", "text"),
    hint="Write it with an offset, such as 2026-10-01T00:00:00+00:00.",
)

PATHS_COLLIDE = ErrorCode(
    "e.input.multi.ca.paths.f",
    "The key and the certificate would be written to the same file.",
    detail="--key and --out both resolve to {path}.",
    args=("path",),
    hint="The key would be written first and the certificate would then fail on it, leaving a "
         "private key where a public certificate was meant to be.",
)

SERIAL_OUT_OF_RANGE = ErrorCode(
    "e.input.range.ca.serial.f",
    "That is not a serial number a certificate can have.",
    detail="The serial {serial} is outside 1 to 2^159 - 1.",
    args=("serial",),
    hint="RFC 5280 §4.1.2.2: a serial is a positive integer of at most 20 octets.",
)

KEY_PERMISSIONS = ErrorCode(
    "e.rule.ca.key.mode.f",
    "That root key file does not have the mode a root key is kept at.",
    detail="{path} has mode {mode}, and a root key must be 0600 or 0400.",
    args=("path", "mode"),
    hint="A copied key keeps whatever mode the copy gave it. chmod 600 it, after checking that "
         "nobody else has read it in the meantime.",
)

OUTPUT_UNWRITABLE = ErrorCode(
    "e.input.format.ca.output.path.f",
    "I cannot write to that output path.",
    detail="{path} cannot be created: {cause}.",
    args=("path", "cause"),
    hint="Check that its directory exists and is writable. Nothing else was written.",
)

MALFORMED_SERIAL = ErrorCode(
    "e.input.format.ca.serial.f",
    "That is not a serial number.",
    detail="{text!r} is neither a decimal integer nor a 0x-prefixed hexadecimal one.",
    args=("text",),
)
