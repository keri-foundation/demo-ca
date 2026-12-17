# demo-ca

[![CI](https://github.com/keri-foundation/demo-ca/actions/workflows/ci.yml/badge.svg)](https://github.com/keri-foundation/demo-ca/actions/workflows/ci.yml)
[![CodeQL](https://github.com/keri-foundation/demo-ca/actions/workflows/codeql.yml/badge.svg)](https://github.com/keri-foundation/demo-ca/actions/workflows/codeql.yml)

A disposable X.509 authority for the SEDI Summit demo (17–19 Nov 2026). It issues two roots — an ISO 18013-5 IACA and a separate SD-JWT VC issuer root — plus a document signer and an SD-JWT issuer leaf over the reissuer AID's own P-256 key, and CRLs for both roots. Every certificate's digest comes out as a KERI seal, so the reissuer can anchor it in its key history. Every name says DEMO, everything lives under `https://trust.bakobo.com/demo/`, and nothing here is for production.

> demo-ca is published under Apache-2.0. It exists to give [arf-interop](https://github.com/keri-foundation/arf-interop)'s tests and demos a real X.509 authority. To contribute, see [`CONTRIBUTING.md`](CONTRIBUTING.md); to report a vulnerability, [`SECURITY.md`](SECURITY.md).

The why of each choice is in [`this.i`](this.i). The profiles come from the summit's research notes.

## Fresh clone to passing tests

With [uv](https://docs.astral.sh/uv/) and `openssl` on the path:

```sh
uv run pytest
```

The suite enforces 100% branch coverage. It checks every profile extension by extension, criticality included, checks the chains with `openssl verify -x509_strict`, and checks the seal digest against keripy's `Diger`.

## Standing up the demo CA

Root keys are passphrase-encrypted PKCS#8 and are refused anywhere inside a git working tree. Keep them somewhere like `~/.local/share/demo-ca/`. The passphrase comes from `DEMO_CA_PASSPHRASE` or a prompt.

```sh
K=~/.local/share/demo-ca
demo-ca root iaca  --key $K/iaca.key  --out iaca.pem
demo-ca root sdjwt --key $K/sdjwt.key --out sdjwt-root.pem

# aid.pub.pem is the reissuer AID's current P-256 public key; the CA never sees its private key.
demo-ca ds   --root-key $K/iaca.key  --root-cert iaca.pem       --subject-key aid.pub.pem --out ds.pem
demo-ca leaf --root-key $K/sdjwt.key --root-cert sdjwt-root.pem --subject-key aid.pub.pem \
             --iss https://trust.bakobo.com/demo/reissuer --out leaf.pem

demo-ca crl --root-key $K/iaca.key  --root-cert iaca.pem       --number 1 --out iaca.crl
demo-ca crl --root-key $K/sdjwt.key --root-cert sdjwt-root.pem --number 1 --out sdjwt-root.crl

# Renewing: the next number, and only the new serials. Every revocation already in the CRL at
# --out is carried forward, so nothing revoked becomes valid again.
demo-ca crl --root-key $K/sdjwt.key --root-cert sdjwt-root.pem --number 2 --revoke 0x1f --out sdjwt-root.crl
```

| Certificate | Validity | Critical extensions | Also carries |
|---|---|---|---|
| IACA root | 365 days (at most 20 years) | keyUsage keyCertSign+cRLSign; basicConstraints CA, pathLen 0 | SKI, IssuerAltName, CRL point `…/demo/iaca.crl` |
| Document signer | 30 days (at most 457) | keyUsage digitalSignature; EKU `1.0.18013.5.1.2` | AKI, SKI, IssuerAltName, CRL point; C and ST copied from the IACA |
| SD-JWT VC root | 365 days (at most 20 years) | keyUsage keyCertSign+cRLSign; basicConstraints CA, pathLen 0 | SKI, CRL point `…/demo/sdjwt-root.crl` |
| SD-JWT issuer leaf | 21 days (at most 90) | keyUsage digitalSignature; basicConstraints CA=FALSE | AKI, SKI, SAN URI equal to `iss`, CRL point |

All keys are P-256 and all signatures ECDSA with SHA-256. No certificate or CRL may reach outside its root's validity window.

## Anchoring each certificate in the reissuer's KEL

Every issuing command prints the certificate's seal, `{"d":"E…"}`: a CESR Blake3-256 digest of its DER, the same value arf-interop's `governance.certificate_digest` computes. The posture decided for November is leaf-governed and root-attested, so every certificate is anchored, the two roots included. See [`docs/anchoring.md`](docs/anchoring.md) for the one command and how to check that it landed.
