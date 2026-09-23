# Anchoring a certificate in the reissuer's KEL

Root-attested means the digest of every certificate this CA issues, the roots included, is sealed into the reissuer AID's key history by an interaction event. Anyone following the KERI side can then see when each certificate appeared and notice a substituted one. The CA prints the seal and does not anchor it itself, because anchoring needs the reissuer's heti lockbox (this.i `rvhv2gsf`).

## The command

Give any issuing command `--lockbox` and `--alias` and it prints the command filled in, on a line starting `anchor`. `demo-ca seal <cert.pem> --lockbox … --alias …` does the same for a certificate issued earlier. Its shape is:

```sh
read -rs HETI_PASSCODE && export HETI_PASSCODE
uv run --project ../arf-interop python -c '<anchor script>' <lockbox> <alias> '{"d":"E…"}'
```

The script opens the lockbox, calls `facet.anchor(seals=[seal])` on the named facet, and prints the resulting key state; the new `sn` is the sequence number that carries the seal. It runs under arf-interop's environment because arf-interop pins the heti that signs with the reissuer's facet, and a lockbox is read by the heti that wrote it. The passcode is read from `HETI_PASSCODE` so it never lands on a command line.

## Checking that it landed

arf-interop's `governance.check_governance(facet=…, cert=…)` walks the KEL and reports `anchored=True` with `anchored_at` equal to that `sn`. It also refuses a certificate that does not certify the facet's current key, which is how a leaf that has outlived a rotation shows up.

## What has been verified

On 2026-09-23 the command was run as printed against a throwaway lockbox holding a P-256 facet with no witnesses, under heti `e4ed997`. It produced an `ixn` at sn 1, and `check_governance` on the demo-ca leaf reported `anchored=True, anchored_at=1`. It has not yet been run against a witnessed facet, where `anchor` also waits for witness receipts.
