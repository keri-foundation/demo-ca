# demo-ca — Intent Tree (this.i)

A disposable X.509 authority for the SEDI Summit demo, and nothing more = goal:
  id: vvstycfv
  why: >
    The summit's outbound act (sedi-summit-nov26 plan M8) mints an SD-JWT VC and an mDoc that
    software we did not write must accept. Both formats trust X.509 and not KERI: HAIP 1.0 §6.1.1
    requires an x5c chain whose leaf is not self-signed and whose anchor is not in the chain, and
    an mDoc's document signer must chain to an IACA. So something has to issue two small roots and
    a handful of certificates under them. This repo is that something, sized for a demo: every
    name says DEMO, everything lives under trust.bakobo.com/demo/, and the roots live about twelve
    months. Rejected running a real CA product (step-ca, EJBCA): the profiles need exact extension
    sets and criticality, which are easier to assert in a test than to trust in a config file, and
    a product brings an online service whose failure modes the demo does not need. Rejected
    folding it into arf-interop: interop this.i tjaay4 puts the CA in its own repo, and the mDoc
    path needs the same roots without the SD-JWT stack. Tradeoff: nothing here is fit for
    production, and the decisions below say which of its shortcuts would have to go first.
    Research: sedi-summit-nov26 docs/research/R5-R8.md, R6.
  children:
    Two roots, one per format, never one shared root = decision:
      id: 3z2hbjmz
      why: >
        ISO 18013-5 Annex B makes an IACA a CA with pathLenConstraint 0 whose children are
        document signers, and AAMVA's guidelines say the same. An SD-JWT issuer leaf under it would
        be a certificate the IACA profile says it does not issue, and any mDoc verifier that pins
        the IACA would also accept the SD-JWT leaf's key for anything that chains there. So the
        SD-JWT VC issuer gets its own root. Tradeoff: two offline keys to keep instead of one, and
        two CRLs to publish.
    The leaf and document-signer keys are the reissuer AID's, supplied by the caller = decision:
      id: dem5sw6c
      why: >
        Leaf-governed and root-attested is the posture decided for November (plan.md, D2). The
        leaf certificate certifies the reissuer AID's own current P-256 key, so a signature that
        verifies under the certificate is a signature by the KERI key state, and the private key
        never leaves heti's lockbox. The tool therefore takes a public key and never generates or
        sees a leaf private key. Rejected root-keyed (the root's key itself an AID key, tick 3dsq):
        it needs a custom TBSCertificate signing path, and X.509 has no pre-rotation, so rotating
        the AID would invalidate a root verifiers have pinned. Tradeoff: the roots are ordinary
        keys whose only KERI link is the digest anchored after the fact.
    Every certificate's digest is emitted as a KERI seal, and anchoring is left to heti = decision:
      id: rvhv2gsf
      why: >
        Root-attested means each certificate, roots included, has its digest sealed in the
        reissuer's KEL by an interaction event, so anyone following the KERI side can see when a
        root was made and detect a substituted one. The digest is a CESR Blake3-256 over the DER,
        exactly what arf-interop's governance.certificate_digest computes, because that is the
        function that later looks for the anchor; a different digest here would be a seal nobody
        ever finds. The tool prints the seal and the one command that anchors it, and does not
        anchor it itself: doing so would pull heti and keripy into a tool whose other work needs
        only cryptography, and would make the CA hold the reissuer's lockbox passcode. Tradeoff: a
        certificate can be issued and never anchored, and nothing here notices. arf-interop's
        check_governance reports exactly that absence.
    Root keys are passphrase-encrypted PKCS#8, and are refused inside any git working tree = decision:
      id: bcuzqrrc
      why: >
        The root keys are offline keys used a few times: once per certificate and once per CRL.
        An encrypted PKCS#8 file is the smallest thing that keeps them off disk in the clear, and a
        YubiKey PIV slot is the upgrade if time allows. The tool refuses to write or read a key
        whose path is inside a git working tree, because the likeliest way such a key leaks is a
        `git add -A` in the repo that made it, and a .gitignore entry protects only the repo that
        has it. Rejected an unencrypted key with filesystem permissions as the only guard: the
        passphrase costs one prompt per use and survives a copied file. Tradeoff: a key kept in a
        git-tracked secrets store is refused too, and has to be moved out first.
    A certificate never outlives the certificate that issued it = constraint:
      id: 36bb2dvc
      why: >
        RFC 5280 path validation fails a chain in which any certificate is outside its validity
        window, so a leaf that outlives its root is dead from the root's expiry, while every
        field in the leaf says otherwise. Issuing one would be a latent failure dated to arrive
        mid-demo. So issuance refuses a child whose validity window is not inside its issuer's,
        and each profile has a ceiling as well as a default: 20 years for an IACA and 457 days for
        a document signer, per Annex B as mdoc-interop enforces it, and 90 days for the SD-JWT
        leaf, which HAIP leaves to policy. Tradeoff: renewing a root means reissuing everything
        under it, which is correct for a demo and is what the short root lifetime already implies.
    A renewed CRL carries forward every revocation the CRL it replaces listed = decision:
      nid: 4xn5yyuq
      why: >
        A CRL is the whole revocation state at its thisUpdate, not a delta: RFC 5280 §5 has a
        verifier treat a serial absent from the current CRL as not revoked. Before this, each CRL
        held only the serials passed on that call and the CLI replaced the published file, so
        renewing a CRL without repeating every earlier --revoke silently made revoked certificates
        valid again (tick 2vva). So issuance takes the CRL being replaced and copies each of its
        entries, revocation date and any reason or invalidity date included, into the new one; an
        entry carrying removeFromCRL, which means the serial is no longer revoked and belongs only
        in a delta CRL, or any other entry extension, is refused rather than copied; a serial
        revoked again keeps its original entry, because the first revocation date is the true one.
        The previous CRL must name this root and verify under its key, since two IACA roots share a
        name and a foreign CRL's entries would revoke the wrong certificates. It must also be a
        complete CRL with a number below the new one, carrying no extension beyond the two this CA
        issues: a delta CRL lists only the changes since its base, and one scoped by an issuing
        distribution point lists only some certificates or reasons, so carrying either forward
        would drop the rest, and RFC 5280 §5.2.3 lets a verifier holding a higher-numbered CRL
        ignore a lower one, revocations and all. The published CRL itself is the ledger: the CLI
        reads it from --out, where it already checks that file before replacing it. Rejected making
        the caller repeat every serial: that is the defect, and a forgotten one fails open.
        Rejected a separate revocation database: a second store can drift from what was published,
        and the published CRL is what verifiers actually see. Tradeoff: a revocation can never be
        withdrawn, there being no certificateHold or removeFromCRL here, and if the published CRL
        file is lost its history goes with it and the serials must be supplied again.
