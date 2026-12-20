# End-to-end CLI smoke (binary, not unit)

Beyond the 8 unit tests, the built `nexus-sbom` binary was exercised end-to-end on cloud:

```
$ nexus-sbom attest --root <tmp> --tag v2.0.0 \
    --builder "github-actions://release.yml" --key-dir <tmp>/keys \
    --out-sbom <tmp>/dist/sbom.json --out-prov <tmp>/dist/provenance.json \
    dist/app-linux.tar.gz dist/app-win.zip
exit=0 :: signed; public_key=bG/XQp6Tpzea2sgkQchs0vadsruPGZ82qwGSev/QQdc=

$ nexus-sbom verify --root <tmp> --prov <tmp>/dist/provenance.json --pub <PUB>
verified 3 subject(s)   exit=0

# tamper one artifact, re-verify:
$ nexus-sbom verify ...  ->  verification failed: BadSignature   exit=3
```

The emitted sbom.json is valid CycloneDX ("bomFormat":"CycloneDX", SHA-256 hashes per component).

Full lib suite at the same commit: 421 passed, 0 failed, 2 ignored.
Gates: cargo fmt --check clean; cargo clippy --all-targets -D warnings clean; cargo test --doc clean (0 doctests).

Public keys shown here are throwaway test keys generated at runtime in a temp dir; no real signing material.

## 2026-12-20 16:30 UTC

8 unit passed, 0 failed; full lib 421 passed; end-to-end attest/verify/tamper smoke ok (see NOTES.md)
