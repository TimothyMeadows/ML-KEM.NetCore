# FIPS 203 remediation status

Branch `codex/mlkem-fips203-remediation` started at `d8708ceb500673192f82204b501a481638a88766`.
GitHub main matched the audited commit. Source fixes are recorded in `89f6961`.

- [x] Record the clean baseline and 210 expected failures from 240 independent NIST assertions
- [x] F01: implement FIPS 203 K-PKE and verify the full NTT-domain encodings
- [x] F06: remove overflowing schoolbook multiplication and document replacement bounds
- [x] F02: implement the successful and implicit-rejection transforms and verify 3,424 mutation outputs
- [x] F04: validate key encodings and embedded hashes at the public boundary
- [x] F03: replace secret-dependent packing and capture bounded Linux x64 runtime evidence
- [x] F05: wipe owned buffers on success and failure and check retained scratch and pin sources
- [x] Pass all six interoperability combinations and add the Release CI workflow
- [x] Document the 2.0.0 compatibility break and prepare the migration runbook
- [x] Collect Windows x64 and hosted Linux CI results from the branch

## Finding closure

| Finding | Implemented fix | Local verification |
| --- | --- | --- |
| F01 | Canonical K-PKE encodings and FIPS 203 NTT and matrix order | 75 full key pairs, 75 full ciphertexts, independent arithmetic |
| F02 | Direct K and SHAKE256 of z and the full raw ciphertext on rejection | 75 encapsulated secrets, 30 exact decapsulations and 3,424 exact mutations |
| F03 | Unconditional bit writes, fixed-work arithmetic and mask-based selection | Linux x64 FullOpts, default tiered and scalar generated code, plus timing diagnostics |
| F04 | Raw public coefficient validation and embedded-key hash verification | All 60 ACVP decisions and length, coefficient and hash-byte boundaries |
| F05 | Explicit ownership and exception-safe zeroization | Retained pin-source and Keccak buffers, injected failures, pinned disposal, 48 independent hash/XOF cases |
| F06 | Replace schoolbook multiplication with bounded arithmetic | Range analysis and a signed 64-bit reference including maximum canonical inputs |

The [validation report](validation.md) records exact commands, scope and
evidence. The [implementation notes](implementation.md) record arithmetic
bounds and buffer ownership. All five hosted jobs passed for the re-audited
revision. [GitHub Actions run](https://github.com/TimothyMeadows/ML-KEM.NetCore/actions/runs/47201231536)
