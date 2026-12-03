# Validation

## Audit baseline

Branch `codex/mlkem-fips203-remediation` started at `d8708ceb500673192f82204b501a481638a88766`.
Local baseline platform: Debian 13 Linux x64, SDK 8.0.428, .NET 8.0.34,
Python 3.12.14, OpenSSL 3.5.7, and NuGet PinnedMemory 2.0.1.
The audit recorded .NET 8.0.34 and OpenSSL 3.5.9.

```sh
dotnet restore MLKEM.sln
dotnet test MLKEM.sln -c Release --no-restore -m:1 -p:UseSharedCompilation=false \
  --logger 'trx;LogFileName=baseline.trx' --results-directory /workspace/shared/mlkem-baseline
dotnet test MLKEM.sln -c Release --no-restore -m:1 -p:UseSharedCompilation=false \
  --filter FullyQualifiedName~Fips203VectorTests --logger 'trx;LogFileName=acvp-before.trx' \
  --results-directory /workspace/shared/mlkem-baseline
```

Original suite: 9 passed, 0 failed. With the independently sourced vector suite and original
production code: 30 passed, 210 failed, 0 skipped. All 75 key pairs, 75 encapsulations,
30 decapsulations and 30 malformed-key decisions failed. The 30 well-formed key checks passed.
Both fixture digests were verified before parsing. See `/workspace/shared/mlkem-baseline` for TRX and logs.

The legacy ML-KEM-512 fixture used `d = 00..1f`, `z = 20..3f`, `m = 40..5f`.
Its captured outputs characterize the old format and are kept here for migration analysis.

```text
SHA256(ek) = AEFB3F3D06D04774C8F6510981BEE9F325BDD3BDCD03E71CFC07B02AD2A4EB1C
SHA256(dk) = F131A046C5AF2AAE65152923A5A4A4681D7892382143350176EF825D843CCB0A
SHA256(c)  = B81D92411CA9CA3308F7EB7512F31FDEA645F3F8A496C561A673C2397D2F2B98
K          = 0C9DD2E29023B2DAB3F6912F09E2195AAE805F59B8B6DCD8ED79BD26F312D61F
```

## Corrected build

Production fixes are recorded in `89f6961`. The local test host was Debian 13
Linux x64 on an Intel Xeon Platinum 8573C, SDK 8.0.428 and .NET 8.0.34.
The OpenSSL interoperability driver uses the default provider in OpenSSL 3.5.7.
Local validation evidence is under `/workspace/shared/mlkem-validation/review`.

From the repository root with the .NET 8 SDK active:

```sh
dotnet restore MLKEM.sln
dotnet test MLKEM.sln -c Release --no-restore -m:1 -p:UseSharedCompilation=false \
  --logger 'trx;LogFileName=linux-x64.trx' --results-directory artifacts
DOTNET_EnableHWIntrinsic=0 dotnet test MLKEM.sln -c Release --no-build --no-restore -m:1 \
  --logger 'trx;LogFileName=linux-x64-scalar.trx' --results-directory artifacts
dotnet build tools/MLKem.Validation -c Release -m:1 -p:UseSharedCompilation=false
python3 tools/openssl_interop.py tools/MLKem.Validation/bin/Release/net8.0/MLKem.Validation.dll
tools/collect_linux_evidence.sh artifacts/diagnostics '2 3 4'
```

Use Linux CPU IDs available on the chosen diagnostic host. The last command
records machine details, full-optimization and tiered JIT output, and timing
CSV files. The three supplied CPU IDs were used for the local repetitions.

### Functional results

Both Linux runs completed 326 xUnit cases with zero failures or skips. The
default runner had hardware-accelerated vectors. The scalar run set
`DOTNET_EnableHWIntrinsic=0` before launching the test runner.

| Gate | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 | Result |
| --- | ---: | ---: | ---: | --- |
| ACVP full key pair | 25 | 25 | 25 | 75/75 |
| ACVP full ciphertext and shared secret | 25 | 25 | 25 | 75/75 |
| ACVP valid decapsulation | 5 | 5 | 5 | 15/15 |
| ACVP exact implicit rejection | 5 | 5 | 5 | 15/15 |
| ACVP validation | 20 | 20 | 20 | 60/60 (30 valid, 30 malformed) |
| Exact rejection at every ciphertext byte | 768 | 1088 | 1568 | 3,424/3,424 |
| OpenSSL interoperability | 2 | 2 | 2 | 6/6 direction/profile combinations |

The test runner reports the mutation loop as one test per parameter set.
The 48 independent SHA3/SHAKE cases exercised padding boundaries, multiblock
input and 401-byte XOF output. Eleven arithmetic tests exercised NTT identity,
independent negacyclic multiplication, encoding, and exhaustive rounding
domains. The tests also covered length and coefficient boundaries, every
stored hash byte, retained cleanup buffers, and injected failures.

OpenSSL independently matched both complete key outputs for all 75 key
generation cases, complete ciphertext and K for all 75 encapsulations, and
all 30 valid and invalid-ciphertext decapsulation cases. The interop harness
uses SPKI for public keys and expanded-only PKCS#8 for OpenSSL private keys.
For both directions it compares the complete shared secret.

### Generated code review

The Linux x64 harness records `FullOpts` with tiering disabled and default
tiering with dynamic PGO. It also captures a FullOpts scalar run. The
hardware-enabled listings use AVX-family code where applicable. Relevant
functions include `KpkeEncrypt`, `KpkeDecrypt`, `SamplePolyCbd`,
`PackCompressedPoly`, `SelectSharedKey`, the polynomial transforms and
accumulation, and Keccak absorb, permute and squeeze routines.

- The compressed bit-store loop uses shifts, mask and OR. Its conditional
  jumps test loop positions, widths and bounds. The former secret-value
  branch in `WriteBits` has been removed.
- NTT and base multiplication use public butterfly or pair indices.
  Reduction uses multiplication by reciprocal constants, shifts and
  arithmetic correction. SIMD addition uses a lane mask. The scalar
  fallback uses arithmetic sign masks. The SIMD dispatch depends on
  execution mode and hardware capability.
- CBD and message recovery use fixed indexing and loop bounds. Keccak's
  lookup indices depend on round and lane position, and absorption and
  squeezing use public lengths.
- Decapsulation branches for an invalid embedded key hash. The ciphertext
  comparison result instead feeds a mask. The reviewed selection listings
  show Boolean extraction, `and`, `neg` and two candidate reads per
  output byte, with control flow for loop and bounds checks.
- A separate capture with `DOTNET_ReadyToRun=0` shows the runtime
  `FixedTimeEquals` processing the entire equal-length spans, accumulating
  differences before `sete`. The ordinary run uses the platform method
  without changing its runtime defaults.

The matrix sampler branches on public data. The generated-code conclusions
cover the captured Linux x64 modes and distinguish JIT artifacts from
source review. Windows generated code, ARM64 and NativeAOT were outside
this local runtime review.

### Timing diagnostics

The harness tests equal-length operations under default tiering. In the
secret comparison it varies dkPKE while holding embedded ek, its hash, z
and the modified ciphertext fixed. In the ciphertext comparison it keeps
the key fixed and alternates a valid ciphertext and a last-byte mutation.
Each of three repetitions performs 1,800 warmup operations and then
shuffles 4,000 observations per class, for each comparison and profile.
CPU affinity is pinned per repetition. The output includes all observed
samples and Welch statistics without an outlier filter or pass threshold.
The measurement includes application decapsulation and pinned output
allocation and disposal.

The first captures included concurrent source-build activity and showed
long scheduling tails. Absolute Welch t was at most 1.91 across those
18 comparisons. A quieter rerun completed the full script and recorded
another 144,000 observations in `review/quiet`. Its maximum absolute Welch
t was 1.76. The high means relative to medians reflect scheduling tails.
No reproducible separation was resolved in the class distributions.
Timing remains diagnostic on this shared host and provides limited evidence
about the measured classes and runtime.

### CI and remaining gates

The workflow runs default and scalar correctness suites on Ubuntu 24.04
and Windows Server 2025. An independent Linux job verifies the upstream
OpenSSL 3.5.7 release archive checksum, builds the CLI, and runs the oracle
and interoperability assertions. The same archive and checksum were used
for a successful local build and interop run. `actionlint` 1.7.11 passed
locally.
The hosted workflow passed all five jobs on re-audited revision
`a93aaf19bfc2174047486b0a7068ea8810ca5be4`. Ubuntu and Windows x64 each
passed 326 tests in default and scalar modes using SDK 8.0.428. The
OpenSSL oracle matched 180 NIST algorithm cases and passed all six
interoperability combinations. That run is the baseline for the follow-up
changes to secret ownership, deterministic API visibility and test dependencies.
[GitHub Actions run](https://github.com/TimothyMeadows/ML-KEM.NetCore/actions/runs/47201231536)
[Upstream OpenSSL 3.5.7 release](https://github.com/openssl/openssl/releases/tag/openssl-3.5.7)
