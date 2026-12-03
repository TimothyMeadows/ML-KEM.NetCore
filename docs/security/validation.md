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
