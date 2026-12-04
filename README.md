# ML-KEM.NetCore

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

ML-KEM.NetCore is a managed .NET 8 implementation of ML-KEM, tested against
FIPS 203 vectors for ML-KEM-512, ML-KEM-768, and ML-KEM-1024.
RFC 9936 specifies how to use ML-KEM in CMS and takes the algorithm from FIPS 203.
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html)

## Upgrading to 2.0.0

Version 2.0.0 adopts the FIPS 203 key and ciphertext formats. Legacy 1.x and
standard values have the same byte lengths, so select the format through
versioned application metadata and coordinate upgrades with peers. Use fresh
standard key pairs and rewrap persisted data through the approved migration
path before retiring legacy keys.

Use the RNG-backed `GenerateKeyPair()` and `Encapsulate(publicKey)` APIs in
applications. Replace explicit `PinnedMemory<byte>` result types with
`PinnedSecret`, and use `ImportSeed(d, z)` to recover a standard key from
stored seeds. A saved 1.x seed expands to a different key under 2.0.0. Protect
seeds as private-key material. [Migration runbook](https://github.com/TimothyMeadows/ML-KEM.NetCore/blob/main/docs/security/migration.md)

## Quick start

Reference `MLKEM.NetCore/MLKEM.NetCore.csproj` from your .NET 8 project.

```csharp
using System.Security.Cryptography;
using MLKEM.NetCore;

var kem = new MLKem(MLKemParameterSet.MLKem768);
using var alice = kem.GenerateKeyPair();
using var bob = kem.Encapsulate(alice.PublicKey);

Span<byte> privateKey = stackalloc byte[kem.SecretKeyBytes];
try
{
    alice.SecretKey.CopyTo(privateKey);
    using var aliceSecret = kem.Decapsulate(privateKey, bob.CipherText);
    // Use aliceSecret and bob.SharedSecret in an authenticated protocol.
}
finally
{
    CryptographicOperations.ZeroMemory(privateKey);
}
```

Dispose key pairs, encapsulation results, and standalone `PinnedSecret`
objects promptly. `CopyTo()` writes into caller-owned storage, and `Read()`
returns a caller-owned snapshot. Clear exported secrets after use.
`Clone()` creates an independent pinned copy that also requires disposal.
Inputs should remain stable while an operation reads them.

## Key and ciphertext formats

| Parameter set | Public key | Expanded private key | Ciphertext | Shared secret |
| --- | ---: | ---: | ---: | ---: |
| `MLKem512` | 800 | 1632 | 768 | 32 |
| `MLKem768` | 1184 | 2400 | 1088 | 32 |
| `MLKem1024` | 1568 | 3168 | 1568 | 32 |

Sizes are in bytes. The expanded private key is `dkPKE || ek || H(ek) || z`.
For fresh keys and encapsulations, use `GenerateKeyPair()` and
`Encapsulate(publicKey)`. Both generate their required randomness internally.
Use `ImportSeed(d, z)` only to recover a key from two stored 32-byte seeds.
Treat the compact 64-byte `d || z` seed as private-key material.

Encapsulation rejects an incorrectly sized key or a noncanonical public
polynomial. Decapsulation rejects incorrectly sized inputs and a mismatch
between the embedded public key and its stored hash. For an invalid ciphertext
of the correct size and a valid key, it derives a rejection secret from
`SHAKE256(z || ciphertext, 32)` and returns it through the same API as a
successful shared secret. Applications should authenticate the payload using
their protocol and should keep key validation errors distinct from payload
authentication failures.

## Validation and security scope

```sh
dotnet test MLKEM.sln -c Release
```

The tests use pinned NIST ACVP fixtures and independently generated SHA3/SHAKE
and rejection outputs. They run offline after NuGet restore. OpenSSL 3.5+
is used as a separate interoperability oracle. See the [validation
report](https://github.com/TimothyMeadows/ML-KEM.NetCore/blob/main/docs/security/validation.md) for commands, results, and runner scope.

The implementation wipes its owned secret buffers. Returned `PinnedSecret`
objects own pinned storage with dedicated, page-aligned lock ranges. OS page
locking is best effort. Explicit cleanup covers owned buffers and carries no guarantee about registers, historical
GC copies, or operating-system snapshots. FIPS 203 vector results do not
establish FIPS 140 validation. Runtime code-generation evidence is scoped to
the platforms and modes recorded in the validation report.

## Security audit and review

The audit fixes correct K-PKE polynomial encoding and matrix order, successful
shared-secret derivation and implicit rejection, secret-dependent bit packing,
key validation, secret-buffer cleanup, and arithmetic overflow. The follow-up
review verified exact-length independent secret clones, exception-safe
cleanup, and internal-only deterministic encapsulation. It also checked the
test dependency graph and the packaged migration link. [Original fixes](https://github.com/TimothyMeadows/ML-KEM.NetCore/pull/2) · [Re-audit and follow-up fixes](https://github.com/TimothyMeadows/ML-KEM.NetCore/pull/3)

The audited build passed 331 Release tests in each Linux and Windows x64
default and scalar configuration. The OpenSSL 3.5.7 oracle matched 180 NIST
algorithm cases and passed both interoperability directions for all three
parameter sets. Generated-code and timing review covers Linux x64.
The release candidate also uses division-free modular reduction and
compression. A cold-start JIT check covers those routines before warmup.
[Passing audit CI](https://github.com/TimothyMeadows/ML-KEM.NetCore/actions/runs/47205398686) · [Validation record](https://github.com/TimothyMeadows/ML-KEM.NetCore/blob/main/docs/security/validation.md)

## License

[MIT](LICENSE)
