# Migrating to FIPS 203 ML-KEM

The 2.0.0 candidate changes the cryptographic format from the 1.0.0
implementation to FIPS 203. Raw key, ciphertext, and shared-secret lengths
stay the same. The bytes and their cryptographic meaning change, so persisted
keys and ciphertexts and existing peer versions require a coordinated migration.
Malformed public polynomial encodings
and incorrect embedded private-key hashes now raise argument errors.
A correctly sized invalid ciphertext still returns a secret through implicit
rejection, whose derivation now follows the standard.

Use an authenticated format or protocol version outside the raw FIPS 203
bytes. Record the parameter set and key ID with each versioned envelope.
Length checks cannot detect legacy material. Use the explicit version
before decapsulation and never retry legacy decapsulation in response to a
standard-path decryption or authentication failure. A saved d/z seed expands
to the standard key under 2.0.0 and cannot reproduce the previous output.

## API changes

- Use `PinnedSecret` for explicit variable types that previously used
  `PinnedMemory<byte>`. This affects the secret key and shared secret result
  properties, the return type of `Decapsulate`, and the result constructors.
  Dispose result containers or their owned secrets using `using`. Use
  `CopyTo(destination)` to export into storage you control. `Read()`
  returns an independent snapshot of exactly `Length` bytes, and editing
  that array changes only the snapshot. Clear exports after use and
  dispose cloned buffers independently.
- Replace `GenerateKeyPair(d, z)` with `ImportSeed(d, z)` for stored seeds.
  Keep both seeds private. Use `GenerateKeyPair()` when generating new keys.
- Use `Encapsulate(publicKey)` for production encapsulation. It obtains
  fresh randomness internally. Deterministic encapsulation is internal and
  continues to support the library's conformance tests.

## Rollout

1. Inventory stored private and public keys, ciphertext envelopes, peer
   versions, parameter sets, key IDs and protocol identifiers. Identify which
   data is recoverable through the existing application.
2. Preserve legacy key material until migration is verified. Prepare rollback
   and recovery around explicit versioned routes. If a legacy recovery utility
   is required, scope it to known versioned data and review it separately.
3. Generate fresh standard key pairs and distribute the new public keys with
   an authenticated protocol version. Update both peers to negotiate or
   configure the same version before enabling writes.
4. For each legacy envelope that must be kept, recover its protected content
   through the approved legacy application path. Rewrap it under a standard
   key using the application's authenticated encryption protocol, and verify
   the resulting versioned envelope before replacing the legacy copy.
5. Confirm that peers and stored envelopes use the standard version. Retire
   legacy material through the application's ordinary key-retention policy.

Example application routing, where the version and parameter set are bound to
the application's authenticated protocol:

```text
read and validate envelope metadata
resolve (version, parameter set, key ID)
when version selects FIPS 203:
    decapsulate with the selected FIPS 203 key
    authenticate and open the protected payload
when version selects legacy:
    route through the separately reviewed recovery procedure
otherwise:
    reject the unsupported envelope version
```

The application authenticates the payload to detect a failed open. A KEM
shared-secret return value alone cannot establish ciphertext validity.
