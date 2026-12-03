# Implementation notes

## Polynomial representations and ranges

FIPS 203 K-PKE represents both coefficient-domain and NTT-domain values as
canonical residues in `[0, 3328]`. The transforms change representation and use
ordinary modular arithmetic. There are no Montgomery factors to apply during
serialization. The inverse applies 3303, which is the inverse of 128 modulo
3329. Each forward root is `17^BitRev7(i) mod 3329`, with table index 0 present
and the forward transform starting at index 1. The paired base-case factors are
`17^(2*BitRev7(i)+1) mod 3329`. The NIST potential corrections clarify the
starting index and the name of the polynomial decoded in Algorithm 15.
[FIPS 203 and potential updates](https://csrc.nist.gov/pubs/fips/203/final)

`SampleMatrixEntry(rho, row, column)` absorbs `rho || column || row` and
returns NTT-domain coefficients. Encryption exchanges the row and column once
to use the transpose. Rejection sampling and its variable amount of work use
the public matrix seed. Key generation transforms both noise vectors and packs
the canonical NTT-domain public and private polynomials.

| Operation | Integer bounds before narrowing or reduction |
| --- | --- |
| 12-bit pair decode | Encoded values are 0–4095. The encapsulation-key check examines these raw values. Arithmetic decoding subtracts q and normalizes from `[-3329, 766]`. |
| CBD | Each sum is 0–eta, and the difference is within `[-3, 3]`. |
| Addition and subtraction | Canonical sum is at most 6656. After subtracting q, the range is `[-3329, 3327]`. A difference of canonical residues is within `[-3328, 3328]`. The SIMD sum fits in signed 16 bits and uses a lane mask to subtract q. |
| NTT butterflies | A product of two canonical residues is at most 11,075,584. The inverse multiplies a difference in `[-3328, 3328]` by a canonical root. A forward butterfly reduces the product before addition and subtraction. |
| Inverse scaling | The product is at most `3328 × 3303` before reduction. |
| Root generation | The largest intermediate is at most `3328² × 17 = 188,284,928`. |
| Paired NTT multiply and accumulate | A coefficient has two product terms, each at most 11,075,584. Reduce `a1 × b1` before multiplying by gamma. Including the accumulator gives a maximum of 22,154,496. Reduce on each call. |
| Compress and decompress | At width at most 11, the compression numerator is at most `3328 × 2048 + 1664`. The decompression numerator is at most `2047 × 3329 + 1024`. Rounded decompressed values lie in the canonical range. |
| Encoding | All coefficients are canonical before encoding. The byte casts retain the intended low eight bits; the remaining bits are emitted into neighboring bytes. Compressed bit writes always update the same addresses for a given width. |

All polynomial products now fit in signed 32 bits. The removed schoolbook
multiplication could exceed this range at coefficient 255 for two polynomials
filled with 3328. The test reference uses signed 64-bit accumulation and
exercises this input along with canonical zero, unit, alternating and
deterministically generated inputs. Each production accumulator starts from
an explicitly initialized polynomial.

## Secret ownership

| Owned storage | Owner and cleanup |
| --- | --- |
| RNG-generated d, z and m | Randomized entry points own the stack spans. The spans are wiped in `finally`, including RNG and deterministic-operation failures. |
| Key generation seed input, G output including sigma, sampled s, coefficient and NTT copies of e and accumulated t | `KpkeKeyGen` owns these stack spans and wipes them in `finally`. The sampled matrix span contains public coefficients only. |
| dkPKE and expanded dk | Key generation writes dkPKE directly into the expanded dk array. Key generation clears that source in `finally` after `PinnedSecret` copies it, or on any failure. If result construction fails after pinning, the pinned buffer is disposed. |
| Encapsulation m, H(ek), K and r | Encapsulation owns the G input containing its snapshot of m and the G output containing K and r. Those stack spans and the heap source for the pinned K are wiped in `finally`. The public key snapshot and returned ciphertext are public. |
| PRF input and output | The CBD sampler owns a seed-plus-nonce span and a PRF output span, which it wipes in `finally`. It writes sampled coefficients into caller-owned polynomial spans. |
| Encryption intermediates | `KpkeEncrypt` wipes the r vector, accumulator, and reusable term span, which also holds error and message polynomials. The caller owns output ciphertext. |
| Decryption intermediates | `KpkeDecrypt` wipes decoded shat, its accumulator, and the polynomial term. The caller owns the output message span. |
| Expanded dk snapshot, mPrime, KPrime, rPrime, z, KReject, selected secret, cPrime | Decapsulation owns the stack key snapshot, G input and output, J input containing z and the raw ciphertext snapshot, and re-encryption output. It wipes all in `finally`. The heap key holds the rejection candidate and is then overwritten with the selected candidate. It is wiped after pinning or on failure. |
| Keccak lanes, absorption padding, B/C/D permutation arrays | `Keccak.Hash` owns the scratch for the duration of the operation and wipes it in `finally`. It leaves the caller-owned digest or XOF output available for use and cleanup. |
| Pinned outputs, clones and raw inputs | The caller disposes returned secret keys and shared secrets. `Read()` exposes the exact-length owned backing array. Keep its owner alive and avoid concurrent mutation or disposal. Caller-owned inputs are never wiped by the library. An output or clone is copied once into its own pinned object heap array, after storage acquisition. Failed construction wipes the acquired array, and disposal and finalization wipe the owned array before releasing any OS lock that succeeded. |

The cleanup tests inspect retained pin-source arrays, exercise an injected
pinning failure at each public operation, verify the returned pinned data
before disposal, and inspect Keccak's retained scratch after success and
after a failure following absorption. Stack cleanup elsewhere is established
by ownership and review of the `finally` paths. The managed runtime can create
register, stack or GC copies beyond those owned buffers. Page locking is
best effort and process dumps and paging remain deployment considerations.
