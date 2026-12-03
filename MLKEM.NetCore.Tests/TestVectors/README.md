# NIST ACVP ML-KEM test vectors

These exact snapshots come from the NIST ACVP-Server repository at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`. See ACVP-LICENSE.txt for attribution and terms.

| Local file | Source | SHA-256 |
| --- | --- | --- |
| keygen.json | [ML-KEM-keyGen-FIPS203/internalProjection.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json) | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| encapdecap.json | [ML-KEM-encapDecap-FIPS203/internalProjection.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json) | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

The test loader verifies both digests before parsing. Preserve the original bytes across checkouts.

`keccak.json` and `rejection.bin` are independent Python 3.12 hashlib outputs.
Regenerate them with `python3 MLKEM.NetCore.Tests/TestVectors/generate_hash_fixtures.py`
from the repository root. The SHAKE outputs in keccak.json are 401 bytes each.
rejection.bin holds 32 bytes per mutation, in ascending byte position, for the
first valid decapsulation vector of each parameter set in ACVP file order.
