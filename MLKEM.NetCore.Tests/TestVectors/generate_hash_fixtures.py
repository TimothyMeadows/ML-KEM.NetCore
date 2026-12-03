"""Refresh independent SHA3/SHAKE expectations with Python's hashlib."""
import hashlib
import json
from pathlib import Path

directory = Path(__file__).resolve().parent
lengths = (0, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169, 400)
vectors = []
for size in lengths:
    data = bytes(i % 256 for i in range(size))
    vectors.append({
        "length": size,
        "sha3_256": hashlib.sha3_256(data).hexdigest(),
        "sha3_512": hashlib.sha3_512(data).hexdigest(),
        "shake_128": hashlib.shake_128(data).hexdigest(401),
        "shake_256": hashlib.shake_256(data).hexdigest(401),
    })
(directory / "keccak.json").write_bytes((json.dumps(vectors, indent=2) + "\n").encode())

source = (directory / "encapdecap.json").read_bytes()
assert hashlib.sha256(source).hexdigest() == "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055"
rejection = bytearray()
for group in json.loads(source)["testGroups"]:
    if group["function"] != "decapsulation":
        continue
    case = next(test for test in group["tests"] if test["testPassed"])
    z = bytes.fromhex(case["dk"])[-32:]
    ciphertext = bytearray.fromhex(case["c"])
    for index in range(len(ciphertext)):
        ciphertext[index] ^= 1
        rejection.extend(hashlib.shake_256(z + ciphertext).digest(32))
        ciphertext[index] ^= 1
(directory / "rejection.bin").write_bytes(rejection)
