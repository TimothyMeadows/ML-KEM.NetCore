"""Check the OpenSSL oracle against pinned ACVP inputs, then exercise both KEM directions."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "MLKEM.NetCore.Tests" / "TestVectors"
PARAMETERS = {"ML-KEM-512": 1, "ML-KEM-768": 2, "ML-KEM-1024": 3}


def require_equal(actual, expected, label):
    if actual != expected:
        raise RuntimeError(f"{label}: bytes did not match")


def load(name, digest):
    data = (VECTORS / name).read_bytes()
    require_equal(hashlib.sha256(data).hexdigest(), digest, name)
    return json.loads(data)["testGroups"]


def tlv(tag, data):
    length = len(data)
    if length < 128:
        encoded_length = bytes([length])
    else:
        count = (length.bit_length() + 7) // 8
        encoded_length = bytes([0x80 | count]) + length.to_bytes(count, "big")
    return bytes([tag]) + encoded_length + data


def algorithm(set_name):
    return tlv(0x30, bytes.fromhex("06096086480165030404") + bytes([PARAMETERS[set_name]]))


def spki(set_name, ek):
    return tlv(0x30, algorithm(set_name) + tlv(0x03, b"\0" + ek))


def expanded_pkcs8(set_name, dk):
    return tlv(0x30, bytes.fromhex("020100") + algorithm(set_name) + tlv(0x04, tlv(0x04, dk)))


def expanded_from_der(set_name, encoded, size):
    # Re-encode and compare the full PKCS#8 structure (version, OID, lengths and tags).
    dk = encoded[-size:]
    require_equal(encoded, expanded_pkcs8(set_name, dk), f"{set_name} expanded PKCS#8")
    return dk


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("managed_dll", type=Path)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--openssl", default="openssl")
    arguments = parser.parse_args()
    managed_dll = arguments.managed_dll.resolve(strict=True)

    keygen = load("keygen.json", "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713")
    functions = load("encapdecap.json", "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055")

    with TemporaryDirectory(prefix="mlkem-interop-") as temp:
        directory = Path(temp)

        def openssl(*command):
            return subprocess.check_output([arguments.openssl, *command], cwd=directory)

        def managed(command, set_name):
            enum_name = "MLKem" + set_name.split("-")[-1]
            subprocess.run([arguments.dotnet, managed_dll, command, enum_name, directory], check=True)

        def write(name, value):
            (directory / name).write_bytes(value)

        def read(name):
            return (directory / name).read_bytes()

        def generate(set_name, seed=None):
            inputs = ["genpkey", "-algorithm", set_name, "-provparam", "ml-kem.retain_seed=no",
                      "-outform", "DER", "-out", "private.der"]
            if seed is not None:
                inputs += ["-pkeyopt", "hexseed:" + seed]
            openssl(*inputs)
            return openssl("pkey", "-in", "private.der", "-pubout", "-outform", "DER")

        def encapsulate(message=None):
            inputs = ["pkeyutl", "-encap", "-pubin", "-inkey", "public.der",
                      "-out", "openssl.ct", "-secret", "openssl.ss"]
            if message is not None:
                inputs += ["-pkeyopt", "hexikme:" + message]
            openssl(*inputs)

        print(openssl("version").decode().strip(), flush=True)
        for group in keygen:
            set_name = group["parameterSet"]
            for test in group["tests"]:
                public_der = generate(set_name, test["d"] + test["z"])
                label = f"{set_name} keygen tcId={test['tcId']}"
                require_equal(read("private.der"), expanded_pkcs8(set_name, bytes.fromhex(test["dk"])), label + " dk")
                require_equal(public_der, spki(set_name, bytes.fromhex(test["ek"])), label + " ek")
            print(f"{set_name}: OpenSSL keygen {len(group['tests'])}/{len(group['tests'])}", flush=True)

        for group in functions:
            set_name = group["parameterSet"]
            function = group["function"]
            if function == "encapsulation":
                for test in group["tests"]:
                    write("public.der", spki(set_name, bytes.fromhex(test["ek"])))
                    encapsulate(test["m"])
                    label = f"{set_name} encapsulation tcId={test['tcId']}"
                    require_equal(read("openssl.ct"), bytes.fromhex(test["c"]), label + " c")
                    require_equal(read("openssl.ss"), bytes.fromhex(test["k"]), label + " K")
            elif function == "decapsulation":
                for test in group["tests"]:
                    write("private.der", expanded_pkcs8(set_name, bytes.fromhex(test["dk"])))
                    write("openssl.ct", bytes.fromhex(test["c"]))
                    actual = openssl("pkeyutl", "-decap", "-inkey", "private.der", "-in", "openssl.ct")
                    require_equal(actual, bytes.fromhex(test["k"]), f"{set_name} decapsulation tcId={test['tcId']}")
            else:
                continue
            print(f"{set_name}: OpenSSL {function} {len(group['tests'])}/{len(group['tests'])}", flush=True)

        for set_name, dk_size, ek_size in zip(PARAMETERS, (1632, 2400, 3168), (800, 1184, 1568)):
            managed("keygen", set_name)
            write("public.der", spki(set_name, read("managed.ek")))
            encapsulate()
            managed("decap", set_name)
            require_equal(read("managed.ss"), read("openssl.ss"), set_name + " managed decapsulation")
            print(f"{set_name}: managed keygen → OpenSSL encapsulation → managed decapsulation passed", flush=True)

            public_der = generate(set_name)
            expanded_from_der(set_name, read("private.der"), dk_size)
            ek = public_der[-ek_size:]
            require_equal(public_der, spki(set_name, ek), set_name + " SPKI")
            write("openssl.ek", ek)
            managed("encap", set_name)
            actual = openssl("pkeyutl", "-decap", "-inkey", "private.der", "-in", "managed.ct")
            require_equal(actual, read("managed.ss"), set_name + " OpenSSL decapsulation")
            print(f"{set_name}: OpenSSL keygen → managed encapsulation → OpenSSL decapsulation passed", flush=True)


if __name__ == "__main__":
    main()
