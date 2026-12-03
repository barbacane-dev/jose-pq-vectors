#!/usr/bin/env python3
"""A strict RFC 9964 verifier on top of the OpenSSL CLI (3.5 or later), run over
the vectors. It applies every check the vectors expect, so every test passes:
it shows the expected results are consistent, not that any library is right.
"""

import base64
import binascii
import hashlib
import json
import os
import subprocess
import sys
import tempfile

SIZES = {"ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309), "ML-DSA-87": (2592, 4627)}
OIDS = {"ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
        "ML-DSA-87": "2.16.840.1.101.3.4.3.19"}
ALPHABET = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


class Invalid(Exception):
    pass


def b64url(text: str) -> bytes:
    """Strict base64url: URL-safe alphabet, no padding, canonical trailing bits."""
    if not isinstance(text, str) or not set(text) <= ALPHABET or len(text) % 4 == 1:
        raise Invalid("not base64url")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if base64.urlsafe_b64encode(data).rstrip(b"=").decode() != text:
        raise Invalid("non-canonical base64url")
    return data


def spki(alg: str, pub: bytes) -> bytes:
    """A SubjectPublicKeyInfo DER for an ML-DSA public key (RFC 9881)."""
    def der(tag, body):
        n = len(body)
        length = bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([tag]) + length + body
    parts = [int(p) for p in OIDS[alg].split(".")]
    oid = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        oid += bytes(chunk)
    return der(0x30, der(0x30, der(0x06, oid)) + der(0x03, b"\0" + pub))


def public_key(jwk: dict):
    if jwk.get("kty") != "AKP":
        raise Invalid("kty is not AKP")
    alg = jwk.get("alg")
    if alg not in SIZES:
        raise Invalid("alg is not an ML-DSA algorithm")
    pub = b64url(jwk.get("pub", ""))
    if len(pub) != SIZES[alg][0]:
        raise Invalid("pub has the wrong length")
    return alg, pub


def openssl_verify(alg: str, pub: bytes, message: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory() as d:
        paths = {}
        for name, data in [("pub", spki(alg, pub)), ("msg", message), ("sig", signature)]:
            paths[name] = os.path.join(d, name)
            with open(paths[name], "wb") as f:
                f.write(data)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                            "-inkey", paths["pub"], "-in", paths["msg"], "-sigfile", paths["sig"]],
                           capture_output=True)
        return r.returncode == 0


def verify(test):
    alg, pub = public_key(test["jwk"])
    parts = test["jws"].split(".")
    if len(parts) != 3:
        raise Invalid("not a compact JWS")
    header = json.loads(b64url(parts[0]))
    if header.get("alg") != alg:
        raise Invalid("the header's alg is not the key's")
    b64url(parts[1])
    signature = b64url(parts[2])
    if len(signature) != SIZES[alg][1]:
        raise Invalid("the signature has the wrong length")
    if not openssl_verify(alg, pub, f"{parts[0]}.{parts[1]}".encode(), signature):
        raise Invalid("the signature does not verify")


def private_key(test):
    alg, pub = public_key(test["jwk"])
    seed = b64url(test["jwk"].get("priv", ""))
    if len(seed) != 32:
        raise Invalid("priv is not a 32-byte seed")
    with tempfile.TemporaryDirectory() as d:
        pem = os.path.join(d, "k.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-pkeyopt", f"hexseed:{seed.hex()}",
                        "-out", pem], capture_output=True, check=True)
        der = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"],
                             capture_output=True, check=True).stdout
    if der[-len(pub):] != pub:
        raise Invalid("pub is not the seed's public key")


def thumbprint(test):
    jwk = test["jwk"]
    data = json.dumps({"alg": jwk["alg"], "kty": jwk["kty"], "pub": jwk["pub"]}, separators=(",", ":"))
    return base64.urlsafe_b64encode(hashlib.sha256(data.encode()).digest()).rstrip(b"=").decode()


def main(paths):
    failures = 0
    total = 0
    for path in paths:
        for test in json.load(open(path))["tests"]:
            total += 1
            if test["kind"] == "thumbprint":
                ok = thumbprint(test) == test["thumbprint"]
                got = "match" if ok else "mismatch"
            else:
                try:
                    (verify if test["kind"] == "verify" else private_key)(test)
                    got = "valid"
                except (Invalid, ValueError, binascii.Error) as e:
                    got = f"invalid ({e})"
                ok = got.split()[0] == test["expected"]
            if not ok:
                failures += 1
            print(f"{'ok  ' if ok else 'FAIL'} {test['id']}: {got}")
    print(f"{total - failures}/{total} as expected")
    return 1 if failures else 0


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    vectors = os.path.join(here, "..", "..", "vectors")
    sys.exit(main(sys.argv[1:] or sorted(os.path.join(vectors, f) for f in os.listdir(vectors) if f.endswith(".json"))))
