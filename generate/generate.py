#!/usr/bin/env python3
"""Generate the RFC 9964 (ML-DSA for JOSE) test vectors in ../vectors.

Needs Python 3.9+ and OpenSSL 3.5 or later on PATH. Keys come from fixed
seeds and signatures are deterministic, so a run reproduces the files byte
for byte.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "vectors")
RFC = os.path.join(HERE, "rfc9964-a1")

ALGS = {
    "ML-DSA-44": {"pub": 1312, "sig": 2420, "expanded": 2560},
    "ML-DSA-65": {"pub": 1952, "sig": 3309, "expanded": 4032},
    "ML-DSA-87": {"pub": 2592, "sig": 4627, "expanded": 4896},
}
OTHER = {"ML-DSA-44": "ML-DSA-65", "ML-DSA-65": "ML-DSA-87", "ML-DSA-87": "ML-DSA-44"}

CLAIMS = {"iss": "https://issuer.example", "sub": "alice", "iat": 1764720000, "exp": 4102444800}


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def compact(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def openssl(*args):
    return subprocess.run(["openssl", *args], capture_output=True, check=True).stdout


class Key:
    """An ML-DSA key derived from a 32-byte seed."""

    def __init__(self, alg: str, seed: bytes):
        self.alg = alg
        self.seed = seed
        self.dir = tempfile.mkdtemp()
        self.pem = os.path.join(self.dir, "key.pem")
        openssl("genpkey", "-algorithm", alg, "-pkeyopt", f"hexseed:{seed.hex()}", "-out", self.pem)
        spki = openssl("pkey", "-in", self.pem, "-pubout", "-outform", "DER")
        self.pub = spki[-ALGS[alg]["pub"]:]
        text = openssl("pkey", "-in", self.pem, "-noout", "-text").decode()
        self.expanded = parse_hex_block(text, "priv:")

    def sign(self, message: bytes, *options: str) -> bytes:
        msg = os.path.join(self.dir, "msg")
        sig = os.path.join(self.dir, "sig")
        with open(msg, "wb") as f:
            f.write(message)
        args = ["pkeyutl", "-sign", "-rawin", "-inkey", self.pem, "-in", msg, "-out", sig,
                "-pkeyopt", "deterministic:1"]
        for option in options:
            args += ["-pkeyopt", option]
        openssl(*args)
        with open(sig, "rb") as f:
            return f.read()

    def thumbprint(self) -> str:
        return b64e(hashlib.sha256(compact({"alg": self.alg, "kty": "AKP", "pub": b64e(self.pub)})).digest())

    def public_jwk(self) -> dict:
        return {"kty": "AKP", "alg": self.alg, "kid": self.thumbprint(), "pub": b64e(self.pub)}

    def private_jwk(self) -> dict:
        return {**self.public_jwk(), "priv": b64e(self.seed)}


def parse_hex_block(text: str, label: str) -> bytes:
    """The colon-separated hex block after `label` in `openssl pkey -text` output."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == label)
    digits = []
    for line in lines[start + 1:]:
        if not line.startswith("    "):
            break
        digits.append(line.strip().replace(":", ""))
    return bytes.fromhex("".join(digits))


def seed(alg: str, n: int) -> bytes:
    return hashlib.sha256(f"jose-pq-vectors/{alg}/{n}".encode()).digest()


def jws(key: Key, header: dict, payload: bytes, *options: str) -> str:
    signing_input = f"{b64e(compact(header))}.{b64e(payload)}"
    return f"{signing_input}.{b64e(key.sign(signing_input.encode(), *options))}"


def with_signature(token: str, signature: str) -> str:
    head, payload, _ = token.split(".")
    return f"{head}.{payload}.{signature}"


def flip_trailing_bits(segment: str) -> str:
    """The same bytes with the unused low bits of the last character set."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    unused = {2: 4, 3: 2}[len(segment) % 4]
    last = alphabet.index(segment[-1]) | ((1 << unused) - 1)
    return segment[:-1] + alphabet[last]


def vectors(alg: str) -> dict:
    sizes = ALGS[alg]
    key, other = Key(alg, seed(alg, 1)), Key(alg, seed(alg, 2))
    pub = key.public_jwk()
    claims = compact(CLAIMS)
    header = {"alg": alg, "typ": "JWT", "kid": key.thumbprint()}
    good = jws(key, header, claims)
    sig = good.split(".")[2]
    raw_sig = b64d(sig)
    tests = []

    def verify(name, description, token, jwk=pub, expected="invalid", level="must", reason=None):
        test = {"id": f"{alg.lower()}/{name}", "kind": "verify", "description": description,
                "jwk": jwk, "jws": token, "expected": expected}
        if expected != "valid":
            test["level"] = level
            test["reason"] = reason
        tests.append(test)

    rfc = json.load(open(os.path.join(RFC, f"{alg.lower()}.json")))
    rfc_pub = {k: v for k, v in rfc["jwk"].items() if k != "priv"}
    verify("rfc9964-example", "The example of RFC 9964 Appendix A.1.", rfc["jws"], jwk=rfc_pub,
           expected="valid")
    verify("jwt", "A JWT signed with the key, its kid the key's thumbprint.", good, expected="valid")
    verify("no-kid", "The same claims, signed with a header holding alg alone.",
           jws(key, {"alg": alg}, claims), expected="valid")

    tampered = compact({**CLAIMS, "sub": "mallory"})
    head = good.split(".")[0]
    verify("tampered-payload", "The JWT's signature over different claims.",
           f"{head}.{b64e(tampered)}.{sig}", reason="the signature does not cover these claims")
    verify("other-key", "A JWT signed by another key of the same parameter set.",
           jws(other, header, claims), reason="the signature is another key's")
    verify("truncated-signature", "The JWT with the last byte of its signature removed.",
           with_signature(good, b64e(raw_sig[:-1])),
           reason=f"an {alg} signature is {sizes['sig']} bytes (RFC 9964 Section 5)")
    verify("extended-signature", "The JWT with a zero byte appended to its signature.",
           with_signature(good, b64e(raw_sig + b"\0")),
           reason=f"an {alg} signature is {sizes['sig']} bytes (RFC 9964 Section 5)")
    flipped = bytearray(raw_sig)
    flipped[len(flipped) // 2] ^= 0x01
    verify("flipped-signature-bit", "The JWT with one bit of its signature flipped.",
           with_signature(good, b64e(bytes(flipped))), reason="the signature does not verify")
    verify("zero-signature", "The JWT with a signature of the right length, all zeros.",
           with_signature(good, b64e(bytes(sizes["sig"]))), reason="the signature does not verify")
    verify("empty-signature", "The JWT with no signature.", with_signature(good, ""),
           reason="the signature is missing")
    verify("context-string", "The claims signed with the context string \"JOSE\".",
           jws(key, header, claims, "context-string:JOSE"),
           reason="the context string must be empty (RFC 9964 Section 5)")
    verify("internal-signature",
           "The claims signed with ML-DSA.Sign_internal, without the domain separation "
           "prefix (0, the context length, the context) that ML-DSA.Sign adds.",
           jws(key, header, claims, "message-encoding:0"),
           reason="RFC 9964 signatures are made with Algorithm 2 of FIPS 204, ML-DSA.Sign")
    verify("header-alg-other-parameter-set",
           f"A valid {alg} signature under a header naming {OTHER[alg]}.",
           jws(key, {**header, "alg": OTHER[alg]}, claims),
           reason=f"the header names {OTHER[alg]}, the key is {alg}")
    verify("header-alg-lowercase", "A valid signature under a header naming the algorithm in lowercase.",
           jws(key, {**header, "alg": alg.lower()}, claims),
           reason="alg values are case-sensitive (RFC 7515 Section 4.1.1)")
    verify("header-alg-missing", "A valid signature under a header without alg.",
           jws(key, {"typ": "JWT", "kid": key.thumbprint()}, claims),
           reason="alg is required in a JWS header (RFC 7515 Section 4.1.1)")

    verify("jwk-alg-missing", "A valid JWT, the JWK without alg.", good,
           jwk={k: v for k, v in pub.items() if k != "alg"},
           reason="alg is required for AKP keys (RFC 9964 Section 3)")
    verify("jwk-alg-other-parameter-set", f"A valid JWT, the JWK naming {OTHER[alg]}.", good,
           jwk={**pub, "alg": OTHER[alg]},
           reason=f"a {OTHER[alg]} public key is {ALGS[OTHER[alg]]['pub']} bytes, this one "
                  f"{sizes['pub']}, and the header names {alg}")
    verify("jwk-pub-truncated", "A valid JWT, the JWK's pub missing its last byte.", good,
           jwk={**pub, "pub": b64e(key.pub[:-1])},
           reason=f"an {alg} public key is {sizes['pub']} bytes (RFC 9964 Section 5)")
    verify("jwk-kty-okp", "A valid JWT, the JWK's kty OKP instead of AKP.", good,
           jwk={**pub, "kty": "OKP"},
           reason="ML-DSA keys are AKP keys (RFC 9964 Section 3)")

    if len(sig) % 4:
        verify("signature-padded", "The JWT's signature with base64 padding.",
               with_signature(good, sig + "=" * (-len(sig) % 4)), level="strict",
               reason="JWS segments are base64url without padding (RFC 7515 Section 2)")
        verify("signature-trailing-bits",
               "The JWT's signature with the unused bits of its last character set, "
               "which decodes to the same bytes.",
               with_signature(good, flip_trailing_bits(sig)), level="strict",
               reason="the encoding is not canonical (RFC 4648 Section 3.5)")
    alt = sig.replace("-", "+").replace("_", "/")
    if alt != sig:
        verify("signature-standard-base64", "The JWT's signature in the standard base64 alphabet.",
               with_signature(good, alt), level="strict",
               reason="JWS segments use the URL-safe alphabet (RFC 7515 Section 2)")

    def private(name, description, jwk, expected="invalid", level="must", reason=None):
        test = {"id": f"{alg.lower()}/{name}", "kind": "private-key", "description": description,
                "jwk": jwk, "expected": expected}
        if expected == "valid":
            test["pub"] = jwk["pub"]
        else:
            test["level"] = level
            test["reason"] = reason
        tests.append(test)

    private("rfc9964-private-key", "The private JWK of RFC 9964 Appendix A.1: the all-zero seed.",
            rfc["jwk"], expected="valid")
    private("private-key", "A private JWK: the seed and the public key it derives.",
            key.private_jwk(), expected="valid")
    private("private-key-mismatched-pub", "A seed and another key's public key.",
            {**key.private_jwk(), "pub": b64e(other.pub), "kid": other.thumbprint()},
            level="strict", reason="pub is not the key the seed derives (RFC 9964 Section 7.4)")
    private("private-key-short-seed", "A 31-byte seed.",
            {**key.private_jwk(), "priv": b64e(key.seed[:-1])},
            reason="priv is a 32-byte seed (RFC 9964 Section 4)")
    private("private-key-expanded", f"The {sizes['expanded']}-byte expanded private key in place of the seed.",
            {**key.private_jwk(), "priv": b64e(key.expanded)},
            reason="priv is the seed, never the expanded key (RFC 9964 Section 4)")

    for name, description, jwk in [
        ("rfc9964-thumbprint", "The JWK of RFC 9964 Appendix A.1; its kid is its thumbprint.", rfc_pub),
        ("thumbprint", "A JWK with members a thumbprint ignores (kid, use, key_ops).",
         {**pub, "use": "sig", "key_ops": ["verify"]}),
    ]:
        tests.append({"id": f"{alg.lower()}/{name}", "kind": "thumbprint", "description": description,
                      "jwk": jwk, "thumbprint": jwk["kid"],
                      "thumbprint_input": compact({"alg": jwk["alg"], "kty": "AKP", "pub": jwk["pub"]}).decode()})

    return {"algorithm": alg, "tests": tests}


def main():
    os.makedirs(OUT, exist_ok=True)
    for alg in ALGS:
        data = vectors(alg)
        path = os.path.join(OUT, f"{alg.lower()}.json")
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        print(f"{path}: {len(data['tests'])} tests")


if __name__ == "__main__":
    sys.exit(main())
