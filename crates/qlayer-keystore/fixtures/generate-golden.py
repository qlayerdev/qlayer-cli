#!/usr/bin/env python3
"""Writes golden-keystore-v1.qkey.json with libsodium (PyNaCl), an implementation that
shares no code with the Rust crate. The Rust tests must reproduce the file byte for byte
from the same inputs and must decrypt it to the same private key.

    python3 -m venv venv && ./venv/bin/pip install pynacl && ./venv/bin/python generate-golden.py

Inputs are fixed, synthetic bytes (the keystore treats keys as opaque); nothing here is a
real key. Keep them in sync with `golden_inputs()` in src/tests.rs.
"""
import base64, hashlib, json, pathlib
from nacl import bindings, pwhash

PASSPHRASE = b"golden passphrase 2026"
PUBLIC_KEY = bytes((i * 7 + 3) % 256 for i in range(1196))
PRIVATE_KEY = bytes((i * 13 + 5) % 256 for i in range(2812))
SALT = bytes(range(0x10, 0x20))
NONCE = bytes(range(0x40, 0x58))
MEMORY_KIB, ITERATIONS = 64 * 1024, 3

b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
canon = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

header = {
    "qlayerKeystore": 1,
    "keyId": "0x" + hashlib.sha256(PUBLIC_KEY).hexdigest(),
    "algorithm": "cellframe-dap/dilithium-mode1/sha3-256/dap-sign-v1",
    "publicKey": b64(PUBLIC_KEY),
    "label": "golden vector",
    "createdAt": "2026-12-05T00:00:00Z",
    "kdf": {"name": "argon2id", "version": 19, "memoryKiB": MEMORY_KIB, "iterations": ITERATIONS,
            "parallelism": 1, "salt": b64(SALT)},
    "cipher": {"name": "xchacha20-poly1305", "nonce": b64(NONCE)},
}
key = pwhash.argon2id.kdf(32, PASSPHRASE, SALT, opslimit=ITERATIONS, memlimit=MEMORY_KIB * 1024)
aad = b"QLAYER:KEYSTORE:v1\n" + canon(header)
ciphertext = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(PRIVATE_KEY, aad, NONCE, key)
out = pathlib.Path(__file__).with_name("golden-keystore-v1.qkey.json")
out.write_bytes(canon({**header, "ciphertext": b64(ciphertext)}) + b"\n")
print(out.name, hashlib.sha256(out.read_bytes()).hexdigest())
