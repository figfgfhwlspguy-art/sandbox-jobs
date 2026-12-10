#!/usr/bin/env python3
"""Seal and open files for several recipients.

The data is encrypted with AES-256-GCM; its key is wrapped for each recipient with RSA-OAEP (SHA-256).

    box.py keygen NAME          writes NAME.key (private: keep it, never commit it) and NAME.pub
    box.py seal IN OUT PUB...   OUT can be opened by the holder of any matching private key
    box.py open IN OUT KEY      KEY: a private key file, or env:VAR to read it from an environment variable

Needs: pip install cryptography
"""
import json
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"BOX1"
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def keygen(name):
    k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    fd = os.open(name + ".key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(priv)
    with open(name + ".pub", "wb") as f:
        f.write(pub)


def seal(src, dst, pubs):
    with open(src, "rb") as f:
        data = f.read()
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, data, MAGIC)
    wrapped = []
    for p in pubs:
        with open(p, "rb") as f:
            wrapped.append(serialization.load_pem_public_key(f.read()).encrypt(key, OAEP).hex())
    head = json.dumps({"n": nonce.hex(), "k": wrapped}).encode()
    with open(dst, "wb") as f:
        f.write(MAGIC + struct.pack(">I", len(head)) + head + ct)


def open_box(src, dst, keyref):
    if keyref.startswith("env:"):
        pem = os.environ[keyref[4:]].encode()
    else:
        with open(keyref, "rb") as f:
            pem = f.read()
    priv = serialization.load_pem_private_key(pem, password=None)
    with open(src, "rb") as f:
        blob = f.read()
    if blob[:4] != MAGIC:
        sys.exit("not a sealed file")
    (n,) = struct.unpack(">I", blob[4:8])
    head = json.loads(blob[8:8 + n])
    key = None
    for w in head["k"]:
        try:
            key = priv.decrypt(bytes.fromhex(w), OAEP)
            break
        except ValueError:
            continue
    if key is None:
        sys.exit("this key can't open it")
    with open(dst, "wb") as f:
        f.write(AESGCM(key).decrypt(bytes.fromhex(head["n"]), blob[8 + n:], MAGIC))


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "keygen":
        keygen(sys.argv[2])
    elif len(sys.argv) >= 5 and sys.argv[1] == "seal":
        seal(sys.argv[2], sys.argv[3], sys.argv[4:])
    elif len(sys.argv) == 5 and sys.argv[1] == "open":
        open_box(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        sys.exit(__doc__)
