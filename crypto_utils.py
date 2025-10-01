# crypto_utils.py
"""
Utilidades de criptografía (cryptography).
- generate_rsa_keypair: genera par RSA (private_key_obj, public_pem_bytes)
- rsa_encrypt / rsa_decrypt: OAEP (RSA)
- generate_aes_key: genera clave simétrica (AES-128)
- helpers AES-GCM (listos para paso 4)
"""

import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def generate_rsa_keypair():
    """
    Devuelve (private_key_obj, public_key_pem_bytes)
    private_key_obj: objeto usable para decrypt
    public_key_pem_bytes: bytes en formato PEM para enviar al cliente
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_key, public_pem

def rsa_encrypt(public_pem: bytes, plaintext: bytes) -> bytes:
    pub = serialization.load_pem_public_key(public_pem)
    ct = pub.encrypt(
        plaintext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )
    return ct

def rsa_decrypt(private_key, ciphertext: bytes) -> bytes:
    pt = private_key.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )
    return pt

def generate_aes_key(length: int = 16) -> bytes:
    """Genera clave simétrica (16 bytes = AES-128)"""
    return os.urandom(length)

# AES-GCM helpers (los usaremos en el Paso 4)
def aesgcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b'') -> bytes:
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext, aad)  # ct incluye tag
    return nonce + ct

def aesgcm_decrypt(key: bytes, payload: bytes, aad: bytes = b'') -> bytes:
    nonce = payload[:12]
    ct = payload[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, aad)
