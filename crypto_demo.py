#!/usr/bin/env python3
"""Toy encryption algorithms (educational): Caesar, XOR stream, and a tiny Feistel block cipher.
NOT for real security.
"""
import hashlib, os, struct

# --- Caesar ---
def caesar_encrypt(text, shift):
    out=[]
    for ch in text:
        if 'a'<=ch<='z': out.append(chr((ord(ch)-97+shift)%26+97))
        elif 'A'<=ch<='Z': out.append(chr((ord(ch)-65+shift)%26+65))
        else: out.append(ch)
    return ''.join(out)
def caesar_decrypt(text, shift): return caesar_encrypt(text, -shift)

# --- XOR stream (key-derived keystream) ---
def keystream(key: bytes, n: int) -> bytes:
    out=b''; counter=0
    while len(out) < n:
        out += hashlib.sha256(key + struct.pack('>Q', counter)).digest()
        counter+=1
    return out[:n]

def xor_crypt(data: bytes, key: bytes) -> bytes:
    ks = keystream(key, len(data))
    return bytes(a^b for a,b in zip(data, ks))

# --- Tiny Feistel block cipher (64-bit block, 4 rounds) ---
def f(round_key: int, right: int) -> int:
    # simple nonlinear-ish round function
    x = (right ^ round_key) & 0xFFFFFFFF
    x = (x * 0x5bd1e995) & 0xFFFFFFFF
    x ^= (x >> 15)
    return x

def key_schedule(key: bytes, rounds=4):
    h = hashlib.sha256(key).digest()
    return [struct.unpack('>I', h[i*4:(i+1)*4])[0] for i in range(rounds)]

def feistel_encrypt_block(block8: bytes, key: bytes) -> bytes:
    L, R = struct.unpack('>II', block8)
    for rk in key_schedule(key):
        L, R = R, L ^ f(rk, R)
    # no final swap (keep simple)
    return struct.pack('>II', L, R)

def feistel_decrypt_block(block8: bytes, key: bytes) -> bytes:
    L, R = struct.unpack('>II', block8)
    for rk in reversed(key_schedule(key)):
        L, R = R ^ f(rk, L), L
    return struct.pack('>II', L, R)

def pad(data: bytes, bs=8) -> bytes:
    p = bs - (len(data) % bs)
    return data + bytes([p])*p

def unpad(data: bytes) -> bytes:
    p = data[-1]
    if p < 1 or p > 8 or data[-p:] != bytes([p])*p: raise ValueError('bad padding')
    return data[:-p]

def feistel_encrypt(data: bytes, key: bytes) -> bytes:
    data = pad(data, 8)
    return b''.join(feistel_encrypt_block(data[i:i+8], key) for i in range(0,len(data),8))

def feistel_decrypt(data: bytes, key: bytes) -> bytes:
    out = b''.join(feistel_decrypt_block(data[i:i+8], key) for i in range(0,len(data),8))
    return unpad(out)

if __name__ == '__main__':
    msg = "Hello, Crypto World! 123"
    # Caesar
    c = caesar_encrypt(msg, 7)
    print("caesar enc:", c)
    print("caesar dec:", caesar_decrypt(c,7))
    # XOR stream
    key=b"secret-key"
    ct = xor_crypt(msg.encode(), key)
    print("xor ct (hex):", ct.hex()[:48], "...")
    print("xor dec:", xor_crypt(ct, key).decode())
    # Feistel
    ct2 = feistel_encrypt(msg.encode(), key)
    print("feistel ct (hex):", ct2.hex())
    pt2 = feistel_decrypt(ct2, key).decode()
    print("feistel dec:", pt2)
    assert pt2 == msg
    print("Encryption demo OK (toy ciphers).")
