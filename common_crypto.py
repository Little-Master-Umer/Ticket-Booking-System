import json, hashlib, hmac, secrets
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# XOR Key used for the "Multi-Layer XOR" requirement
XOR_KEY = b"SECRET_XOR_KEY"

def hkdf_sha256(key_material: bytes, info: bytes = b"ticket-system", length: int = 32):
    prk = hashlib.sha256(key_material).digest()
    out = b""; t = b""; c = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha256).digest()
        out += t; c += 1
    return out[:length]

def derive_keys(shared_secret_hex: str):
    shared = bytes.fromhex(shared_secret_hex)
    full = hkdf_sha256(shared, b"session-keys", 64)
    return full[:32], full[32:]

def aes_cbc_encrypt(aes_key: bytes, plaintext: bytes):
    iv = secrets.token_bytes(16)
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    return iv, cipher.encrypt(pad(plaintext, AES.block_size))

def aes_cbc_decrypt(aes_key: bytes, iv: bytes, ciphertext: bytes):
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)

def aead_encrypt(key_hex: str, plaintext_json: dict, aad: dict = None):
    aes_key, hmac_key = derive_keys(key_hex)
    pt = json.dumps(plaintext_json, separators=(",", ":")).encode()
    iv, ct = aes_cbc_encrypt(aes_key, pt)
    aad_b = json.dumps(aad or {}, separators=(",", ":")).encode()
    tag = hmac.new(hmac_key, iv + ct + aad_b, hashlib.sha256).digest()
    return {"iv": iv.hex(), "ciphertext": ct.hex(), "tag": tag.hex()}

def aead_decrypt(key_hex: str, envelope: dict, aad: dict = None):
    aes_key, hmac_key = derive_keys(key_hex)
    iv = bytes.fromhex(envelope.get("iv"))
    ct = bytes.fromhex(envelope.get("ciphertext"))
    tag = bytes.fromhex(envelope.get("tag"))
    aad_b = json.dumps(aad or {}, separators=(",", ":")).encode()
    
    if not hmac.compare_digest(hmac.new(hmac_key, iv + ct + aad_b, hashlib.sha256).digest(), tag):
        raise ValueError("HMAC failed")
    
    return json.loads(aes_cbc_decrypt(aes_key, iv, ct).decode())

def xor_cipher(data: str, key: bytes = XOR_KEY) -> str:
    data_bytes = data.encode('utf-8')
    result = bytearray()
    for i in range(len(data_bytes)):
        result.append(data_bytes[i] ^ key[i % len(key)])
    return result.hex()

def xor_decipher(hex_data: str, key: bytes = XOR_KEY) -> str:
    try:
        data_bytes = bytes.fromhex(hex_data)
        result = bytearray()
        for i in range(len(data_bytes)):
            result.append(data_bytes[i] ^ key[i % len(key)])
        return result.decode('utf-8')
    except:
        return "[XOR Error]"