from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

def generate_rsa_keypair():
    """Generates a 2048-bit RSA key pair."""
    key = RSA.generate(2048)
    private_key = key.export_key().decode()
    public_key = key.publickey().export_key().decode()
    return private_key, public_key

def sign_data(private_key_pem, data_string):
    """Creates a Digital Signature using RSA Private Key"""
    key = RSA.import_key(private_key_pem)
    h = SHA256.new(data_string.encode('utf-8'))
    signature = pkcs1_15.new(key).sign(h)
    return signature.hex()

def verify_signature(public_key_pem, data_string, signature_hex):
    """Verifies a Digital Signature using RSA Public Key"""
    try:
        key = RSA.import_key(public_key_pem)
        h = SHA256.new(data_string.encode('utf-8'))
        sig_bytes = bytes.fromhex(signature_hex)
        pkcs1_15.new(key).verify(h, sig_bytes)
        return True
    except (ValueError, TypeError):
        return False