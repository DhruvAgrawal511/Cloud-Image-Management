from Crypto.Cipher import AES, DES
import base64, hashlib
from werkzeug.security import generate_password_hash, check_password_hash

def derive_key_from_string(key_str: str) -> bytes:
    return hashlib.sha256(key_str.encode('utf-8')).digest()

def derive_des_key_from_string(key_str: str) -> bytes:
    """Derive an 8-byte DES key from a string."""
    hash_bytes = hashlib.sha256(key_str.encode('utf-8')).digest()
    return hash_bytes[:8]  

def pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)

def unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError('Invalid padding')
    return data[:-pad_len]

def pad_des(data: bytes, block_size: int = 8) -> bytes:
    """Pad data for DES (8-byte blocks)."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)

def unpad_des(data: bytes) -> bytes:
    """Unpad data for DES."""
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 8:
        raise ValueError('Invalid DES padding')
    return data[:-pad_len]

def encrypt_bytes(plaintext_bytes: bytes, aes_key_str: str, des_key_str: str) -> dict:
    """
    Encrypt data: first with AES, then encrypt AES output with DES.
    Returns base64-encoded double-encrypted ciphertext.
    """
    aes_key = derive_key_from_string(aes_key_str)
    aes_cipher = AES.new(aes_key, AES.MODE_ECB)
    aes_padded = pad(plaintext_bytes, block_size=16)
    aes_ciphertext = aes_cipher.encrypt(aes_padded)
    
    des_key = derive_des_key_from_string(des_key_str)
    des_cipher = DES.new(des_key, DES.MODE_ECB)
    des_padded = pad_des(aes_ciphertext, block_size=8)
    des_ciphertext = des_cipher.encrypt(des_padded)
    
    return {
        'ciphertext': base64.b64encode(des_ciphertext).decode('utf-8')
    }

def decrypt_bytes(enc_dict: dict, aes_key_str: str, des_key_str: str) -> bytes:
    """
    Decrypt data: first decrypt with DES, then decrypt DES output with AES.
    """
    des_key = derive_des_key_from_string(des_key_str)
    des_ciphertext = base64.b64decode(enc_dict['ciphertext'])
    des_cipher = DES.new(des_key, DES.MODE_ECB)
    des_padded = des_cipher.decrypt(des_ciphertext)
    aes_ciphertext = unpad_des(des_padded)
    
    aes_key = derive_key_from_string(aes_key_str)
    aes_cipher = AES.new(aes_key, AES.MODE_ECB)
    aes_padded = aes_cipher.decrypt(aes_ciphertext)
    return unpad(aes_padded)

def hash_aes_key(aes_key: str) -> str:
    return generate_password_hash(aes_key)

def verify_aes_key(stored_hash: str, provided_key: str) -> bool:
    return check_password_hash(stored_hash, provided_key)

def calculate_aes_key_hash(aes_key: str) -> str:
    return hashlib.sha256(aes_key.encode('utf-8')).hexdigest()

def compare_aes_key_hashes(stored_hash: str, provided_key: str) -> bool:
    calculated_hash = calculate_aes_key_hash(provided_key)
    match = stored_hash.lower() == calculated_hash.lower()
    print(f"AES Key Hash comparison: {' MATCH' if match else ' MISMATCH'}")
    if not match:
        print(f"  Stored hash: {stored_hash}")
        print(f"  Calculated hash: {calculated_hash}")
    return match

def hash_des_key(des_key: str) -> str:
    """Hash DES key for storage (same method as AES)."""
    return generate_password_hash(des_key)

def verify_des_key(stored_hash: str, provided_key: str) -> bool:
    """Verify DES key (same method as AES)."""
    return check_password_hash(stored_hash, provided_key)

def calculate_des_key_hash(des_key: str) -> str:
    """Calculate SHA256 hash of DES key."""
    return hashlib.sha256(des_key.encode('utf-8')).hexdigest()

def calculate_multiple_hashes(file_bytes: bytes) -> dict:
    """Calculate multiple hash algorithms for file integrity verification."""
    return {
        'md5': hashlib.md5(file_bytes).hexdigest(),
        'sha1': hashlib.sha1(file_bytes).hexdigest(),
        'sha256': hashlib.sha256(file_bytes).hexdigest()
    }
