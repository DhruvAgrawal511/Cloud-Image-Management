import secrets, string, json
from modules.db import add_image
from modules.crypto import hash_aes_key, hash_des_key, calculate_multiple_hashes

def generate_random_hex(bits=256):
    num_bytes = bits // 8
    random_bytes = secrets.token_bytes(num_bytes)
    return random_bytes.hex()

def generate_random_string(length=12):
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))

def indexing(owner_id, name, doc=None, file_bytes=None):
    aes_key = generate_random_hex(256)
    des_key = generate_random_hex(64)
    aes_key_hash = hash_aes_key(aes_key)
    des_key_hash = hash_des_key(des_key)
    storage_key = generate_random_string(16) + ".txt"

    file_hashes = {}
    if file_bytes:
        file_hashes = calculate_multiple_hashes(file_bytes)
        print(f"📊 File hashes calculated for {name}:")
        for algo, hash_val in file_hashes.items():
            print(f"  {algo.upper()}: {hash_val}")
    enc_meta = json.dumps({
        "aes_key_hash": aes_key_hash,
        "des_key_hash": des_key_hash,
        "original_file": doc,
        "file_hashes": file_hashes
    })

    ok = add_image(owner_id, name, storage_key, enc_meta)
    if not ok:
        print(f" Failed to add image for {name}")
        return None

    return aes_key, des_key, storage_key
