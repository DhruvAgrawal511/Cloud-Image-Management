import sqlite3
import os
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash

load_dotenv()

DB_PATH = os.environ.get('DB_PATH')

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
    )
    ''')
    cur.execute('''
    CREATE TABLE IF NOT EXISTS images (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER,
        name TEXT,
        storage_key TEXT UNIQUE,
        enc_meta TEXT,
        FOREIGN KEY(owner_id) REFERENCES users(id)
    )
    ''')
    conn.commit()
    conn.close()

def create_user(username, password):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)))
        conn.commit()
        return True
    except Exception as e:
        print('create_user error', e)
        return False
    finally:
        conn.close()

def verify_user(username, password):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    user_id, password_hash = row
    if check_password_hash(password_hash, password):
        return user_id
    return None

def add_image(owner_id, name, storage_key, enc_meta):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO images (owner_id, name, storage_key, enc_meta) VALUES (?, ?, ?, ?)",
                    (owner_id, name, storage_key, enc_meta))
        conn.commit()
        return True
    except Exception as e:
        print('add_image error', e)
        return False
    finally:
        conn.close()

def get_image_by_storage_and_key(owner_id, storage_key, aes_key):
    """
    Retrieve image metadata by storage key and verify AES key.
    """
    import json
    from werkzeug.security import check_password_hash

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT enc_meta FROM images WHERE owner_id = ? AND storage_key = ?", 
                (owner_id, storage_key))
    row = cur.fetchone()
    conn.close()

    if not row:
        return None

    try:
        enc_meta = json.loads(row[0])
    except Exception as e:
        print("get_image_by_storage_and_key: invalid enc_meta", e)
        return None

    stored_hash = enc_meta.get("aes_key_hash")
    if not stored_hash:
        print("No AES key hash stored in metadata")
        return None

    if check_password_hash(stored_hash, aes_key):
        return {"storage_key": storage_key, "enc_meta": enc_meta}
    else:
        print("AES key verification failed")
        return None

if __name__ == "__main__":
    print(" Initializing database...")
    init_db()
    print(f" Database ready at {DB_PATH}")
