from flask import Flask, request, redirect, url_for, render_template_string, send_file, flash, Response
from modules.crypto import encrypt_bytes, decrypt_bytes, verify_des_key
from modules.s3_helper import upload_encrypted_blob, download_object
from modules.indexing import indexing
from modules import db
import base64, io, os, json, uuid, hashlib, hmac, re
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import check_password_hash

app = Flask(__name__)
app.secret_key = os.urandom(24)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

class User(UserMixin):
    def __init__(self, id, username):
        self.id = id
        self.username = username

@login_manager.user_loader
def load_user(user_id):
    conn = __import__('sqlite3').connect(db.DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT id, username FROM users WHERE id = ?", (int(user_id),))
    row = cur.fetchone()
    conn.close()
    if row:
        return User(row[0], row[1])
    return None

def sanitize_name_for_s3(name: str) -> str:
    """Sanitize name for use in S3 key paths. Replaces special characters with underscores."""
    sanitized = re.sub(r'[^a-zA-Z0-9_-]', '_', name)
    sanitized = re.sub(r'_+', '_', sanitized)
    sanitized = sanitized.strip('_')
    if not sanitized:
        sanitized = 'unnamed'
    return sanitized

def verify_aes_key(stored_hash: str, provided_key: str) -> bool:
    if not stored_hash or not provided_key:
        return False

    provided_key = provided_key.strip()

    if stored_hash.startswith(("scrypt:", "pbkdf2:")):
        try:
            return check_password_hash(stored_hash, provided_key)
        except Exception:
            return False

    if len(stored_hash) == 64 and all(c in "0123456789abcdef" for c in stored_hash.lower()):
        calc = hashlib.sha256(provided_key.encode("utf-8")).hexdigest()
        return hmac.compare_digest(stored_hash.lower(), calc.lower())

    try:
        b64 = base64.b64encode(provided_key.encode("utf-8")).decode("ascii")
        if hmac.compare_digest(stored_hash, b64):
            return True
    except Exception:
        pass

    return hmac.compare_digest(stored_hash, provided_key)

INDEX_HTML = '''<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Cloud Based Image Management</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://unpkg.com/lucide@latest"></script>
</head>
<body class="bg-gradient-to-br from-blue-50 via-gray-100 to-purple-50 min-h-screen flex items-center justify-center font-sans">
  <div class="w-full max-w-3xl bg-white rounded-2xl shadow-2xl p-10 space-y-10 relative">
    
    <!-- Decorative background accent -->
    <div class="absolute -top-10 -left-10 w-40 h-40 bg-blue-200 rounded-full mix-blend-multiply filter blur-3xl opacity-30 animate-pulse"></div>
    <div class="absolute -bottom-10 -right-10 w-40 h-40 bg-purple-200 rounded-full mix-blend-multiply filter blur-3xl opacity-30 animate-pulse"></div>
    
    <!-- Header -->
    <div class="text-center space-y-2">
      <h1 class="text-4xl font-extrabold bg-gradient-to-r from-blue-600 to-purple-600 bg-clip-text text-transparent">
        Cloud Based Image Management
      </h1>
      <p class="text-gray-600 text-lg">
        Welcome, <span class="font-semibold text-blue-700">{{ current_user.username if current_user.is_authenticated else 'Guest' }}</span>
      </p>
    </div>

    <!-- If user not logged in -->
    {% if not current_user.is_authenticated %}
      <div class="flex flex-col items-center space-y-4">
        <a href="/login" class="flex items-center justify-center gap-2 w-full bg-blue-600 text-white py-3 rounded-lg hover:scale-105 hover:bg-blue-700 transition transform shadow">
          <i data-lucide="log-in" class="w-5 h-5"></i> Login
        </a>
        <span class="text-gray-500">or</span>
        <a href="/register" class="flex items-center justify-center gap-2 w-full bg-green-600 text-white py-3 rounded-lg hover:scale-105 hover:bg-green-700 transition transform shadow">
          <i data-lucide="user-plus" class="w-5 h-5"></i> Register
        </a>
      </div>

    {% else %}
      <!-- Logout Button -->
      <div class="flex justify-end">
        <a href="/logout" class="flex items-center gap-1 text-sm font-medium text-red-500 hover:text-red-700 transition">
          <i data-lucide="log-out" class="w-4 h-4"></i> Logout
        </a>
      </div>

      <!-- Upload Form -->
      <div class="space-y-6">
        <h2 class="text-2xl font-semibold flex items-center gap-2 text-blue-700">
          <i data-lucide="upload" class="w-6 h-6"></i> Upload Image
        </h2>
        <form method="post" enctype="multipart/form-data" action="/upload" class="space-y-5 bg-blue-50 p-6 rounded-xl shadow-inner">
          <div>
            <label class="block text-gray-700 font-medium">Image</label>
            <input type="file" name="file" required
              class="mt-2 block w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500 focus:outline-none">
          </div>
          <div>
            <label class="block text-gray-700 font-medium">Name (to map)</label>
            <input type="text" name="name" required
              class="mt-2 block w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500 focus:outline-none">
          </div>
          <div>
            <label class="block text-gray-700 font-medium">S3 Bucket</label>
            <input type="text" name="bucket" value="proj1-images-bucket" required
              class="mt-2 block w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500 focus:outline-none">
          </div>
          <button type="submit"
            class="flex items-center justify-center gap-2 w-full bg-blue-600 text-white py-3 rounded-lg font-semibold hover:scale-105 hover:bg-blue-700 transition transform shadow">
            <i data-lucide="cloud-upload" class="w-5 h-5"></i> Upload
          </button>
        </form>
      </div>

      <!-- Divider -->
      <div class="flex items-center space-x-2 my-8">
        <hr class="flex-grow border-gray-300">
        <span class="text-gray-500 text-sm font-medium">OR</span>
        <hr class="flex-grow border-gray-300">
      </div>

      <!-- Retrieve & Decrypt Form -->
      <div class="space-y-6">
        <h2 class="text-2xl font-semibold flex items-center gap-2 text-green-700">
          <i data-lucide="shield" class="w-6 h-6"></i> Retrieve & Decrypt
        </h2>
        <form method="post" action="/retrieve" class="space-y-5 bg-green-50 p-6 rounded-xl shadow-inner">
          <div>
            <label class="block text-gray-700 font-medium">Name (mapped)</label>
            <input type="text" name="name" required
              class="mt-2 block w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-green-500 focus:outline-none">
          </div>
          <div>
            <label class="block text-gray-700 font-medium">AES Key (from .txt file)</label>
            <input type="text" name="enc_key" placeholder="Paste your AES key here" required
              class="mt-2 block w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-green-500 focus:outline-none">
          </div>
          <div>
            <label class="block text-gray-700 font-medium">DES Key (from .txt file)</label>
            <input type="text" name="des_key" placeholder="Paste your DES key here" required
              class="mt-2 block w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-green-500 focus:outline-none">
          </div>
          <div>
            <label class="block text-gray-700 font-medium">Storage Key (from .txt file)</label>
            <input type="text" name="storage_key" placeholder="Paste your storage key here" required
              class="mt-2 block w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-green-500 focus:outline-none">
          </div>
          <div>
            <label class="block text-gray-700 font-medium">S3 Bucket</label>
            <input type="text" name="bucket" value="proj1-images-bucket" required
              class="mt-2 block w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-green-500 focus:outline-none">
          </div>
          <button type="submit"
            class="flex items-center justify-center gap-2 w-full bg-green-600 text-white py-3 rounded-lg font-semibold hover:scale-105 hover:bg-green-700 transition transform shadow">
            <i data-lucide="download" class="w-5 h-5"></i> Retrieve
          </button>
        </form>
      </div>
    {% endif %}

    <!-- Message Section -->
    <div class="mt-8 text-center text-sm text-gray-600">
      {{ message|safe }}
    </div>
  </div>

  <!-- Initialize icons -->
  <script>
    lucide.createIcons();
  </script>
</body>
</html>
'''

REGISTER_HTML = '''
<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <script src="https://cdn.tailwindcss.com"></script>
  <title>Register</title>
</head>
<body class="min-h-screen flex items-center justify-center bg-gray-100">
  <div class="w-full max-w-sm bg-white p-8 rounded-2xl shadow-lg">
    <h2 class="text-2xl font-bold text-center text-gray-800 mb-6">Create Account</h2>
    <form method="post" action="/register" class="space-y-4">
      
      <div>
        <label class="block text-gray-700 font-medium mb-1">Username</label>
        <input type="text" name="username" required
               class="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-green-500 focus:border-green-500 outline-none">
      </div>

      <div>
        <label class="block text-gray-700 font-medium mb-1">Password</label>
        <input type="password" name="password" required
               class="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-green-500 focus:border-green-500 outline-none">
      </div>

      <button type="submit"
              class="w-full bg-green-600 text-white py-2 rounded-lg font-semibold hover:bg-green-700 transition duration-200">
        Register
      </button>
    </form>
  </div>
</body>
</html>
'''

LOGIN_HTML = '''
<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <script src="https://cdn.tailwindcss.com"></script>
  <title>Login</title>
</head>
<body class="min-h-screen flex items-center justify-center bg-gray-100">
  <div class="w-full max-w-sm bg-white p-8 rounded-2xl shadow-lg">
    <h2 class="text-2xl font-bold text-center text-gray-800 mb-6">Login</h2>
    <form method="post" action="/login" class="space-y-4">
      
      <div>
        <label class="block text-gray-700 font-medium mb-1">Username</label>
        <input type="text" name="username" required
               class="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none">
      </div>

      <div>
        <label class="block text-gray-700 font-medium mb-1">Password</label>
        <input type="password" name="password" required
               class="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none">
      </div>

      <button type="submit"
              class="w-full bg-blue-600 text-white py-2 rounded-lg font-semibold hover:bg-blue-700 transition duration-200">
        Login
      </button>
    </form>
  </div>
</body>
</html>
'''

@app.route('/')
def index():
    return render_template_string(INDEX_HTML, message="", current_user=current_user)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username'); password = request.form.get('password')
        ok = db.create_user(username, password)
        if ok:
            flash('Registered! Please login.')
            return redirect(url_for('login'))
        else:
            flash('Registration failed (user may already exist).')
    return render_template_string(REGISTER_HTML)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username'); password = request.form.get('password')
        user_id = db.verify_user(username, password)
        if user_id:
            user = User(user_id, username)
            login_user(user)
            return redirect(url_for('index'))
        else:
            flash('Invalid credentials')
    return render_template_string(LOGIN_HTML)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))

@app.route('/upload', methods=['POST'])
@login_required
def upload():
    file = request.files.get('file')
    name = request.form.get('name')
    bucket = request.form.get('bucket')
    if not file or not name or not bucket:
        flash('Missing parameters')
        return redirect(url_for('index'))

    raw = file.read()
    temp_path = f"/tmp/{uuid.uuid4()}.jpg"
    with open(temp_path, "wb") as f:
        f.write(raw)

    result = indexing(current_user.id, name, doc=temp_path, file_bytes=raw)
    if not result:
        flash('Failed to store face')
        return redirect(url_for('index'))

    aes_key, des_key, storage_key = result

    enc = encrypt_bytes(raw, aes_key, des_key)
    body = json.dumps(enc).encode('utf-8')
    sanitized_name = sanitize_name_for_s3(name)
    s3_key = f"images/{current_user.id}/{sanitized_name}/{storage_key}"
    upload_encrypted_blob(bucket, s3_key, {'encrypted': 'true'}, body)

    content = f"""Your Storage Key (required for retrieval):
{storage_key}

Your AES encryption key (keep this safe!):
{aes_key}

Your DES encryption key (keep this safe!):
{des_key}
"""
    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": f"attachment; filename={name}_credentials.txt"}
    )

@app.route('/retrieve', methods=['POST'])
@login_required
def retrieve():
    name = request.form.get('name')
    enc_key = (request.form.get('enc_key') or "").strip()
    des_key = (request.form.get('des_key') or "").strip()
    storage_key_input = (request.form.get('storage_key') or "").strip()
    bucket = request.form.get('bucket')

    mapping = db.get_image_by_storage_and_key(current_user.id, storage_key_input, enc_key)
    if not mapping:
        return render_template_string(
            INDEX_HTML,
            message="<p style='color:red'>No mapping found for that name.</p>",
            current_user=current_user
        )

    storage_key_db = mapping['storage_key']
    enc_meta = mapping['enc_meta']
    stored_aes_hash = enc_meta["aes_key_hash"]
    stored_des_hash = enc_meta.get("des_key_hash")

    if storage_key_input != storage_key_db:
        return render_template_string(
            INDEX_HTML,
            message="<p style='color:red'>Invalid Storage Key.</p>",
            current_user=current_user
        )

    if not verify_aes_key(stored_aes_hash, enc_key):
        return render_template_string(
            INDEX_HTML,
            message="<p style='color:red'>Invalid AES key.</p>",
            current_user=current_user
        )

    if stored_des_hash and not verify_des_key(stored_des_hash, des_key):
        return render_template_string(
            INDEX_HTML,
            message="<p style='color:red'>Invalid DES key.</p>",
            current_user=current_user
        )

    sanitized_name = sanitize_name_for_s3(name)
    s3_key = f"images/{current_user.id}/{sanitized_name}/{storage_key_db}"
    result = download_object(bucket, s3_key)
    if result is None:
        return render_template_string(
            INDEX_HTML,
            message="<p style='color:red'>Download failed.</p>",
            current_user=current_user
        )

    try:
        enc_json = result['body'].decode('utf-8')
        enc = json.loads(enc_json)
        plaintext = decrypt_bytes(enc, enc_key, des_key)
    except Exception as e:
        return render_template_string(
            INDEX_HTML,
            message=f"<p style='color:red'>Decryption failed: {e}</p>",
            current_user=current_user
        )

    return send_file(
        io.BytesIO(plaintext),
        mimetype='image/jpeg',
        download_name=f'{name}-decrypted.jpg'
    )

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
