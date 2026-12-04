import os
import json
import shutil
from pathlib import Path
from datetime import datetime

from flask import Flask, request, jsonify, send_from_directory, render_template
from werkzeug.utils import secure_filename

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature

import base64
import hashlib

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
KEYS_DIR = BASE_DIR / "keys"
SIG_DIR = BASE_DIR / "signature"
UPLOAD_DIR = BASE_DIR / "uploads"

for d in [DATA_DIR, KEYS_DIR, SIG_DIR, UPLOAD_DIR]:
    d.mkdir(exist_ok=True)


# ─── utils ───────────────────────────────────────────────
def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()

def b64d(s: str) -> bytes:
    return base64.b64decode(s)

def now_ts():
    return datetime.now().isoformat()


# ─── KEY GEN ─────────────────────────────────────────────
@app.route('/api/keygen', methods=['POST'])
def keygen():
    try:
        data = request.json or {}
        bits = int(data.get('bits', 2048))
        name = secure_filename(data.get('name', 'keypair'))

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=bits,
            backend=default_backend()
        )
        public_key = private_key.public_key()

        priv_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()
        )
        pub_pem = public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )

        priv_path = KEYS_DIR / f"{name}_private.pem"
        pub_path = KEYS_DIR / f"{name}_public.pem"
        priv_path.write_bytes(priv_pem)
        pub_path.write_bytes(pub_pem)

        return jsonify({
            'ok': True,
            'private_key': priv_pem.decode(),
            'public_key': pub_pem.decode(),
            'private_file': priv_path.name,
            'public_file': pub_path.name,
            'bits': bits
        })
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 400


# ─── LIST KEYS ───────────────────────────────────────────
@app.route('/api/keys', methods=['GET'])
def list_keys():
    private_keys = [f.name for f in KEYS_DIR.glob('*_private.pem')]
    public_keys  = [f.name for f in KEYS_DIR.glob('*_public.pem')]
    return jsonify({'private': private_keys, 'public': public_keys})


# ─── LIST FILES ──────────────────────────────────────────
@app.route('/api/files', methods=['GET'])
def list_files():
    files = []
    for f in DATA_DIR.iterdir():
        if f.is_file():
            sig_file = SIG_DIR / f"{f.stem}.sig"
            files.append({
                'name': f.name,
                'size': f.stat().st_size,
                'signed': sig_file.exists(),
                'modified': datetime.fromtimestamp(f.stat().st_mtime).isoformat()
            })
    files.sort(key=lambda x: x['modified'], reverse=True)
    return jsonify({'files': files})


# ─── UPLOAD FILE ─────────────────────────────────────────
@app.route('/api/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files:
        return jsonify({'ok': False, 'error': 'No file'}), 400
    f = request.files['file']
    fname = secure_filename(f.filename)
    dest = DATA_DIR / fname
    f.save(dest)
    return jsonify({'ok': True, 'filename': fname, 'size': dest.stat().st_size})


# ─── SIGN ────────────────────────────────────────────────
@app.route('/api/sign', methods=['POST'])
def sign():
    try:
        data = request.json or {}
        filename = data.get('filename')
        key_name = data.get('key_name')
        signer_name = data.get('signer_name', 'Signer')

        if not filename or not key_name:
            return jsonify({'ok': False, 'error': 'Missing filename or key_name'}), 400

        file_path = DATA_DIR / secure_filename(filename)
        key_path  = KEYS_DIR / secure_filename(key_name)

        if not file_path.exists():
            return jsonify({'ok': False, 'error': f'File not found: {filename}'}), 404
        if not key_path.exists():
            return jsonify({'ok': False, 'error': f'Key not found: {key_name}'}), 404

        raw = file_path.read_bytes()
        file_hash = sha256(raw)

        private_key = serialization.load_pem_private_key(
            key_path.read_bytes(), password=None, backend=default_backend()
        )

        signature = private_key.sign(
            raw,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        sig_b64 = b64e(signature)

        pub_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()

        meta = {
            'file': filename,
            'signer': signer_name,
            'time': now_ts(),
            'hash': file_hash,
            'signature': sig_b64,
            'public_key': pub_pem
        }

        sig_file = SIG_DIR / f"{file_path.stem}.sig"
        sig_file.write_text(json.dumps(meta, indent=2), encoding='utf-8')

        return jsonify({'ok': True, 'meta': meta, 'sig_file': sig_file.name})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 400


# ─── VERIFY ──────────────────────────────────────────────
@app.route('/api/verify', methods=['POST'])
def verify():
    try:
        data = request.json or {}
        filename = data.get('filename')
        pubkey_name = data.get('pubkey_name')  # optional override

        if not filename:
            return jsonify({'ok': False, 'error': 'Missing filename'}), 400

        file_path = DATA_DIR / secure_filename(filename)
        sig_file  = SIG_DIR / f"{file_path.stem}.sig"

        if not file_path.exists():
            return jsonify({'ok': False, 'error': f'File not found: {filename}'}), 404
        if not sig_file.exists():
            return jsonify({'ok': False, 'error': 'No signature file found'}), 404

        raw = file_path.read_bytes()
        current_hash = sha256(raw)

        meta = json.loads(sig_file.read_text(encoding='utf-8'))

        if pubkey_name:
            pub_path = KEYS_DIR / secure_filename(pubkey_name)
            public_key = serialization.load_pem_public_key(pub_path.read_bytes())
            key_source = 'override'
        else:
            public_key = serialization.load_pem_public_key(meta['public_key'].encode())
            key_source = 'embedded'

        hash_match = current_hash == meta['hash']

        try:
            public_key.verify(
                b64d(meta['signature']),
                raw,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
            sig_valid = True
        except InvalidSignature:
            sig_valid = False

        return jsonify({
            'ok': True,
            'valid': sig_valid and hash_match,
            'sig_valid': sig_valid,
            'hash_match': hash_match,
            'current_hash': current_hash,
            'stored_hash': meta['hash'],
            'signer': meta['signer'],
            'time': meta['time'],
            'key_source': key_source
        })
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 400


# ─── DOWNLOAD ────────────────────────────────────────────
@app.route('/api/download/key/<fname>')
def download_key(fname):
    return send_from_directory(KEYS_DIR, secure_filename(fname), as_attachment=True)

@app.route('/api/download/sig/<fname>')
def download_sig(fname):
    return send_from_directory(SIG_DIR, secure_filename(fname), as_attachment=True)

@app.route('/api/sig/<fname>')
def get_sig(fname):
    sig_path = SIG_DIR / f"{Path(secure_filename(fname)).stem}.sig"
    if sig_path.exists():
        return jsonify(json.loads(sig_path.read_text(encoding='utf-8')))
    return jsonify({'error': 'not found'}), 404


# ─── SERVE FRONTEND ──────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)