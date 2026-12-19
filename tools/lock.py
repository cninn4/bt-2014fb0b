#!/usr/bin/env python3
"""Lock Barra Time behind a passcode.

Usage: python3 tools/lock.py APP_HTML KEY_JSON OUT_HTML

APP_HTML  the plain app (kept privately, never committed)
KEY_JSON  {"passcode": "...", "salt": "<hex>"}  (kept privately, never committed)
OUT_HTML  the locked page to publish as index.html

The app is gzipped and encrypted with AES-256-GCM, using a key made from the
passcode with PBKDF2-SHA256 (600,000 rounds). The page asks for the passcode,
decrypts in the browser, and remembers the key on that device so it opens
straight away next time, offline too. The salt stays the same between builds
so a remembered key keeps working after app updates; change the passcode (or
the salt) to make every device ask again.
"""
import base64, gzip, hashlib, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 600_000
app, keyf, out = sys.argv[1:4]
cfg = json.load(open(keyf))
salt = bytes.fromhex(cfg['salt'])
key = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(cfg['passcode'].encode())
iv = os.urandom(12)
raw = open(app, 'rb').read()
ver = hashlib.sha1(raw).hexdigest()[:12]
plain = gzip.compress(raw, 9, mtime=0)
ct = AESGCM(key).encrypt(iv, plain, None)
b64 = lambda b: base64.b64encode(b).decode()
page = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lock.html')).read()
page = (page.replace('%VER%', ver).replace('%SALT%', b64(salt)).replace('%IV%', b64(iv))
            .replace('%ITER%', str(ITER)).replace('%DATA%', b64(ct)))
open(out, 'w').write(page)
print('locked', len(plain), 'gz bytes ->', out, len(page), 'bytes')
