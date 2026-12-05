import hashlib
import hmac
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, Response, abort, jsonify, request

CHUNK_SIZE = 1024 * 1024        # 1 MB per chunk
PBKDF2_ITERATIONS = 600_000     # slows down offline guessing
PORT = 8000
MAX_ATTEMPTS = 5                # wrong PINs allowed before a lockout
LOCKOUT_SECONDS = 60
SHUTDOWN_DELAY = 3              # seconds to wait after the last receiver finishes
MAX_RECEIVERS = 1               # server stops after this many receivers finish

app = Flask(__name__, static_folder="static")

PIN = ""
shared = None
sessions = {}                   # token -> IP of the receiver
finished = set()                # tokens of receivers that saved the file
failed = {}                     # client IP -> (wrong guesses, locked_until)
state_lock = threading.Lock()


def derive_key(pin: str, salt: bytes) -> bytes:
    """Turn the PIN into a 256-bit AES key."""
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, PBKDF2_ITERATIONS, dklen=32)


def nonce_for(index: int) -> bytes:
    """Unique 96-bit nonce per chunk: 4 zero bytes followed by the 8-byte chunk index."""
    return b"\x00" * 4 + index.to_bytes(8, "big")


def open_source(path: Path):
    """Return a readable stream and a download name. A folder is zipped first."""
    if path.is_dir():
        tmp = tempfile.TemporaryFile()
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            for p in sorted(path.rglob("*")):
                if p.is_file():
                    z.write(p, p.relative_to(path.parent))
        tmp.seek(0)
        return tmp, f"{path.name}.zip"
    return path.open("rb"), path.name


class SharedFile:
    def __init__(self, stream, name: str, pin: str):
        self.name = name
        self.size = 0
        self.salt = secrets.token_bytes(16)   # new salt every run
        aead = AESGCM(derive_key(pin, self.salt))

        self.chunks: list[bytes] = []
        with stream as f:
            index = 0
            while data := f.read(CHUNK_SIZE):
                self.size += len(data)
                self.chunks.append(aead.encrypt(nonce_for(index), data, None))
                index += 1


def current_token():
    """Return the session token if it belongs to a correct PIN, otherwise stop the request."""
    token = request.headers.get("X-Session")
    if token not in sessions:
        abort(401)
    return token


def status_line() -> str:
    return f"Receivers finished: {len(finished)} of {MAX_RECEIVERS}. Connected now: {len(sessions) - len(finished)}"


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/info")
def info():
    """Public file details, shown before the PIN is entered. Contains no key material."""
    return jsonify({"name": shared.name, "size": shared.size})


@app.post("/unlock")
def unlock():
    ip = request.remote_addr
    now = time.time()

    with state_lock:
        count, locked_until = failed.get(ip, (0, 0))
    if now < locked_until:
        wait = int(locked_until - now) + 1
        return jsonify({"error": f"Too many wrong PINs. Try again in {wait} seconds."}), 429

    pin = (request.get_json(silent=True) or {}).get("pin", "")
    if not hmac.compare_digest(pin.encode(), PIN.encode()):
        count += 1
        with state_lock:
            if count >= MAX_ATTEMPTS:
                failed[ip] = (0, now + LOCKOUT_SECONDS)
                return jsonify({"error": f"Too many wrong PINs. Locked for {LOCKOUT_SECONDS} seconds."}), 429
            failed[ip] = (count, 0)
        return jsonify({"error": f"Wrong PIN. {MAX_ATTEMPTS - count} attempts left."}), 401

    token = secrets.token_urlsafe(24)
    with state_lock:
        failed.pop(ip, None)
        sessions[token] = ip
    print(f"Receiver connected from {ip}. {status_line()}", flush=True)

    return jsonify({
        "token": token,
        "count": len(shared.chunks),
        "chunk_size": CHUNK_SIZE,
        "salt": shared.salt.hex(),
        "iterations": PBKDF2_ITERATIONS,
    })


@app.get("/chunk/<int:index>")
def chunk(index: int):
    current_token()
    if not 0 <= index < len(shared.chunks):
        abort(404)
    return Response(shared.chunks[index], mimetype="application/octet-stream")


@app.post("/done")
def done():
    """Called by a receiver after it saves the file. Stops the server once enough receivers finish."""
    token = current_token()
    with state_lock:
        if token not in finished:
            finished.add(token)
            print(f"Receiver from {sessions[token]} finished. {status_line()}", flush=True)
        should_stop = len(finished) >= MAX_RECEIVERS

    if should_stop:
        print("All requested receivers are done. Shutting down the server.", flush=True)
        threading.Timer(SHUTDOWN_DELAY, lambda: os._exit(0)).start()
    return jsonify({"ok": True})


def lan_ip() -> str:
    """Find this machine's LAN address. Opening a UDP socket sends no data."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "localhost"


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--receivers" in args:
        i = args.index("--receivers")
        try:
            MAX_RECEIVERS = int(args[i + 1])
        except (IndexError, ValueError):
            sys.exit("Use --receivers followed by a number, such as --receivers 3")
        del args[i:i + 2]

    if len(args) != 2:
        sys.exit("Usage: python server.py <file-or-folder> <pin> [--receivers N]")

    target, PIN = args
    path = Path(target)

    if len(PIN) < 6:
        sys.exit("Use a PIN of at least 6 characters.")
    if not path.exists():
        sys.exit(f"Not found: {target}")

    stream, name = open_source(path)
    shared = SharedFile(stream, name, PIN)
    print(f"Sharing {shared.name} ({shared.size} bytes) in {len(shared.chunks)} chunks")
    print(f"Waiting for {MAX_RECEIVERS} receiver(s). Press Ctrl+C to stop early.")
    print(f"On another device, open: https://{lan_ip()}:{PORT}")
    print("Your browser will warn about the self-signed certificate. Choose Advanced, then continue.")
    print(f"After {MAX_ATTEMPTS} wrong PINs, that device is locked out for {LOCKOUT_SECONDS} seconds.")

    app.run(host="0.0.0.0", port=PORT, ssl_context="adhoc", threaded=True)