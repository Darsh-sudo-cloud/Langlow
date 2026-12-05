const $ = (id) => document.getElementById(id);

// Kept in memory only. Holds the session token, the key, and finished chunks.
let state = null;
let fileName = ""; // set by loadInfo(), used when saving

const hexToBytes = (hex) =>
  Uint8Array.from(hex.match(/.{2}/g), (b) => parseInt(b, 16));

// Human-readable sizes, such as "2.4 MB"
function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let n = bytes / 1024;
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(1)} ${units[i]}`;
}

// Same derivation as the server: PBKDF2-SHA256 → AES-256-GCM key
async function deriveKey(pin, saltHex, iterations) {
  const base = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: hexToBytes(saltHex), iterations, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
}

// Must match the server's nonce_for(): 4 zero bytes followed by the 8-byte index
function nonceFor(index) {
  const nonce = new Uint8Array(12);
  new DataView(nonce.buffer).setBigUint64(4, BigInt(index)); // big-endian by default
  return nonce;
}

// Show the file name and size before the PIN is entered
async function loadInfo() {
  try {
    const info = await (await fetch("/info")).json();
    fileName = info.name;
    $("info").textContent = `${info.name} · ${formatSize(info.size)}`;
  } catch {
    $("info").textContent = "Could not reach the sender.";
  }
}

async function unlock(pin) {
  setStatus("Checking PIN...");
  const res = await fetch("/unlock", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pin }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Server error (HTTP ${res.status}).`);

  const key = await deriveKey(pin, data.salt, data.iterations);
  state = {
    pin,
    token: data.token,
    key,
    meta: data,
    parts: new Array(data.count),
    name: fileName,
  };
}

async function fetchMissingChunks() {
  const { meta: m, key, parts, token } = state;
  const startedAt = performance.now();
  let bytesThisRun = 0;

  for (let i = 0; i < m.count; i++) {
    if (parts[i]) continue; // already downloaded and decrypted in this session

    setStatus(`Downloading chunk ${i + 1} of ${m.count}...`);
    const res = await fetch(`/chunk/${i}`, { headers: { "X-Session": token } });
    if (!res.ok) throw new Error(`Chunk ${i + 1} failed (HTTP ${res.status}).`);

    const encrypted = await res.arrayBuffer();
    try {
      parts[i] = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonceFor(i) },
        key,
        encrypted
      );
    } catch {
      state = null; // altered data, so start over on the next attempt
      throw new Error("Decryption failed: the data was corrupted.");
    }

    bytesThisRun += encrypted.byteLength;
    const doneCount = parts.filter(Boolean).length;
    const seconds = (performance.now() - startedAt) / 1000;
    updateProgress(doneCount / m.count, seconds > 0 ? bytesThisRun / seconds : 0);
  }
}

function saveFile() {
  const { parts, name } = state;
  const blob = new Blob(parts, { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function download() {
  const pin = $("pin").value;
  const button = $("download");
  button.disabled = true;

  try {
    if (!window.crypto || !crypto.subtle) {
      throw new Error("Open the https:// address shown by the sender.");
    }
    if (!state || state.pin !== pin) await unlock(pin);
    await fetchMissingChunks();
    saveFile();

    // Tell the sender the transfer is complete. The server may stop right after this.
    fetch("/done", { method: "POST", headers: { "X-Session": state.token } }).catch(() => {});
    setStatus("Done. The file has been saved.", "success");
  } catch (err) {
    const hint = state ? " Click Download to resume." : "";
    setStatus(`${err.message}${hint}`, "error");
  } finally {
    button.disabled = false;
  }
}

function updateProgress(fraction, bytesPerSec) {
  $("bar").style.width = `${fraction * 100}%`;
  $("percent").textContent = `${Math.round(fraction * 100)}%`;
  $("speed").textContent = bytesPerSec > 0 ? `${formatSize(bytesPerSec)}/s` : "";
}

// type is an optional CSS class: "error" or "success" changes the text color
function setStatus(text, type = "") {
  const el = $("status");
  el.textContent = text;
  el.className = type;
}

$("download").addEventListener("click", download);
$("pin").addEventListener("keydown", (e) => {
  if (e.key === "Enter") download();
});

loadInfo();