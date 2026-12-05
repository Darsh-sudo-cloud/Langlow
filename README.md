<p align="center">
  <img src="assets/banner.svg" alt="LANglow banner" width="100%">
</p>

<h1 align="center">LANglow</h1>

<p align="center">
  <b>Send a file to any device on your local network, through a browser, with PIN encryption.</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <img src="https://img.shields.io/badge/open%20source-yes-brightgreen" alt="Open source">
  <img src="https://img.shields.io/badge/PRs-welcome-f472b6" alt="PRs welcome">
  <img src="https://img.shields.io/badge/built%20with-Python%20%2B%20JavaScript-22d3ee" alt="Built with Python and JavaScript">
  <img src="https://img.shields.io/badge/python-3.10%2B-a855f7" alt="Python 3.10+">
</p>

<p align="center">
  <a href="https://github.com/YOUR-USERNAME/langlow/issues">Report a bug</a> ·
  <a href="https://github.com/YOUR-USERNAME/langlow/issues">Request a feature</a>
</p>

---

## Overview

LANglow is an open-source tool for sharing files over a local Wi-Fi network. The sender runs a small Python server, and each receiver opens a link in any browser, enters a PIN, and downloads the file. No app to install, no account, and no internet connection needed.

Every file is split into 1 MB chunks and encrypted with AES-256-GCM. The encryption key is derived from the PIN with PBKDF2-SHA256, so a receiver can only decrypt the file with the correct PIN.

LANglow is built for learning and for quick, private transfers at home, in a campus lab, or in an office. It is not a replacement for production file-sharing services.

## Features

- **Browser-based receiving:** Any phone, tablet, or laptop on the same network can download with no install
- **PIN-based encryption:** PBKDF2-SHA256 key derivation and AES-256-GCM, with per-chunk authentication that rejects tampered data
- **Brute-force protection:** Five wrong PINs lock that device out for 60 seconds
- **Multiple receivers:** Serve several devices at once, with live connection messages in the sender's terminal
- **Folder sharing:** Send a whole folder, which is zipped automatically
- **Auto-stop:** The server shuts down after the chosen number of receivers finish
- **Live progress:** Percentage and transfer speed shown while downloading
- **Resume within a session:** A failed download continues from the missing chunks
- **Animated interface:** Dark, glowing design with a confetti burst on completion, and motion turned off for users who prefer reduced motion

## Quick start

Requires Python 3.10 or newer.

```bash
git clone https://github.com/YOUR-USERNAME/langlow.git
cd langlow
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Share a single file:

```bash
python server.py path/to/file.pdf 482913
```

Share a folder, and wait for three receivers before the server stops:

```bash
python server.py path/to/folder 482913 --receivers 3
```

Then open the `https://` address printed in the terminal on another device on the same Wi-Fi. Accept the self-signed certificate warning once, enter the PIN, and click Download.

Use a PIN of at least 6 characters. A longer passphrase is safer.

## How it works

1. The server reads the file, splits it into 1 MB chunks, and encrypts each chunk with a key derived from the PIN and a random salt.
2. The browser sends the PIN to `/unlock`. The server checks it and returns a session token.
3. The browser derives the same key, then downloads and decrypts chunks one at a time, using the token for each request.
4. A wrong PIN or altered data fails decryption, so the browser never saves bad output.

## Limitations

- **HTTPS is required.** Browsers only allow decryption on secure pages, so the server uses a self-signed certificate. Browsers show a one-time warning.
- **Memory use.** Encrypted chunks are held in RAM on the sender, so very large files or many receivers use more memory.
- **Local network only.** The server is not designed for internet exposure.
- **Resume works within one page session.** Reloading the page starts the download again.
- **Not security-audited.** This is a learning project and should not be used for sensitive production data.
- **Weak PINs are still weak.** Offline guessing is slowed by PBKDF2, but short PINs can still be cracked. Use a long passphrase.

## Folder structure

```
langlow/
├── assets/
│   └── banner.svg          # README banner
├── static/
│   ├── index.html          # receiver page
│   ├── receiver.js         # decryption, resume, and progress logic
│   └── style.css           # styling and animations
├── server.py               # Flask backend (sender side)
├── requirements.txt        # Python dependencies
├── test.txt                # sample file for testing
├── .gitignore
├── LICENSE
└── README.md
```

## Ideas for contributors

- **Copy link button** to share the receiver address with others on the network
- **QR code pairing** so phones can connect by scanning the terminal
- **Transfer history** saved to a CSV file with name, size, time, and status
- **Resume after page reload** using IndexedDB
- **Sender-side progress bar** showing which chunks have been requested
- **Dark and light theme toggle** saved in `localStorage`
- **Expiring links** that shut the server down after a set time

Pick an idea, open an issue to say you're working on it, and send a pull request.

## Contributing

Contributions are welcome. Fork the repository, create a branch, make your change, and open a pull request. Keep changes small and describe what they do.

## License

This project is open source under the [MIT License](LICENSE). You're free to use, copy, modify, and share it, including for commercial projects, as long as the license notice stays with the code.

## Credits

Made by Darsh Vora.