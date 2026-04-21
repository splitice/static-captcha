# static-captcha

A minimal, stateless CAPTCHA system made of three parts:

1. **`generate_captcha.py`** — Python script that creates a colour CAPTCHA image
   (similar to [color-captcha](https://github.com/stefs304/color-captcha)),
   embeds it as a `data:` URL in a self-contained HTML file, and stores the
   AES-256-GCM-encrypted answer in a hidden form field.
2. **`server.js`** — Node.js HTTP server that serves the HTML page and validates
   POST submissions at `/verify` by decrypting the token with the same secret
   key — no database or session state required.
3. **`.github/workflows/test.yml`** — CI workflow that generates a captcha,
   starts the server, and runs an integration test suite covering correct
   answers, wrong answers, missing tokens, and tampered tokens.

![Sample captcha image](https://github.com/user-attachments/assets/86c3675d-c09e-442e-838a-98dcb9d396e6)

---

## Quick start

### 1 — Install dependencies

```bash
pip install -r requirements.txt          # Pillow, cryptography
```

### 2 — Generate a captcha

```bash
# Generate a random 64-hex-char key once and keep it secret
export SECRET_KEY=$(python3 -c "import os; print(os.urandom(32).hex())")

# Writes captcha.html and prints the plaintext answer to stdout
python3 generate_captcha.py --output captcha.html
```

The generated HTML is self-contained (the PNG is Base64-encoded inline) and
can be embedded directly in an `<iframe>`.

### 3 — Start the verification server

```bash
SECRET_KEY=$SECRET_KEY node server.js
# → Captcha verification server running on http://127.0.0.1:8080
```

Open `http://127.0.0.1:8080/` in a browser to see the captcha form.
Submit the form to `POST /verify`; the server responds with JSON:

```json
{ "success": true,  "message": "CAPTCHA verified successfully" }
{ "success": false, "message": "Invalid CAPTCHA answer" }
```

### 4 — Run the integration tests

```bash
CAPTCHA_TEXT=<answer> \
CAPTCHA_HTML=captcha.html \
SERVER_URL=http://127.0.0.1:8080 \
  python3 test_captcha.py
```

---

## How it works

```
generate_captcha.py
  │
  ├─ draws coloured characters on a light background (+ noise)
  ├─ AES-256-GCM encrypts the answer with SECRET_KEY
  └─ writes captcha.html
        ├─ <img src="data:image/png;base64,…">
        └─ <input type="hidden" name="token" value="<encrypted>">

User submits the form → POST /verify (answer + token)

server.js
  ├─ decrypts token with SECRET_KEY  → expected answer
  ├─ compares (case-insensitive) with submitted answer
  └─ returns 200 {"success":true} or 400 {"success":false}
```

The secret key never leaves the server — only the encrypted token travels with
the HTML, so the system works without any server-side session storage.

---

## Environment variables

| Variable     | Required | Description |
|--------------|----------|-------------|
| `SECRET_KEY` | yes      | 64-character hex string (32 bytes). Must be identical for the generator and the server. |
| `PORT`       | no       | TCP port for the Node.js server (default: `8080`). |
