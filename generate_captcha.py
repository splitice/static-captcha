#!/usr/bin/env python3
"""
Static Captcha Generator

Generates an accessible, colored captcha image (similar to color-captcha) and
packages it into a minimal HTML file suitable for embedding in an <iframe>.
The captcha answer is AES-256-GCM encrypted and stored in a hidden form field
so the server can validate it without maintaining session state.

Usage:
    SECRET_KEY=<64-char hex> python3 generate_captcha.py \\
        [--output captcha.html] [--text ABCDE] \\
        [--bucket-id <id>] [--ttl <seconds>] [--stdout]

The SECRET_KEY must be a 64-character hex string (32 bytes / 256 bits).
If not provided, a random key is generated and printed to stderr.

Options:
  --bucket-id   Per-client identifier embedded in the token (e.g. SHA-256 of
                the client IP). The server re-computes it independently and
                checks the token's value matches — preventing cross-client
                replay attacks. Default: empty string.
  --ttl         Token lifetime in seconds (default: 600). The server rejects
                tokens whose expiry timestamp has passed.
  --stdout      Write HTML to stdout instead of a file.  The captcha text is
                NOT printed; the server does not need it (it is in the token).

Without --stdout, the captcha text is printed to stdout so callers can capture
it for testing.
"""

import argparse
import base64
import io
import json
import os
import random
import sys
import time

from PIL import Image, ImageDraw, ImageFont
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Characters that are visually unambiguous:
# excludes O (similar to 0), I/l (similar to 1), S (similar to 5)
CAPTCHA_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

# Dark, high-contrast colours for individual characters
CHAR_COLORS = [
    (180, 20,  20),   # dark red
    (20,  20,  180),  # dark blue
    (20,  140, 20),   # dark green
    (140, 20,  140),  # dark violet
    (180, 100, 0),    # dark orange
    (0,   120, 140),  # dark teal
    (140, 60,  0),    # dark brown
    (0,   100, 60),   # dark emerald
]

# Light background colours for accessibility
BG_COLORS = [
    (255, 255, 255),
    (240, 248, 255),
    (255, 250, 240),
    (240, 255, 240),
    (255, 240, 245),
]

IMG_WIDTH  = 220
IMG_HEIGHT = 70
FONT_SIZE  = 40


# ---------------------------------------------------------------------------
# Image generation
# ---------------------------------------------------------------------------

def generate_captcha_text(length: int = 5) -> str:
    """Return a random captcha string of *length* characters."""
    return ''.join(random.choices(CAPTCHA_CHARS, k=length))


def _find_font(size: int = FONT_SIZE) -> ImageFont.ImageFont:
    """Return a TrueType font at *size* pts, falling back to PIL's built-in."""
    candidates = [
        '/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf',
        '/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf',
        '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
        '/usr/share/fonts/truetype/freefont/FreeMono.ttf',
        '/usr/share/fonts/truetype/ubuntu/Ubuntu-B.ttf',
        '/System/Library/Fonts/Helvetica.ttc',
        'C:\\Windows\\Fonts\\arialbd.ttf',
    ]
    for path in candidates:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
    return ImageFont.load_default()


def generate_captcha_image(text: str) -> Image.Image:
    """Generate a colour captcha image for *text*."""
    char_width = (IMG_WIDTH - 20) // len(text)
    padding_x  = (IMG_WIDTH - len(text) * char_width) // 2

    bg_color = random.choice(BG_COLORS)
    img  = Image.new('RGB', (IMG_WIDTH, IMG_HEIGHT), color=bg_color)
    draw = ImageDraw.Draw(img)

    # Background noise lines
    for _ in range(6):
        x1, y1 = random.randint(0, IMG_WIDTH),  random.randint(0, IMG_HEIGHT)
        x2, y2 = random.randint(0, IMG_WIDTH),  random.randint(0, IMG_HEIGHT)
        noise = tuple(random.randint(160, 215) for _ in range(3))
        draw.line([(x1, y1), (x2, y2)], fill=noise, width=2)

    font   = _find_font(FONT_SIZE)
    # Sample unique colours for the first len(CHAR_COLORS) characters; reuse
    # via modulo for longer texts.
    colors = random.sample(CHAR_COLORS, min(len(text), len(CHAR_COLORS)))

    for i, char in enumerate(text):
        color = colors[i % len(colors)]
        x = padding_x + i * char_width + random.randint(-3, 3)
        y = (IMG_HEIGHT - FONT_SIZE) // 2 + random.randint(-4, 4)
        draw.text((x, y), char, fill=color, font=font)

    # Foreground noise dots
    for _ in range(80):
        x = random.randint(0, IMG_WIDTH - 1)
        y = random.randint(0, IMG_HEIGHT - 1)
        draw.point((x, y), fill=tuple(random.randint(0, 180) for _ in range(3)))

    return img


def _image_to_data_url(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    data = base64.b64encode(buf.getvalue()).decode('ascii')
    return f'data:image/png;base64,{data}'


# ---------------------------------------------------------------------------
# Encryption
# ---------------------------------------------------------------------------

def encrypt_answer(answer: str, key_hex: str, *,
                   bucket_id: str = '', ttl: int = 600) -> str:
    """
    Encrypt the captcha payload with AES-256-GCM.

    The plaintext is a compact JSON object:
        {"a": <answer>, "exp": <unix_expiry>, "bid": <bucket_id>}

    Returns a URL-safe base64 string (no padding) encoding:
        nonce[12] || ciphertext || tag[16]
    """
    payload = json.dumps(
        {'a': answer, 'exp': int(time.time()) + ttl, 'bid': bucket_id},
        separators=(',', ':'),
    ).encode('utf-8')
    key      = bytes.fromhex(key_hex)
    aesgcm   = AESGCM(key)
    nonce    = os.urandom(12)
    ct_tag   = aesgcm.encrypt(nonce, payload, None)
    token    = base64.urlsafe_b64encode(nonce + ct_tag)
    return token.rstrip(b'=').decode('ascii')


# ---------------------------------------------------------------------------
# HTML generation
# ---------------------------------------------------------------------------

def generate_html(captcha_text: str, key_hex: str, *,
                  bucket_id: str = '', ttl: int = 600) -> str:
    """Return a minimal, self-contained HTML captcha form."""
    token    = encrypt_answer(captcha_text, key_hex, bucket_id=bucket_id, ttl=ttl)
    img      = generate_captcha_image(captcha_text)
    data_url = _image_to_data_url(img)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CAPTCHA Verification</title>
<style>
body{{font-family:sans-serif;margin:16px}}
img{{display:block;margin-bottom:8px;border:1px solid #ccc}}
input[type="text"]{{padding:5px;font-size:15px;width:160px}}
button{{padding:5px 14px;font-size:15px;cursor:pointer;margin-top:8px}}
</style>
</head>
<body>
<form method="post" action="/verify">
  <label for="captcha-answer">Enter the characters shown above:</label><br><br>
  <img src="{data_url}" alt="CAPTCHA image" width="{IMG_WIDTH}" height="{IMG_HEIGHT}">
  <input type="text" id="captcha-answer" name="answer"
         autocomplete="off" autocorrect="off" autocapitalize="characters"
         spellcheck="false" required aria-label="CAPTCHA answer">
  <input type="hidden" name="token" value="{token}">
  <br>
  <button type="submit">Submit</button>
</form>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description='Generate a static CAPTCHA HTML file'
    )
    parser.add_argument(
        '--output', default='captcha.html',
        help='Output HTML file path (default: captcha.html)'
    )
    parser.add_argument(
        '--text',
        help='Custom captcha text (default: random 5-character string)'
    )
    parser.add_argument(
        '--bucket-id', default='',
        help='Per-client identifier embedded in the token (default: empty)'
    )
    parser.add_argument(
        '--ttl', type=int, default=600,
        help='Token lifetime in seconds (default: 600)'
    )
    parser.add_argument(
        '--stdout', action='store_true',
        help='Write HTML to stdout instead of a file'
    )
    args = parser.parse_args()

    # Secret key: 32 bytes = 64 hex chars
    key_hex = os.environ.get('SECRET_KEY', '').strip()
    if not key_hex:
        key_hex = os.urandom(32).hex()
        print(
            f'WARNING: SECRET_KEY not set. Generated key: {key_hex}\n'
            f'Set SECRET_KEY={key_hex} in the server environment.',
            file=sys.stderr,
        )

    captcha_text = args.text or generate_captcha_text()

    html = generate_html(captcha_text, key_hex,
                         bucket_id=args.bucket_id, ttl=args.ttl)

    if args.stdout:
        sys.stdout.write(html)
    else:
        with open(args.output, 'w', encoding='utf-8') as fh:
            fh.write(html)
        # Print the captcha text to stdout so callers can capture it
        print(captcha_text)


if __name__ == '__main__':
    main()
