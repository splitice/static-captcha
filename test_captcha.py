#!/usr/bin/env python3
"""
Integration tests for the static captcha system.

Reads the generated captcha.html, extracts the encrypted token, then submits
various payloads to the running verification server.

Required environment variables:
    CAPTCHA_TEXT  – plaintext answer that was embedded in captcha.html
    SECRET_KEY    – 64-hex-char AES key used during captcha generation
    BUCKET_ID     – bucket identifier embedded in the token (same value that
                    was passed to generate_captcha.py --bucket-id)
    SERVER_URL    – base URL of the verification server (default: http://127.0.0.1:8080)
    CAPTCHA_HTML  – path to the generated HTML file (default: captcha.html)
"""

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

# Reuse the encryption helper from the generator so we can mint custom tokens.
sys.path.insert(0, os.path.dirname(__file__))
from generate_captcha import encrypt_answer  # noqa: E402


def load_token(html_path: str) -> str:
    with open(html_path, encoding='utf-8') as fh:
        content = fh.read()
    m = re.search(r'name="token"\s+value="([^"]+)"', content)
    if not m:
        raise RuntimeError(f'Could not find token in {html_path}')
    return m.group(1)


def post(url: str, data: dict) -> tuple[int, dict]:
    payload = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=payload, method='POST')
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def main() -> None:
    captcha_text = os.environ.get('CAPTCHA_TEXT', '').strip()
    secret_key = os.environ.get('SECRET_KEY', '').strip()
    bucket_id = os.environ.get('BUCKET_ID', '').strip()

    if not captcha_text:
        print('ERROR: CAPTCHA_TEXT environment variable not set', file=sys.stderr)
        sys.exit(1)
    if not secret_key:
        print('ERROR: SECRET_KEY environment variable not set', file=sys.stderr)
        sys.exit(1)
    if not bucket_id:
        print('ERROR: BUCKET_ID environment variable not set', file=sys.stderr)
        sys.exit(1)

    server_url = os.environ.get('SERVER_URL', 'http://127.0.0.1:8080').rstrip('/')
    verify_url = f'{server_url}/verify'
    html_path  = os.environ.get('CAPTCHA_HTML', 'captcha.html')

    token = load_token(html_path)
    failures = 0

    # ------------------------------------------------------------------
    # Test 1: correct answer → 200 success
    # ------------------------------------------------------------------
    print(f'[1] Correct answer ({captcha_text}) ...')
    status, body = post(verify_url, {'answer': captcha_text, 'token': token})
    print(f'    status={status}  body={body}')
    if status == 200 and body.get('success'):
        print('    PASS')
    else:
        print('    FAIL – expected success=true with HTTP 200', file=sys.stderr)
        failures += 1

    # ------------------------------------------------------------------
    # Test 2: wrong answer → 400 failure
    # ------------------------------------------------------------------
    print('[2] Wrong answer (WRONG) ...')
    status, body = post(verify_url, {'answer': 'WRONG', 'token': token})
    print(f'    status={status}  body={body}')
    if status == 400 and not body.get('success'):
        print('    PASS')
    else:
        print('    FAIL – expected success=false with HTTP 400', file=sys.stderr)
        failures += 1

    # ------------------------------------------------------------------
    # Test 3: missing token → 400 failure
    # ------------------------------------------------------------------
    print('[3] Missing token ...')
    status, body = post(verify_url, {'answer': captcha_text})
    print(f'    status={status}  body={body}')
    if status == 400 and not body.get('success'):
        print('    PASS')
    else:
        print('    FAIL – expected success=false with HTTP 400', file=sys.stderr)
        failures += 1

    # ------------------------------------------------------------------
    # Test 4: tampered token → 400 failure
    # ------------------------------------------------------------------
    print('[4] Tampered token ...')
    tampered = token[:-4] + 'AAAA'
    status, body = post(verify_url, {'answer': captcha_text, 'token': tampered})
    print(f'    status={status}  body={body}')
    if status == 400 and not body.get('success'):
        print('    PASS')
    else:
        print('    FAIL – expected success=false with HTTP 400', file=sys.stderr)
        failures += 1

    # ------------------------------------------------------------------
    # Test 5: expired token → 400 failure
    # ------------------------------------------------------------------
    print('[5] Expired token (ttl=-1) ...')
    expired_token = encrypt_answer(captcha_text, secret_key,
                                   bucket_id=bucket_id, ttl=-1)
    status, body = post(verify_url, {'answer': captcha_text, 'token': expired_token})
    print(f'    status={status}  body={body}')
    if status == 400 and not body.get('success'):
        print('    PASS')
    else:
        print('    FAIL – expected success=false with HTTP 400 for expired token',
              file=sys.stderr)
        failures += 1

    # ------------------------------------------------------------------
    # Test 6: wrong bucket ID → 400 failure
    # ------------------------------------------------------------------
    print('[6] Wrong bucket ID ...')
    wrong_bucket_token = encrypt_answer(captcha_text, secret_key,
                                        bucket_id='wrong_bucket_00', ttl=600)
    status, body = post(verify_url, {'answer': captcha_text, 'token': wrong_bucket_token})
    print(f'    status={status}  body={body}')
    if status == 400 and not body.get('success'):
        print('    PASS')
    else:
        print('    FAIL – expected success=false with HTTP 400 for wrong bucket ID',
              file=sys.stderr)
        failures += 1

    # ------------------------------------------------------------------
    print()
    if failures:
        print(f'{failures} test(s) FAILED.', file=sys.stderr)
        sys.exit(1)
    print('All tests passed.')


if __name__ == '__main__':
    main()
