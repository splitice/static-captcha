#!/usr/bin/env node
'use strict';

/**
 * Static Captcha — verification server
 *
 * Dynamically generates a captcha HTML page for each GET / request (using the
 * Python generator script) and validates POST submissions at /verify by
 * decrypting the AES-256-GCM token embedded in the hidden form field.
 *
 * Verification checks (all must pass):
 *   1. Token decrypts successfully (AES-256-GCM authentication tag).
 *   2. Token has not expired (exp field vs. current time).
 *   3. Bucket ID in the token matches the independently-computed bucket ID
 *      for the connecting client (SHA-256 of remote IP, first 16 hex chars).
 *   4. Submitted answer matches the decrypted answer (case-insensitive).
 *
 * Environment variables:
 *   SECRET_KEY  – 64-character hex string (32 bytes). Required.
 *   PORT        – TCP port to listen on (default: 8080).
 */

const http        = require('http');
const crypto      = require('crypto');
const path        = require('path');
const { spawnSync } = require('child_process');

const PORT       = parseInt(process.env.PORT || '8080', 10);
const SECRET_KEY = (process.env.SECRET_KEY || '').trim();

if (!SECRET_KEY) {
    console.error('ERROR: SECRET_KEY environment variable is required (64 hex chars).');
    process.exit(1);
}

// ---------------------------------------------------------------------------
// Bucket ID
// ---------------------------------------------------------------------------

/**
 * Compute a bucket identifier for the connecting client.
 * Uses the first 16 hex characters of SHA-256(remoteIP).
 * Normalises IPv4-mapped IPv6 addresses (e.g. "::ffff:127.0.0.1" → "127.0.0.1").
 *
 * @param {http.IncomingMessage} req
 * @returns {string}
 */
function computeBucketId(req) {
    const raw = req.socket.remoteAddress || '127.0.0.1';
    const ip  = raw.replace(/^::ffff:/, '');
    return crypto.createHash('sha256').update(ip).digest('hex').slice(0, 16);
}

// ---------------------------------------------------------------------------
// Captcha generation
// ---------------------------------------------------------------------------

/**
 * Spawn generate_captcha.py and capture the HTML output via stdout.
 *
 * @param {string} bucketId
 * @returns {string|null} HTML string, or null on failure
 */
function generateCaptchaHtml(bucketId) {
    const result = spawnSync(
        'python3',
        [
            path.join(__dirname, 'generate_captcha.py'),
            '--bucket-id', bucketId,
            '--stdout',
        ],
        { encoding: 'utf8', env: process.env },
    );
    if (result.status !== 0) {
        console.error('Failed to generate captcha:', result.stderr);
        return null;
    }
    return result.stdout;
}

// ---------------------------------------------------------------------------
// Token decryption
// ---------------------------------------------------------------------------

/**
 * Decrypt an AES-256-GCM token produced by generate_captcha.py.
 *
 * Token format (URL-safe base64, no padding):
 *   nonce[12] || ciphertext[n] || tag[16]
 *
 * The decrypted plaintext is a JSON object:
 *   { "a": <answer>, "exp": <unix_expiry>, "bid": <bucket_id> }
 *
 * @param {string} token
 * @returns {{a: string, exp: number, bid: string}|null} payload, or null on any failure
 */
function decryptToken(token) {
    try {
        // Restore standard base64 from URL-safe base64 (no padding)
        const b64 = token.replace(/-/g, '+').replace(/_/g, '/');
        const padded = b64 + '='.repeat((4 - b64.length % 4) % 4);
        const data = Buffer.from(padded, 'base64');

        // Minimum valid length: 12 (nonce) + 0 (plaintext) + 16 (GCM tag) = 28 bytes
        if (data.length < 28) {
            return null;
        }

        const nonce      = data.slice(0, 12);
        const tag        = data.slice(-16);
        const ciphertext = data.slice(12, -16);
        const key        = Buffer.from(SECRET_KEY, 'hex');

        const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
        decipher.setAuthTag(tag);

        const plaintext = Buffer.concat([
            decipher.update(ciphertext),
            decipher.final(),
        ]);

        return JSON.parse(plaintext.toString('utf8'));
    } catch (_) {
        return null;
    }
}

// ---------------------------------------------------------------------------
// Request handlers
// ---------------------------------------------------------------------------

/**
 * Validate a captcha form submission.
 * Accepts POST only. Checks (in order):
 *   1. Token decrypts to valid JSON.
 *   2. Token has not expired.
 *   3. Bucket ID in token matches the computed bucket ID for this client.
 *   4. Answer matches (case-insensitive).
 *
 * @param {http.IncomingMessage} req
 * @param {http.ServerResponse}  res
 */
function handleVerify(req, res) {
    if (req.method !== 'POST') {
        res.writeHead(405, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, message: 'Method Not Allowed' }));
        return;
    }

    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', () => {
        const params = new URLSearchParams(body);
        const answer = (params.get('answer') || '').trim().toUpperCase();
        const token  = (params.get('token')  || '').trim();

        if (!answer || !token) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, message: 'Missing answer or token' }));
            return;
        }

        const payload = decryptToken(token);
        if (!payload) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, message: 'Invalid token' }));
            return;
        }

        // Check expiry
        if (Math.floor(Date.now() / 1000) > payload.exp) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, message: 'Token expired' }));
            return;
        }

        // Check bucket ID — computed independently from the request, never
        // from the POST body, so it cannot be spoofed by the client.
        const bucketId = computeBucketId(req);
        if (payload.bid !== bucketId) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, message: 'Invalid CAPTCHA answer' }));
            return;
        }

        // Check answer (case-insensitive comparison)
        const success = answer === payload.a.toUpperCase();

        res.writeHead(success ? 200 : 400, {
            'Content-Type': 'application/json',
            'X-Content-Type-Options': 'nosniff',
        });
        res.end(JSON.stringify({
            success,
            bucket_id: payload.bid,
            message: success
                ? 'CAPTCHA verified successfully'
                : 'Invalid CAPTCHA answer',
        }));
    });
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

const server = http.createServer((req, res) => {
    const urlPath = req.url.split('?')[0];

    if (urlPath === '/verify') {
        handleVerify(req, res);
    } else if (urlPath === '/' || urlPath === '/captcha.html') {
        // Generate a fresh captcha for this client, binding it to their
        // bucket ID so the token cannot be replayed by a different client.
        const bucketId = computeBucketId(req);
        const html = generateCaptchaHtml(bucketId);
        if (!html) {
            res.writeHead(500, { 'Content-Type': 'text/plain' });
            res.end('Internal Server Error');
            return;
        }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
    } else {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not Found');
    }
});

server.listen(PORT, '127.0.0.1', () => {
    console.log(`Captcha verification server running on http://127.0.0.1:${PORT}`);
});

module.exports = { decryptToken };
