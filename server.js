#!/usr/bin/env node
'use strict';

/**
 * Static Captcha — verification server
 *
 * Serves the pre-generated captcha HTML page and validates POST submissions
 * at /verify by decrypting the AES-256-GCM token embedded in the hidden form
 * field, then comparing it (case-insensitively) with the user-supplied answer.
 *
 * Environment variables:
 *   SECRET_KEY  – 64-character hex string (32 bytes). Required.
 *   PORT        – TCP port to listen on (default: 8080).
 */

const http        = require('http');
const crypto      = require('crypto');
const fs          = require('fs');
const path        = require('path');

const PORT       = parseInt(process.env.PORT || '8080', 10);
const SECRET_KEY = (process.env.SECRET_KEY || '').trim();

if (!SECRET_KEY) {
    console.error('ERROR: SECRET_KEY environment variable is required (64 hex chars).');
    process.exit(1);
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
 * @param {string} token
 * @returns {string|null} decrypted captcha text, or null on any failure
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

        return plaintext.toString('utf8');
    } catch (_) {
        return null;
    }
}

// ---------------------------------------------------------------------------
// Request handlers
// ---------------------------------------------------------------------------

/**
 * Validate a captcha form submission.
 * Accepts POST only. Compares the submitted answer (case-insensitively) with
 * the decrypted value of the token hidden field.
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

        const expected = decryptToken(token);
        const success  = expected !== null && answer === expected.toUpperCase();

        res.writeHead(success ? 200 : 400, {
            'Content-Type': 'application/json',
            'X-Content-Type-Options': 'nosniff',
        });
        res.end(JSON.stringify({
            success,
            message: success
                ? 'CAPTCHA verified successfully'
                : 'Invalid CAPTCHA answer',
        }));
    });
}

function serveHtml(res, filePath) {
    try {
        const content = fs.readFileSync(filePath, 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(content);
    } catch (_) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not Found');
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

const server = http.createServer((req, res) => {
    const urlPath = req.url.split('?')[0];

    if (urlPath === '/verify') {
        handleVerify(req, res);
    } else if (urlPath === '/' || urlPath === '/captcha.html') {
        serveHtml(res, path.join(__dirname, 'captcha.html'));
    } else {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not Found');
    }
});

server.listen(PORT, '127.0.0.1', () => {
    console.log(`Captcha verification server running on http://127.0.0.1:${PORT}`);
});

module.exports = { decryptToken };
