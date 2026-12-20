'use strict';

const B64_CHUNK = /[A-Za-z0-9+/_-]{16,}={0,2}/g;

function safeDecodeURI(s) {
    try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; }
}

function tryBase64(chunk) {
    try {
        const out = Buffer.from(chunk.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
        if (!out.length) return null;
        const printable = out.replace(/[^\x20-\x7e\n\r\t]/g, '');
        return printable.length / out.length > 0.85 ? out : null; // reject binary garbage
    } catch { return null; }
}

// Produce every "view" of a string: plain, URL-decoded, Base64-decoded (recursive, depth 2)
function expand(text, via = 'plain', depth = 2, out = []) {
    out.push({ text, via });
    if (depth === 0) return out;

    const uri = safeDecodeURI(text);
    if (uri !== text) expand(uri, 'url-decoded', depth - 1, out);

    for (const chunk of text.match(B64_CHUNK) || []) {
        const dec = tryBase64(chunk);
        if (dec) expand(dec, 'base64', depth - 1, out);
    }
    return out;
}

function findCanaries(req, tokens) {
    const fields = {
        destination_url: req.destination_url || '',
        headers: JSON.stringify(req.headers || {}),
        post_payload: req.post_payload || '',
    };
    const seen = new Set();
    const hits = [];
    for (const [field, value] of Object.entries(fields)) {
        for (const view of expand(value)) {
            const hay = view.text.toLowerCase();
            for (const token of tokens) {
                if (!hay.includes(token.toLowerCase())) continue;
                const key = `${token}|${field}|${view.via}`;
                if (!seen.has(key)) { seen.add(key); hits.push({ token, field, via: view.via }); }
            }
        }
    }
    return hits;
}

function shannon(s) {
    const freq = {};
    for (const c of s) freq[c] = (freq[c] || 0) + 1;
    return -Object.values(freq).reduce((a, n) => {
        const p = n / s.length;
        return a + p * Math.log2(p);
    }, 0);
}

function looksEncoded(payload) {
    if (!payload || payload.length < 32) return false;
    let isJson = true;
    try { JSON.parse(payload); } catch { isJson = false; }
    const longBlob = /[A-Za-z0-9+/_-]{40,}={0,2}/.test(payload);
    return longBlob || (!isJson && shannon(payload) > 4.5);
}

module.exports = { findCanaries, looksEncoded, shannon };