'use strict';

const SCHEMES = {
    '*': '(?:https?)', http: 'http', https: 'https',
    ws: 'ws', wss: 'wss', ftp: 'ftp', file: 'file',
};
const escapeRe = (s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&');

function patternToRegex(pattern) {
    if (pattern === '<all_urls>') return /^(?:https?|wss?|ftp|file):\/\/.*$/;

    const m = /^(\*|https?|wss?|ftp|file):\/\/([^/]*)(\/.*)$/.exec(pattern);
    if (!m) return null; // invalid pattern -> ignore

    const [, scheme, host, pathPart] = m;

    let hostRe;
    if (host === '*') hostRe = '[^/]+';
    else if (host.startsWith('*.')) hostRe = '(?:[^/]+\\.)?' + escapeRe(host.slice(2));
    else hostRe = escapeRe(host);

    const pathRe = pathPart.split('*').map(escapeRe).join('.*');
    return new RegExp(`^${SCHEMES[scheme]}:\\/\\/${hostRe}${pathRe}$`);
}

function isUrlAllowed(url, declaredPatterns) {
    let u;
    try { u = new URL(url); } catch { return false; }
    // Chrome ignores port and #hash when matching
    const target = `${u.protocol}//${u.hostname}${u.pathname}${u.search}`;
    return declaredPatterns.some((p) => {
        const re = patternToRegex(p);
        return re ? re.test(target) : false;
    });
}

module.exports = { patternToRegex, isUrlAllowed };