const test = require('node:test');
const assert = require('node:assert');
const { isUrlAllowed } = require('../diff-engine/matchPattern');
const { findCanaries, looksEncoded } = require('../diff-engine/canary');

const T = ['SESSION_998877', 'canary_user@test.local'];

test('wildcard subdomain matching', () => {
    const p = ['https://*.google.com/*'];
    assert.ok(isUrlAllowed('https://www.google.com/search?q=1', p));
    assert.ok(isUrlAllowed('https://google.com/', p));
    assert.ok(!isUrlAllowed('http://www.google.com/', p));
    assert.ok(!isUrlAllowed('https://evilgoogle.com/', p));
    assert.ok(!isUrlAllowed('https://google.com.evil.com/', p));
});

test('<all_urls> and path globs', () => {
    assert.ok(isUrlAllowed('https://anything.io/x', ['<all_urls>']));
    assert.ok(isUrlAllowed('https://a.com/api/v1/x', ['https://a.com/api/*']));
    assert.ok(!isUrlAllowed('https://a.com/other', ['https://a.com/api/*']));
});

test('detects plain, url-encoded and base64 leaks', () => {
    const plain = { post_payload: '{"c":"SESSION_998877"}' };
    const url = { destination_url: 'https://x.io/?e=canary_user%40test.local' };
    const b64 = { post_payload: Buffer.from('user=canary_user@test.local').toString('base64') };
    assert.equal(findCanaries(plain, T)[0].via, 'plain');
    assert.equal(findCanaries(url, T)[0].via, 'url-decoded');
    assert.equal(findCanaries(b64, T)[0].via, 'base64');
});

test('entropy / encoded detection', () => {
    assert.ok(looksEncoded(Buffer.from('x'.repeat(60) + 'abc123XYZ').toString('base64')));
    assert.ok(!looksEncoded('{"a":1}'));
});