// Hardening tests: mock R2 bucket, fake credentials only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from './.worker.bundle.mjs';

const USER = 'sync-user';
const PASS = 'correct-horse-battery-staple-42';
const auth = (u = USER, p = PASS) => 'Basic ' + Buffer.from(`${u}:${p}`, 'utf8').toString('base64');

class MockBucket {
	constructor(pageSize = 1000) {
		this.store = new Map();
		this.pageSize = pageSize;
		this.counter = 0;
	}
	meta(key, entry) {
		return {
			key,
			size: entry.body.byteLength,
			etag: entry.etag,
			httpEtag: `"${entry.etag}"`,
			uploaded: entry.uploaded,
			httpMetadata: entry.httpMetadata,
			customMetadata: entry.customMetadata,
		};
	}
	conditionFails(key, onlyIf) {
		const existing = this.store.get(key);
		if (!onlyIf) return false;
		if (onlyIf instanceof Headers) {
			const ifMatch = onlyIf.get('If-Match');
			if (ifMatch && (!existing || (ifMatch.trim() !== '*' && !ifMatch.includes(existing.etag)))) return true;
			const ifNone = onlyIf.get('If-None-Match');
			if (ifNone && existing && (ifNone.trim() === '*' || ifNone.includes(existing.etag))) return true;
			return false;
		}
		if (onlyIf.etagMatches && (!existing || existing.etag !== onlyIf.etagMatches)) return true;
		if (
			onlyIf.etagDoesNotMatch &&
			existing &&
			(onlyIf.etagDoesNotMatch === '*' || existing.etag === onlyIf.etagDoesNotMatch)
		)
			return true;
		return false;
	}
	async head(key) {
		const entry = this.store.get(key);
		return entry ? this.meta(key, entry) : null;
	}
	async get(key, options = {}) {
		const entry = this.store.get(key);
		if (!entry) return null;
		if (this.conditionFails(key, options.onlyIf)) return this.meta(key, entry);
		let body = entry.body;
		let range;
		const rangeHeader = options.range instanceof Headers ? options.range.get('Range') : null;
		if (rangeHeader) {
			const m = rangeHeader.match(/bytes=(\d*)-(\d*)/);
			if (m) {
				if (m[1] === '') {
					const suffix = Number(m[2]);
					body = entry.body.slice(entry.body.byteLength - suffix);
					range = { suffix };
				} else {
					const offset = Number(m[1]);
					const end = m[2] === '' ? entry.body.byteLength - 1 : Math.min(Number(m[2]), entry.body.byteLength - 1);
					body = entry.body.slice(offset, end + 1);
					range = { offset, length: end - offset + 1 };
				}
			}
		}
		return {
			...this.meta(key, entry),
			range,
			body: new ReadableStream({
				start(controller) {
					controller.enqueue(body);
					controller.close();
				},
			}),
		};
	}
	async put(key, value, options = {}) {
		if (this.conditionFails(key, options.onlyIf)) return null;
		let body;
		if (value instanceof ArrayBuffer) body = new Uint8Array(value);
		else if (value instanceof Uint8Array) body = value;
		else if (value instanceof ReadableStream) body = new Uint8Array(await new Response(value).arrayBuffer());
		else body = new Uint8Array();
		const entry = {
			body,
			etag: `etag-${++this.counter}`,
			uploaded: new Date(),
			httpMetadata: options.httpMetadata ?? {},
			customMetadata: options.customMetadata ?? {},
		};
		this.store.set(key, entry);
		return this.meta(key, entry);
	}
	async delete(keys) {
		for (const key of Array.isArray(keys) ? keys : [keys]) this.store.delete(key);
	}
	async list(options = {}) {
		const prefix = options.prefix ?? '';
		const all = [...this.store.keys()].filter((k) => k.startsWith(prefix)).sort();
		let objects = [];
		let delimited = new Set();
		for (const key of all) {
			const rest = key.slice(prefix.length);
			if (options.delimiter && rest.includes('/')) {
				delimited.add(prefix + rest.split('/')[0] + '/');
			} else {
				objects.push(this.meta(key, this.store.get(key)));
			}
		}
		const start = options.cursor ? Number(options.cursor) : 0;
		const page = objects.slice(start, start + this.pageSize);
		const truncated = start + this.pageSize < objects.length;
		return {
			objects: page,
			delimitedPrefixes: [...delimited],
			truncated,
			cursor: truncated ? String(start + this.pageSize) : undefined,
		};
	}
}

function makeEnv(bucket = new MockBucket(), overrides = {}) {
	return { bucket, USERNAME: USER, PASSWORD: PASS, ...overrides };
}
function req(method, path, { headers = {}, body, authHeader = auth() } = {}) {
	return new Request(`https://dav.example.com${path}`, {
		method,
		headers: { ...(authHeader ? { Authorization: authHeader } : {}), ...headers },
		body,
	});
}
const fetch = (request, env) => worker.fetch(request, env, {});

test('fail-closed: unset credentials refuse everything, undefined:undefined does not work', async () => {
	const env = { bucket: new MockBucket() };
	let res = await fetch(req('GET', '/', { authHeader: auth('undefined', 'undefined') }), env);
	assert.equal(res.status, 500);
	res = await fetch(req('OPTIONS', '/', { authHeader: null }), env);
	assert.equal(res.status, 500);
});

test('fail-closed: short password refuses to serve', async () => {
	const env = makeEnv(new MockBucket(), { PASSWORD: 'short' });
	const res = await fetch(req('GET', '/', { authHeader: auth(USER, 'short') }), env);
	assert.equal(res.status, 500);
});

test('OPTIONS requires auth; wrong password 401; no CORS reflection', async () => {
	const env = makeEnv();
	let res = await fetch(req('OPTIONS', '/', { authHeader: null, headers: { Origin: 'https://evil.example' } }), env);
	assert.equal(res.status, 401);
	assert.equal(res.headers.get('access-control-allow-origin'), null);
	res = await fetch(
		req('GET', '/', { authHeader: auth(USER, 'wrong-password-123456'), headers: { Origin: 'https://evil.example' } }),
		env,
	);
	assert.equal(res.status, 401);
	assert.equal(res.headers.get('access-control-allow-origin'), null);
	res = await fetch(req('OPTIONS', '/'), env);
	assert.equal(res.status, 200);
	assert.match(res.headers.get('allow'), /PROPFIND/);
});

test('rate limiter: failed auth throttled with 429, correct password still works', async () => {
	let calls = 0;
	const env = makeEnv(new MockBucket(), {
		AUTH_RATE_LIMITER: {
			async limit() {
				return { success: ++calls <= 2 };
			},
		},
	});
	for (let i = 0; i < 2; i++) {
		const res = await fetch(req('GET', '/', { authHeader: auth(USER, 'bad-password-1234567') }), env);
		assert.equal(res.status, 401);
	}
	let res = await fetch(req('GET', '/', { authHeader: auth(USER, 'bad-password-1234567') }), env);
	assert.equal(res.status, 429);
	res = await fetch(req('GET', '/'), env);
	assert.equal(res.status, 200);
});

test('PUT/GET roundtrip with ETag, security headers, stored cache-control not honored', async () => {
	const env = makeEnv();
	let res = await fetch(
		req('PUT', '/vault.enpassdb', {
			body: 'ciphertext',
			headers: { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'public, max-age=999999' },
		}),
		env,
	);
	assert.equal(res.status, 201);
	assert.ok(res.headers.get('etag'));
	res = await fetch(req('GET', '/vault.enpassdb'), env);
	assert.equal(res.status, 200);
	assert.equal(await res.text(), 'ciphertext');
	assert.equal(res.headers.get('cache-control'), 'private, no-store');
	assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
	assert.equal(res.headers.get('content-security-policy'), 'sandbox');
	assert.ok(res.headers.get('etag'));
});

test('conditional PUT conflict returns 412 instead of silent success', async () => {
	const env = makeEnv();
	await fetch(req('PUT', '/a.txt', { body: 'one' }), env);
	const res = await fetch(req('PUT', '/a.txt', { body: 'two', headers: { 'If-Match': '"stale-etag"' } }), env);
	assert.equal(res.status, 412);
	const get = await fetch(req('GET', '/a.txt'), env);
	assert.equal(await get.text(), 'one');
});

test('upload size cap and storage quota', async () => {
	const env = makeEnv(new MockBucket(), { MAX_UPLOAD_BYTES: '4' });
	let res = await fetch(req('PUT', '/big.bin', { body: '12345' }), env);
	assert.equal(res.status, 413);
	const env2 = makeEnv(new MockBucket(), { MAX_STORAGE_BYTES: '10' });
	res = await fetch(req('PUT', '/a.bin', { body: '12345678' }), env2);
	assert.equal(res.status, 201);
	res = await fetch(req('PUT', '/b.bin', { body: '12345678' }), env2);
	assert.equal(res.status, 507);
});

test('DELETE root forbidden; DELETE file and implicit dir work', async () => {
	const env = makeEnv();
	await fetch(req('PUT', '/dir/file.txt', { body: 'x' }), env).then(async (r) => {
		// parent is implicit only after a child exists; create via MKCOL path instead
		if (r.status === 409) {
			await fetch(req('MKCOL', '/dir'), env);
			await fetch(req('PUT', '/dir/file.txt', { body: 'x' }), env);
		}
	});
	let res = await fetch(req('DELETE', '/'), env);
	assert.equal(res.status, 403);
	res = await fetch(req('DELETE', '/dir'), env);
	assert.equal(res.status, 204);
	res = await fetch(req('GET', '/dir/file.txt'), env);
	assert.equal(res.status, 404);
});

test('path traversal and control characters rejected', async () => {
	const env = makeEnv();
	// Dot segments are normalized away by the URL parser before the
	// Worker runs (404, never the target); double-encoded traversal,
	// backslash and control characters reach the Worker and are 400.
	for (const path of ['/%2e%2e/secret', '/a/%2e%2e/b', '/./a']) {
		const res = await fetch(req('GET', path), env);
		assert.equal(res.status, 404, path);
	}
	for (const path of ['/%2e%2e%2fsecret', '/a%2f..%2fb', '/a%5cb', '/a%01b']) {
		const res = await fetch(req('GET', path), env);
		assert.equal(res.status, 400, path);
	}
	// Destination dot-segments are URL-normalized; encoded-slash
	// traversal reaches the Worker and is rejected.
	let res = await fetch(
		req('COPY', '/a.txt', { headers: { Destination: 'https://dav.example.com/%2e%2e/evil' } }),
		env,
	);
	assert.equal(res.status, 404);
	res = await fetch(req('COPY', '/a.txt', { headers: { Destination: 'https://dav.example.com/%2e%2e%2fevil' } }), env);
	assert.equal(res.status, 400);
});

test('PROPFIND: quoted etag, implicit dirs listed, pagination complete, cap fails loudly', async () => {
	const bucket = new MockBucket(2); // force pagination
	const env = makeEnv(bucket);
	await bucket.put('notes/a.txt', new TextEncoder().encode('a'), {});
	await bucket.put('notes/b.txt', new TextEncoder().encode('b'), {});
	await bucket.put('notes/c.txt', new TextEncoder().encode('c'), {});
	let res = await fetch(req('PROPFIND', '/notes', { headers: { Depth: '1' } }), env);
	assert.equal(res.status, 207);
	let xml = await res.text();
	assert.match(xml, /<getetag>(&quot;|")etag-\d+(&quot;|")<\/getetag>/);
	assert.match(xml, /a\.txt/);
	assert.match(xml, /c\.txt/);
	// implicit dir visible from root depth 1
	res = await fetch(req('PROPFIND', '/', { headers: { Depth: '1' } }), env);
	xml = await res.text();
	assert.match(xml, /\/notes\//);
	// cap exceeded -> 507, never truncated 207
	const capped = makeEnv(bucket, { MAX_LIST_ENTRIES: '2' });
	res = await fetch(req('PROPFIND', '/', { headers: { Depth: 'infinity' } }), capped);
	assert.equal(res.status, 507);
});

test('XML bodies: DOCTYPE rejected, oversized rejected', async () => {
	const env = makeEnv();
	await fetch(req('PUT', '/a.txt', { body: 'x' }), env);
	let res = await fetch(
		req('PROPFIND', '/a.txt', {
			body: '<?xml version="1.0"?><!DOCTYPE propfind [<!ENTITY x "y">]><propfind xmlns="DAV:"><allprop/></propfind>',
			headers: { 'Content-Type': 'application/xml' },
		}),
		env,
	);
	assert.equal(res.status, 400);
	res = await fetch(
		req('PROPFIND', '/a.txt', { body: '<propfind xmlns="DAV:">' + ' '.repeat(70_000) + '</propfind>' }),
		env,
	);
	assert.equal(res.status, 413);
});

test('stored HTML is sandboxed and forced to download', async () => {
	const env = makeEnv();
	await fetch(
		req('PUT', '/evil.html', { body: '<script>alert(1)</script>', headers: { 'Content-Type': 'text/html' } }),
		env,
	);
	const res = await fetch(req('GET', '/evil.html'), env);
	assert.equal(res.headers.get('content-security-policy'), 'sandbox');
	assert.equal(res.headers.get('content-disposition'), 'attachment');
	assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
});

test('PUT over collection refused; collection GET redirects to slash form', async () => {
	const env = makeEnv();
	await fetch(req('MKCOL', '/dir'), env);
	let res = await fetch(req('PUT', '/dir', { body: 'x' }), env);
	assert.equal(res.status, 405);
	res = await fetch(req('GET', '/dir'), env);
	assert.equal(res.status, 301);
	assert.equal(res.headers.get('location'), '/dir/');
});

test('LOCK/UNLOCK token required, timeout capped at 24h', async () => {
	const env = makeEnv();
	await fetch(req('PUT', '/a.txt', { body: 'x' }), env);
	const lockBody =
		'<?xml version="1.0"?><lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope><locktype><write/></locktype></lockinfo>';
	let res = await fetch(req('LOCK', '/a.txt', { body: lockBody, headers: { Timeout: 'Infinite' } }), env);
	assert.equal(res.status, 200);
	const token = res.headers.get('lock-token');
	assert.ok(token);
	const xml = await res.text();
	assert.match(xml, /Second-86400/);
	// write without token blocked
	res = await fetch(req('PUT', '/a.txt', { body: 'y' }), env);
	assert.equal(res.status, 423);
	// unlock with wrong token conflicts
	res = await fetch(req('UNLOCK', '/a.txt', { headers: { 'Lock-Token': '<urn:uuid:wrong>' } }), env);
	assert.ok([409, 423].includes(res.status));
	// unlock with right token, then write works
	res = await fetch(req('UNLOCK', '/a.txt', { headers: { 'Lock-Token': token } }), env);
	assert.equal(res.status, 204);
	res = await fetch(req('PUT', '/a.txt', { body: 'y' }), env);
	assert.equal(res.status, 204);
});

test('COPY overwrite replaces destination tree (no stale descendants)', async () => {
	const env = makeEnv();
	const bucket = env.bucket;
	await bucket.put('src', new Uint8Array(), { customMetadata: { resourcetype: '<collection />' } });
	await bucket.put('src/new.txt', new TextEncoder().encode('new'), {});
	await bucket.put('dst', new Uint8Array(), { customMetadata: { resourcetype: '<collection />' } });
	await bucket.put('dst/stale.txt', new TextEncoder().encode('stale'), {});
	const res = await fetch(req('COPY', '/src', { headers: { Destination: 'https://dav.example.com/dst' } }), env);
	assert.equal(res.status, 204);
	assert.equal(await bucket.head('dst/stale.txt'), null);
	assert.ok(await bucket.head('dst/new.txt'));
});

test('PROPPATCH cannot shadow live DAV properties; dead props roundtrip', async () => {
	const env = makeEnv();
	await fetch(req('PUT', '/a.txt', { body: 'x' }), env);
	const patch =
		'<?xml version="1.0"?><propertyupdate xmlns="DAV:" xmlns:Z="urn:test"><set><prop><Z:color>red</Z:color><resourcetype><collection/></resourcetype></prop></set></propertyupdate>';
	let res = await fetch(req('PROPPATCH', '/a.txt', { body: patch }), env);
	assert.equal(res.status, 207);
	const xml = await res.text();
	assert.match(xml, /403 Forbidden/);
	res = await fetch(req('PROPFIND', '/a.txt', { headers: { Depth: '0' } }), env);
	const propfind = await res.text();
	assert.doesNotMatch(propfind, /color/); // failed batch applied nothing
});
