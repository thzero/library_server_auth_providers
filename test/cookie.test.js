import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import RenewalCookie from '../renewals/cookie.js';

const config = (cookie) => ({ get: (key) => ((key === 'auth.renewal.cookie') ? cookie : null) });
const KEY = `${'a'.repeat(32)}.${'b'.repeat(64)}`;

describe('RenewalCookie', () => {
	it('sets the key HttpOnly, Secure and SameSite=Strict on the routes\' path, until it expires', () => {
		const cookie = new RenewalCookie(config(null), '/api/v1/users/renewal');
		const header = cookie.serialize(KEY, Date.now() + (30 * 24 * 60 * 60 * 1000));
		const [ pair, ...attributes ] = header.split('; ');
		assert.equal(pair, `renewal=${KEY}`);
		assert.ok(attributes.includes('Path=/api/v1/users/renewal'));
		assert.ok(attributes.includes('HttpOnly'));
		assert.ok(attributes.includes('Secure'));
		assert.ok(attributes.includes('SameSite=Strict'));
		const maxAge = Number(attributes.find(attribute => attribute.startsWith('Max-Age=')).slice(8));
		assert.ok((maxAge > (30 * 24 * 60 * 60) - 5) && (maxAge <= 30 * 24 * 60 * 60));
	});

	it('clears the cookie', () => {
		const header = new RenewalCookie(config(null), '/r').clear();
		assert.ok(header.startsWith('renewal=; Path=/r; Max-Age=0; HttpOnly'));
	});

	it('clears rather than sets a key without a usable expiry', () => {
		assert.ok(new RenewalCookie(config(null)).serialize(KEY, 'never').startsWith('renewal=; Path=/; Max-Age=0'));
	});

	it('reads its own cookie from the Cookie header', () => {
		const cookie = new RenewalCookie(config({ name: 'my-app.renewal' }));
		assert.equal(cookie.read(`other=1; my-app.renewal=${KEY}; renewal=x`), KEY);
		assert.equal(cookie.read('renewal=x'), null);
		assert.equal(cookie.read('my-app.renewal='), null);
		assert.equal(cookie.read(undefined), null);
	});

	it('takes its name, path, SameSite and Secure from the config', () => {
		const cookie = new RenewalCookie(config({ name: 'gd.renewal', path: '/auth/users/renewal', sameSite: 'lax', secure: 'false' }), '/api/v1/users/renewal');
		const header = cookie.serialize(KEY, Date.now() + 60000);
		assert.ok(header.startsWith(`gd.renewal=${KEY}; Path=/auth/users/renewal;`));
		assert.ok(header.includes('SameSite=Lax'));
		assert.equal(header.includes('Secure'), false);
	});

	it('ignores a name, path or SameSite it cannot send', () => {
		const cookie = new RenewalCookie(config({ name: 'bad name;', path: 'relative', sameSite: 'None' }), '/api/v1/users/renewal');
		assert.equal(cookie.name, 'renewal');
		assert.equal(cookie.path, '/api/v1/users/renewal');
		assert.equal(cookie.sameSite, 'Strict');
		assert.equal(new RenewalCookie(config({ path: '/a; Domain=evil' }), 'also bad').path, '/');
	});

	it('knows a JSON content type', () => {
		assert.equal(RenewalCookie.isJson('application/json'), true);
		assert.equal(RenewalCookie.isJson('Application/JSON; charset=utf-8'), true);
		assert.equal(RenewalCookie.isJson('text/plain'), false);
		assert.equal(RenewalCookie.isJson('application/jsonx'), false);
		assert.equal(RenewalCookie.isJson(undefined), false);
	});
});
