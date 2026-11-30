import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';

import SteamOpenIdService from '../steam/index.js';
import { setup } from './helpers.js';

const RETURN = 'https://example.com/auth/steam';
const CLAIMED = 'https://steamcommunity.com/openid/id/76561197960287930';

let service;
let sent;
let valid;
const realFetch = globalThis.fetch;
const nonce = (suffix = 'a') => `${new Date().toISOString().slice(0, 19)}Z${suffix}`;
const answer = (fields = {}) => ({
	'openid.ns': 'http://specs.openid.net/auth/2.0',
	'openid.mode': 'id_res',
	'openid.op_endpoint': 'https://steamcommunity.com/openid/login',
	'openid.return_to': RETURN,
	'openid.claimed_id': CLAIMED,
	'openid.identity': CLAIMED,
	'openid.response_nonce': nonce(),
	'openid.sig': 'sig',
	...fields
});

beforeEach(() => {
	service = setup(SteamOpenIdService, { 'steam.returnUrl': RETURN });
	sent = null;
	valid = true;
	// Stands in for Steam's check_authentication.
	globalThis.fetch = async (url, options) => {
		sent = options.body.toString();
		return { ok: true, text: async () => `ns:http://specs.openid.net/auth/2.0\nis_valid:${valid}\n` };
	};
});

afterEach(() => {
	globalThis.fetch = realFetch;
});

describe('SteamOpenIdService', () => {
	it('answers the SteamID64 for an answer Steam confirms', async () => {
		const response = await service.verify('c', answer());
		assert.equal(response.success, true);
		assert.deepEqual(response.results, { externalType: 'steam', externalId: '76561197960287930' });
		assert.match(sent, /openid\.mode=check_authentication/);
	});

	it('refuses an answer Steam does not confirm', async () => {
		valid = false;
		assert.equal((await service.verify('c', answer())).success, false);
	});

	it('refuses the same answer twice', async () => {
		const once = answer({ 'openid.response_nonce': nonce('replay') });
		assert.equal((await service.verify('c', once)).success, true);
		assert.equal((await service.verify('c', once)).success, false);
	});

	it('refuses an answer for another site, an old one, and one that is not from Steam', async () => {
		assert.equal((await service.verify('c', answer({ 'openid.return_to': 'https://other.example/', 'openid.response_nonce': nonce('b') }))).success, false);
		assert.equal((await service.verify('c', answer({ 'openid.response_nonce': '2020-01-01T00:00:00Zold' }))).success, false);
		assert.equal((await service.verify('c', answer({ 'openid.op_endpoint': 'https://evil.example/', 'openid.response_nonce': nonce('c') }))).success, false);
	});

	it('accepts the return url with the browser\'s state', async () => {
		const returnTo = `${RETURN}?state=0123456789abcdef0123456789abcdef`;
		assert.equal((await service.verify('c', answer({ 'openid.return_to': returnTo, 'openid.response_nonce': nonce('state') }))).success, true);
	});

	it('refuses a return url with anything else added', async () => {
		const state = '0123456789abcdef0123456789abcdef';
		const refused = [
			`${RETURN}?state=${state}&x=1`,
			`${RETURN}?x=1&state=${state}`,
			`${RETURN}?state=short`,
			`${RETURN}?other=${state}`,
			`${RETURN}/x?state=${state}`,
			`${RETURN}#state=${state}`
		];
		for (const [ index, returnTo ] of refused.entries())
			assert.equal((await service.verify('c', answer({ 'openid.return_to': returnTo, 'openid.response_nonce': nonce(`extra${index}`) }))).success, false, returnTo);
	});

	it('appends the state with & when the return url has a query', async () => {
		service = setup(SteamOpenIdService, { 'steam.returnUrl': `${RETURN}?app=1` });
		const state = '0123456789abcdef0123456789abcdef';
		assert.equal((await service.verify('c', answer({ 'openid.return_to': `${RETURN}?app=1&state=${state}`, 'openid.response_nonce': nonce('query') }))).success, true);
		assert.equal((await service.verify('c', answer({ 'openid.return_to': `${RETURN}?app=1?state=${state}`, 'openid.response_nonce': nonce('query2') }))).success, false);
	});
});

describe('SteamOpenIdService nonces', () => {
	it('does not record a nonce Steam refused, so the real answer still works', async () => {
		const shared = nonce('forged');
		valid = false;
		assert.equal((await service.verify('c', answer({ 'openid.response_nonce': shared }))).success, false);
		assert.equal(service._nonces.size, 0);
		valid = true;
		assert.equal((await service.verify('c', answer({ 'openid.response_nonce': shared }))).success, true);
	});

	it('does not record a nonce when asking Steam fails', async () => {
		globalThis.fetch = async () => { throw new Error('network down'); };
		assert.equal((await service.verify('c', answer({ 'openid.response_nonce': nonce('down') }))).success, false);
		assert.equal(service._nonces.size, 0);
		assert.equal(service._noncesPending.size, 0);
	});

	it('refuses a nonce that is still being checked', async () => {
		let release;
		globalThis.fetch = () => new Promise(resolve => { release = () => resolve({ ok: true, text: async () => 'is_valid:true\n' }); });
		const same = answer({ 'openid.response_nonce': nonce('race') });
		const first = service.verify('c', same);
		await new Promise(resolve => setImmediate(resolve));
		assert.equal((await service.verify('c', same)).success, false);
		release();
		assert.equal((await first).success, true);
	});

	it('refuses new sign-ins while the record is full, rather than forgetting a nonce', async () => {
		service._noncesMax = 2;
		assert.equal((await service.verify('c', answer({ 'openid.response_nonce': nonce('one') }))).success, true);
		assert.equal((await service.verify('c', answer({ 'openid.response_nonce': nonce('two') }))).success, true);
		assert.equal((await service.verify('c', answer({ 'openid.response_nonce': nonce('three') }))).success, false);
		assert.equal(service._nonces.size, 2);
	});

	it('gives the request to Steam a timeout', async () => {
		let signal = null;
		globalThis.fetch = async (url, options) => { signal = options.signal; return { ok: true, text: async () => 'is_valid:true\n' }; };
		await service.verify('c', answer({ 'openid.response_nonce': nonce('timeout') }));
		assert.ok(signal instanceof AbortSignal);
	});
});
