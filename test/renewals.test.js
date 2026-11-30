import assert from 'node:assert/strict';
import { beforeEach, describe, it } from 'node:test';

import RenewalsService from '../renewals/index.js';
import { setup } from './helpers.js';

let service;
let records;
let users;

const ok = (results) => ({ success: true, results });

beforeEach(() => {
	service = setup(RenewalsService, {});
	records = new Map();
	users = new Map([
		[ 'u1', { id: 'u1' } ],
		[ 'retired', { id: 'retired', mergedInto: 'u1' } ]
	]);
	// Stand in for the renewals repository, the users repository and the accounts service.
	service._repositoryRenewals = {
		create: async (correlationId, record) => { records.set(record.id, { ...record }); return ok(record); },
		fetch: async (correlationId, id) => ok(records.get(id) ?? null),
		delete: async (correlationId, id) => ok(records.delete(id))
	};
	service._repositoryUsers = { fetch: async (correlationId, id) => ok(users.get(id) ?? null) };
	service._serviceAccounts = {
		currentUser: async (correlationId, user) => ok(user.mergedInto ? users.get(user.mergedInto) : user)
	};
});

const issue = async (user = users.get('u1')) => (await service.issue('c', user)).results.renewal;

describe('RenewalsService', () => {
	it('issues a key that lasts 30 days, storing only a hash of its secret', async () => {
		const response = await service.issue('c', users.get('u1'));
		assert.equal(response.success, true);
		assert.match(response.results.renewal, /^[0-9a-f]{32}\.[0-9a-f]{64}$/);
		const days = (response.results.renewalExpiresAt - Date.now()) / (24 * 60 * 60 * 1000);
		assert.ok((days > 29.9) && (days <= 30));

		const [ id, secret ] = response.results.renewal.split('.');
		const record = records.get(id);
		assert.equal(record.userId, 'u1');
		assert.notEqual(record.hash, secret);
		assert.equal(JSON.stringify(record).includes(secret), false);
	});

	it('trades a key for its user and a new key, once', async () => {
		const renewal = await issue();

		const response = await service.renew('c', renewal);
		assert.equal(response.success, true);
		assert.deepEqual(response.results.user, { id: 'u1' });
		assert.notEqual(response.results.renewal, renewal);

		assert.equal((await service.renew('c', response.results.renewal)).success, true);
	});

	it('revokes the whole sign-in when a used key is presented again', async () => {
		const stolen = await issue();
		const first = (await service.renew('c', stolen)).results.renewal;
		const second = (await service.renew('c', first)).results.renewal;

		assert.equal((await service.renew('c', stolen)).success, false);
		assert.equal((await service.renew('c', second)).success, false);
		assert.equal((await service.renew('c', first)).success, false);
	});

	it('leaves other sign-ins of the same user alone', async () => {
		const stolen = await issue();
		const other = await issue();
		await service.renew('c', stolen);
		assert.equal((await service.renew('c', stolen)).success, false);
		assert.equal((await service.renew('c', other)).success, true);
	});

	it('keeps the family across renewals, and the used key until it would have expired', async () => {
		const renewal = await issue();
		const [ id ] = renewal.split('.');
		const next = (await service.renew('c', renewal)).results.renewal;
		const [ nextId ] = next.split('.');

		assert.equal(records.get(id).used, true);
		assert.equal(records.get(nextId).family, id);
	});

	it('does not count a forged secret for a used key as reuse', async () => {
		const renewal = await issue();
		const [ id ] = renewal.split('.');
		const next = (await service.renew('c', renewal)).results.renewal;
		assert.equal((await service.renew('c', `${id}.${'0'.repeat(64)}`)).success, false);
		assert.equal((await service.renew('c', next)).success, true);
	});

	it('revokes the sign-in when signing out with a used key', async () => {
		const renewal = await issue();
		const next = (await service.renew('c', renewal)).results.renewal;
		assert.equal((await service.revoke('c', renewal)).success, true);
		assert.equal((await service.renew('c', next)).success, false);
	});

	it('refuses the revocation record itself as a key', async () => {
		const renewal = await issue();
		await service.renew('c', renewal);
		await service.renew('c', renewal);
		const marker = [ ...records.values() ].find(record => record.revoked);
		assert.ok(marker);
		assert.equal((await service.renew('c', `${marker.id}.${'0'.repeat(64)}`)).success, false);
	});

	it('lets only one of two renewals with the same key through', async () => {
		const renewal = await issue();
		const answers = await Promise.all([ service.renew('c', renewal), service.renew('c', renewal) ]);
		assert.equal(answers.filter(answer => answer.success).length, 1);
	});

	it('refuses a forged, malformed or expired key', async () => {
		const renewal = await issue();
		const [ id ] = renewal.split('.');
		assert.equal((await service.renew('c', `${id}.${'0'.repeat(64)}`)).success, false);
		assert.equal((await service.renew('c', 'garbage')).success, false);
		assert.equal((await service.renew('c', null)).success, false);

		records.get(id).expiresAt = new Date(Date.now() - 1000);
		assert.equal((await service.renew('c', renewal)).success, false);
		assert.equal(records.has(id), false);
	});

	it('follows an account merged since the key was issued', async () => {
		const renewal = await issue(users.get('retired'));
		assert.deepEqual((await service.renew('c', renewal)).results.user, { id: 'u1' });
	});

	it('refuses a key whose user is gone', async () => {
		const renewal = await issue();
		users.delete('u1');
		assert.equal((await service.renew('c', renewal)).success, false);
	});

	it('revokes a key on sign-out, and answers the same for an unknown one', async () => {
		const renewal = await issue();
		assert.equal((await service.revoke('c', renewal)).success, true);
		assert.equal((await service.renew('c', renewal)).success, false);
		assert.equal((await service.revoke('c', renewal)).success, true);
		assert.equal((await service.revoke('c', 'garbage')).success, true);
	});

	it('does not revoke with only the id of someone else\'s key', async () => {
		const renewal = await issue();
		const [ id ] = renewal.split('.');
		await service.revoke('c', `${id}.${'f'.repeat(64)}`);
		assert.equal((await service.renew('c', renewal)).success, true);
	});

	it('answers a renewal again when the same client presents the used key within the grace window', async () => {
		const renewal = await issue();
		const lost = (await service.renew('c', renewal, 'browser')).results.renewal;

		const again = await service.renew('c', renewal, 'browser');
		assert.equal(again.success, true);
		assert.deepEqual(again.results.user, { id: 'u1' });
		assert.notEqual(again.results.renewal, lost);
		assert.equal([ ...records.values() ].some(record => record.revoked), false);

		const next = await service.renew('c', again.results.renewal, 'browser');
		assert.equal(next.success, true);
		assert.equal((await service.renew('c', next.results.renewal, 'browser')).success, true);
	});

	it('answers a second lost renewal within the grace window too', async () => {
		const renewal = await issue();
		await service.renew('c', renewal, 'browser');
		await service.renew('c', renewal, 'browser');
		const third = await service.renew('c', renewal, 'browser');
		assert.equal(third.success, true);
		assert.equal((await service.renew('c', third.results.renewal, 'browser')).success, true);
	});

	it('revokes the sign-in when the successor retired by a renewal within the grace window is used', async () => {
		const renewal = await issue();
		const retired = (await service.renew('c', renewal, 'browser')).results.renewal;
		const kept = (await service.renew('c', renewal, 'browser')).results.renewal;

		assert.equal((await service.renew('c', retired, 'browser')).success, false);
		assert.equal((await service.renew('c', kept, 'browser')).success, false);
	});

	it('revokes the sign-in when a used key is presented again after the grace window', async () => {
		const renewal = await issue();
		const [ id ] = renewal.split('.');
		const next = (await service.renew('c', renewal, 'browser')).results.renewal;
		records.get(id).usedAt = new Date(Date.now() - (121 * 1000));

		assert.equal((await service.renew('c', renewal, 'browser')).success, false);
		assert.equal((await service.renew('c', next, 'browser')).success, false);
	});

	it('revokes the sign-in when a used key is presented again within the grace window after its successor was used', async () => {
		const renewal = await issue();
		const next = (await service.renew('c', renewal, 'browser')).results.renewal;
		const after = (await service.renew('c', next, 'browser')).results.renewal;

		assert.equal((await service.renew('c', renewal, 'browser')).success, false);
		assert.equal((await service.renew('c', after, 'browser')).success, false);
	});

	it('revokes the sign-in when another client presents the used key within the grace window', async () => {
		const renewal = await issue();
		const next = (await service.renew('c', renewal, 'browser')).results.renewal;

		assert.equal((await service.renew('c', renewal, 'elsewhere')).success, false);
		assert.equal((await service.renew('c', next, 'browser')).success, false);
	});

	it('has no grace window when auth.renewal.graceSeconds is 0', async () => {
		service = Object.assign(setup(RenewalsService, { 'auth.renewal.graceSeconds': 0 }), {
			_repositoryRenewals: service._repositoryRenewals,
			_repositoryUsers: service._repositoryUsers,
			_serviceAccounts: service._serviceAccounts
		});
		const renewal = await issue();
		const [ id ] = renewal.split('.');
		await service.renew('c', renewal, 'browser');
		records.get(id).usedAt = new Date(Date.now() - 1);
		assert.equal((await service.renew('c', renewal, 'browser')).success, false);
	});

	it('does not retire the successor when the renewal within the grace window cannot issue a key', async () => {
		const renewal = await issue();
		const next = (await service.renew('c', renewal, 'browser')).results.renewal;
		const create = service._repositoryRenewals.create;
		const [ nextId ] = next.split('.');
		service._repositoryRenewals.create = async (correlationId, record) => ((record.id === nextId) ? create(correlationId, record) : { success: false });

		assert.equal((await service.renew('c', renewal, 'browser')).success, false);
		service._repositoryRenewals.create = create;
		assert.equal((await service.renew('c', next, 'browser')).success, true);
	});

	it('keeps an unused key when its renewal cannot issue the next one', async () => {
		const renewal = await issue();
		const create = service._repositoryRenewals.create;
		service._repositoryRenewals.create = async (correlationId, record) => (record.hash && !record.used && (record.id !== renewal.split('.')[0]) ? { success: false } : create(correlationId, record));

		assert.equal((await service.renew('c', renewal, 'browser')).success, false);
		service._repositoryRenewals.create = create;
		assert.equal((await service.renew('c', renewal, 'browser')).success, true);
	});

	it('keeps a key for auth.renewal.days', async () => {
		service = Object.assign(setup(RenewalsService, { 'auth.renewal.days': 7 }), { _repositoryRenewals: service._repositoryRenewals });
		const response = await service.issue('c', users.get('u1'));
		const days = (response.results.renewalExpiresAt - Date.now()) / (24 * 60 * 60 * 1000);
		assert.ok((days > 6.9) && (days <= 7));
	});
});
