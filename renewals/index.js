import { Buffer } from 'node:buffer';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

import LibraryServerConstants from '@thzero/library_server/constants.js';

import Service from '@thzero/library_server/service/index.js';

import Constants from '../constants.js';

const DEFAULT_DAYS = 30;
const DEFAULT_GRACE_SECONDS = 120;
// A renewal key: '<id>.<secret>', both hex.
const KEY = /^([0-9a-f]{32})\.([0-9a-f]{64})$/;

// Renewal keys, so a browser stays signed in past its short-lived login token. A browser sign-in
// gets one beside its token (issue); before the token expires, or on a later visit after it has,
// the browser trades the key for a new token and a new key (renew); signing out deletes it
// (revoke). A key works once: each renewal replaces it, and the used key is kept, marked used, until
// it would have expired. A used key presented again means it was copied, so every key of that
// sign-in (its family) is revoked, the copy that renewed first included. A key unused for
// auth.renewal.days (30 by default) expires. Only a hash of the key's secret is stored.
// The one exception is a lost answer: a used key presented again by the same client (the same
// [client] passed to renew) within auth.renewal.graceSeconds (120 by default) of its use, while the
// key it was traded for is still unused, is traded again. That successor is retired, so presenting
// it later revokes the sign-in like any used key.
//
// Needs the renewals repository (REPOSITORY_AUTH_RENEWALS) to have create(correlationId,
// { id, userId, hash, expiresAt, family, used, usedAt, successor, clientHash, retired, revoked }),
// which stores the record as given,
// fetch(correlationId, id) and delete(correlationId, id), which answers whether it deleted; the
// users repository (REPOSITORY_USERS); and the accounts service
// (SERVICE_AUTH_ACCOUNTS) for the user a key belongs to now (an account merged since is followed to
// the one it was merged into).
class RenewalsService extends Service {
	constructor() {
		super();

		this._repositoryRenewals = null;
		this._repositoryUsers = null;
		this._serviceAccounts = null;
	}

	async init(injector) {
		await super.init(injector);

		this._repositoryRenewals = this._injector.getService(Constants.InjectorKeys.REPOSITORY_AUTH_RENEWALS);
		this._repositoryUsers = this._injector.getService(LibraryServerConstants.InjectorKeys.REPOSITORY_USERS);
		this._serviceAccounts = this._injector.getService(Constants.InjectorKeys.SERVICE_AUTH_ACCOUNTS);
	}

	// A new renewal key for [user]: { renewal, renewalExpiresAt }. [family] is the id of the first key
	// of the sign-in it renews; a new sign-in starts its own.
	async issue(correlationId, user, family = null) {
		try {
			if (!user?.id)
				return this._error('RenewalsService', 'issue', 'No user to issue a renewal key for.', null, null, null, correlationId);

			const id = randomBytes(16).toString('hex');
			const secret = randomBytes(32).toString('hex');
			const expiresAt = this._expiresAt();
			const createResponse = await this._repositoryRenewals.create(correlationId, { id, userId: user.id, hash: this._hash(secret), expiresAt, family: family ?? id });
			if (this._hasFailed(createResponse))
				return createResponse;

			return this._successResponse({ renewal: `${id}.${secret}`, renewalExpiresAt: expiresAt.getTime() }, correlationId);
		}
		catch (err) {
			return this._error('RenewalsService', 'issue', null, err, null, null, correlationId);
		}
	}

	// Trades [renewal] for the user it belongs to and a new key: { user, renewal, renewalExpiresAt }.
	// The old key stops working. Refuses a key that's unknown, used, expired or forged. A used key
	// presented again means it was copied: every key of its sign-in is revoked, so whichever copy
	// renewed first stops working too, unless it is the same [client] (its User-Agent, say) asking
	// again within the grace window. Only a hash of [client] is kept; without one there's no grace.
	async renew(correlationId, renewal, client = null) {
		try {
			const parsed = KEY.exec(String(renewal ?? ''));
			if (!parsed)
				return this._refused(correlationId);
			const [ , id, secret ] = parsed;

			const fetchResponse = await this._repositoryRenewals.fetch(correlationId, id);
			const record = this._hasSucceeded(fetchResponse) ? fetchResponse.results : null;
			if (!record || record.revoked || !this._matches(secret, record.hash))
				return this._refused(correlationId);
			const family = record.family ?? id;
			if (record.used) {
				if (this._withinGrace(record, client))
					return await this._renewAgain(correlationId, record, family);
				return await this._reused(correlationId, family, record.userId);
			}
			if (new Date(record.expiresAt).getTime() <= Date.now()) {
				await this._repositoryRenewals.delete(correlationId, id);
				return this._refused(correlationId);
			}
			if (await this._familyRevoked(correlationId, family)) {
				await this._repositoryRenewals.delete(correlationId, id);
				return this._refused(correlationId);
			}

			// Whoever deletes it uses it: two renewals with the same key can't both succeed.
			const deleteResponse = await this._repositoryRenewals.delete(correlationId, id);
			if (this._hasFailed(deleteResponse) || !deleteResponse.results)
				return this._refused(correlationId);
			const unused = { id, userId: record.userId, hash: record.hash, expiresAt: record.expiresAt, family };

			const userResponse = await this._user(correlationId, record.userId);
			if (this._hasFailed(userResponse) || !userResponse.results) {
				await this._repositoryRenewals.create(correlationId, unused);
				return this._refused(correlationId);
			}
			const user = userResponse.results;

			const issueResponse = await this.issue(correlationId, user, family);
			if (this._hasFailed(issueResponse)) {
				await this._repositoryRenewals.create(correlationId, unused);
				return issueResponse;
			}

			const usedResponse = await this._repositoryRenewals.create(correlationId, {
				...unused,
				used: true,
				usedAt: new Date(),
				successor: this._id(issueResponse.results.renewal),
				clientHash: client ? this._hash(String(client)) : null
			});
			if (this._hasFailed(usedResponse))
				return usedResponse;

			return this._successResponse({ user, ...issueResponse.results }, correlationId);
		}
		catch (err) {
			return this._error('RenewalsService', 'renew', null, err, null, null, correlationId);
		}
	}

	// Deletes [renewal], on sign-out. Succeeds whether or not the key was known, so the answer
	// says nothing about it.
	async revoke(correlationId, renewal) {
		try {
			const parsed = KEY.exec(String(renewal ?? ''));
			if (parsed) {
				const [ , id, secret ] = parsed;
				const fetchResponse = await this._repositoryRenewals.fetch(correlationId, id);
				const record = this._hasSucceeded(fetchResponse) ? fetchResponse.results : null;
				if (record && !record.revoked && this._matches(secret, record.hash)) {
					if (record.used)
						await this._revokeFamily(correlationId, record.family ?? id, record.userId);
					else
						await this._repositoryRenewals.delete(correlationId, id);
				}
			}
			return this._success(correlationId);
		}
		catch (err) {
			return this._error('RenewalsService', 'revoke', null, err, null, null, correlationId);
		}
	}

	_days() {
		const days = Number(this._config.get('auth.renewal.days') ?? DEFAULT_DAYS);
		return (Number.isFinite(days) && (days > 0)) ? days : DEFAULT_DAYS;
	}

	_expiresAt() {
		return new Date(Date.now() + (this._days() * 24 * 60 * 60 * 1000));
	}

	async _familyRevoked(correlationId, family) {
		const fetchResponse = await this._repositoryRenewals.fetch(correlationId, this._familyRevokedId(family));
		return this._hasSucceeded(fetchResponse) && !!fetchResponse.results?.revoked;
	}

	_familyRevokedId(family) {
		return createHash('sha256').update(`revoked:${family}`).digest('hex').slice(0, 32);
	}

	_graceSeconds() {
		const seconds = Number(this._config.get('auth.renewal.graceSeconds') ?? DEFAULT_GRACE_SECONDS);
		return (Number.isFinite(seconds) && (seconds >= 0)) ? seconds : DEFAULT_GRACE_SECONDS;
	}

	_hash(secret) {
		return createHash('sha256').update(secret).digest('hex');
	}

	_id(renewal) {
		return String(renewal).split('.')[0];
	}

	_matches(secret, hash) {
		const actual = Buffer.from(this._hash(secret), 'hex');
		const expected = Buffer.from(String(hash ?? ''), 'hex');
		return (actual.length === expected.length) && timingSafeEqual(actual, expected);
	}

	_refused(correlationId) {
		return this._error('RenewalsService', 'renew', 'The renewal key is not valid; sign in again.', null, null, null, correlationId);
	}

	// The used key [record] again, within the grace window: the answer to its renewal was lost. Its
	// successor, still unused, is retired (presenting it later revokes the sign-in), and [record] is
	// traded for a new key instead. A successor already used means the key was copied after all.
	async _renewAgain(correlationId, record, family) {
		if (await this._familyRevoked(correlationId, family))
			return this._refused(correlationId);

		const successorResponse = await this._repositoryRenewals.fetch(correlationId, record.successor);
		const successor = this._hasSucceeded(successorResponse) ? successorResponse.results : null;
		if (!successor || successor.revoked)
			return this._refused(correlationId);
		if (successor.used)
			return await this._reused(correlationId, family, record.userId);

		const userResponse = await this._user(correlationId, record.userId);
		if (this._hasFailed(userResponse) || !userResponse.results)
			return this._refused(correlationId);
		const user = userResponse.results;

		const deleteResponse = await this._repositoryRenewals.delete(correlationId, successor.id);
		if (this._hasFailed(deleteResponse) || !deleteResponse.results)
			return this._refused(correlationId);
		const retired = { id: successor.id, userId: successor.userId, hash: successor.hash, expiresAt: successor.expiresAt, family };

		const issueResponse = await this.issue(correlationId, user, family);
		if (this._hasFailed(issueResponse)) {
			await this._repositoryRenewals.create(correlationId, retired);
			return issueResponse;
		}
		const retiredResponse = await this._repositoryRenewals.create(correlationId, { ...retired, used: true, retired: true });
		if (this._hasFailed(retiredResponse))
			return retiredResponse;

		const { _id, ...used } = record;
		await this._repositoryRenewals.delete(correlationId, record.id);
		const usedResponse = await this._repositoryRenewals.create(correlationId, { ...used, family, successor: this._id(issueResponse.results.renewal) });
		if (this._hasFailed(usedResponse))
			return usedResponse;

		this._logger.debug('RenewalsService', '_renewAgain', 'A renewal key was presented again within the grace window.', { family }, correlationId);
		return this._successResponse({ user, ...issueResponse.results }, correlationId);
	}

	async _reused(correlationId, family, userId) {
		this._logger.warn('RenewalsService', 'renew', 'A used renewal key was presented again; revoking its sign-in.', { family }, correlationId);
		await this._revokeFamily(correlationId, family, userId);
		return this._refused(correlationId);
	}

	// Revokes every key of [family]: the store can't look keys up by family, so a record under the
	// family's own id says it is revoked, and outlives any key the family still has.
	async _revokeFamily(correlationId, family, userId) {
		if (await this._familyRevoked(correlationId, family))
			return;
		await this._repositoryRenewals.create(correlationId, { id: this._familyRevokedId(family), userId, hash: '', expiresAt: this._expiresAt(), family, revoked: true });
	}

	_withinGrace(record, client) {
		if (!client || record.retired || !record.successor || !record.usedAt || !record.clientHash)
			return false;
		if ((Date.now() - new Date(record.usedAt).getTime()) > (this._graceSeconds() * 1000))
			return false;
		return this._matches(String(client), record.clientHash);
	}

	// The user [userId] is now: the account it was merged into, if it was.
	async _user(correlationId, userId) {
		const userResponse = await this._repositoryUsers.fetch(correlationId, userId);
		if (this._hasFailed(userResponse) || !userResponse.results)
			return userResponse;
		return await this._serviceAccounts.currentUser(correlationId, userResponse.results);
	}
}

export default RenewalsService;
