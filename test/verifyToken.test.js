// Needs --experimental-test-module-mocks (set in the package test script):
// verifyToken calls getAuth().verifyIdToken, so firebase-admin has to be stubbed.
// namedExports, not exports: CI runs Node 22, which ignores `exports` and mocks
// the module with no exports at all. Node 24 warns that it is deprecated.
import assert from 'node:assert/strict';
import { afterEach, describe, it, mock } from 'node:test';

mock.module('firebase-admin/app', { namedExports: { initializeApp: () => {}, cert: () => ({}) } });
mock.module('firebase-admin/auth', {
	namedExports: { getAuth: () => ({ verifyIdToken: async () => ({ uid: 'uid-1' }) }) }
});

await import('@thzero/library_common/utility/string.js');
const LibraryMomentUtility = (await import('@thzero/library_common/utility/moment.js')).default;
LibraryMomentUtility.initDateTime();

const FirebaseAuthAdminService = (await import('../auth/index.js')).default;

const inject = (target, name, value) => {
	Object.defineProperty(target, name, { value, writable: true, configurable: true });
	return target;
};

// Returns the service plus the list of exceptions its logger saw, so a swallowed
// throw shows up as a test failure rather than as a quiet null.
const newService = (serviceUsers) => {
	const exceptions = [];
	const service = new FirebaseAuthAdminService();
	inject(service, '_logger', {
		debug() {}, info() {}, info2() {}, warn() {}, error() {}, fatal() {}, trace() {},
		exception(clazz, method, err) { exceptions.push(`${err.constructor.name}: ${err.message}`); }
	});
	inject(service, '_config', { get: () => ({ claims: { useDefault: false } }) });
	service._serviceUsers = serviceUsers;
	return { service, exceptions };
};

// library_server_repository_mongo/baseUser.js:43 sets success = (results !== null),
// so a user who is not in the database yet comes back as a FAILED response.
const notFound = { success: false, results: null, correlationId: 'cid' };

// what updateFromExternal returns after writing the document
// (library_server_repository_mongo/baseUser.js:149-151) - no plan join
const created = { success: true, results: { id: 'uid-1', roles: [ 'user' ], claims: [ 'user' ] }, correlationId: 'cid' };

// what fetchByExternalId returns for someone already there - plan joined on
// (library_server_repository_mongo/baseUser.js:45-51)
const existing = { success: true, results: { id: 'uid-1', roles: [ 'user' ], claims: [ 'user' ], plan: { id: 'free' } }, correlationId: 'cid' };

describe('verifyToken', () => {
	// Regression: the lookup reports "not found" as a failure, so the branch that
	// creates the user was entered with userResponse.results === null. After the
	// create succeeded, the lines below still read userResponse, dereferenced that
	// null, and the outer catch swallowed the TypeError - a user authenticating for
	// the first time was written to the database and still returned unauthenticated.
	it('admits a user it had to create', async () => {
		let updates = 0;
		const { service, exceptions } = newService({
			async fetchByExternalId() { return notFound; },
			async update() { updates++; return created; }
		});

		const results = await service.verifyToken('cid', 'token');

		assert.deepEqual(exceptions, [], 'nothing was thrown and swallowed');
		assert.ok(results, 'verifyToken did not return null');
		assert.equal(results.success, true);
		assert.equal(results.user.id, 'uid-1');
		assert.deepEqual(results.claims, [ 'user' ]);
		assert.equal(updates, 1, 'the user was created exactly once');
	});

	it('does not admit anyone when the create fails', async () => {
		const { service, exceptions } = newService({
			async fetchByExternalId() { return notFound; },
			async update() { return { success: false, results: null }; }
		});
		const results = await service.verifyToken('cid', 'token');
		assert.deepEqual(exceptions, []);
		assert.equal(results.success, false);
		assert.equal(results.user, null);
	});

	it('does not admit anyone when the create reports success but hands back nothing', async () => {
		const { service, exceptions } = newService({
			async fetchByExternalId() { return notFound; },
			async update() { return { success: true, results: null }; }
		});
		const results = await service.verifyToken('cid', 'token');
		assert.deepEqual(exceptions, []);
		assert.equal(results.success, false);
		assert.equal(results.user, null);
	});

	it('uses the lookup for an existing user, keeping the plan join', async () => {
		let updates = 0;
		const { service, exceptions } = newService({
			async fetchByExternalId() { return existing; },
			async update() { updates++; throw new Error('must not be called'); }
		});

		const results = await service.verifyToken('cid', 'token');

		assert.deepEqual(exceptions, []);
		assert.equal(results.success, true);
		assert.deepEqual(results.user.plan, { id: 'free' }, 'the plan the lookup joined survives');
		assert.equal(updates, 0, 'no write for someone already there');
	});

	it('caches the result it just built', async () => {
		let lookups = 0;
		const { service } = newService({
			async fetchByExternalId() { lookups++; return existing; },
			async update() { throw new Error('must not be called'); }
		});
		const first = await service.verifyToken('cid', 'token');
		const second = await service.verifyToken('cid', 'token');
		assert.equal(lookups, 1, 'the second call came from the token cache');
		assert.deepEqual(second, first);
	});
});

describe('the token cache time', () => {
	const lookupsFor = async (configAuth, calls) => {
		let lookups = 0;
		const { service } = newService({
			async fetchByExternalId() { lookups++; return existing; },
			async update() { throw new Error('must not be called'); }
		});
		inject(service, '_config', { get: () => configAuth });
		for (let i = 0; i < calls; i++)
			await service.verifyToken('cid', 'token');
		service._cacheTokensSweepStop();
		return { lookups, service };
	};

	it('verifies every request when auth.cacheTtl is 0', async () => {
		const { lookups, service } = await lookupsFor({ claims: { useDefault: false }, cacheTtl: 0 }, 3);
		assert.equal(lookups, 3);
		assert.equal(service._cacheTokens.size, 0);
	});

	it('uses auth.cacheTtl when set', async () => {
		const { service } = await lookupsFor({ claims: { useDefault: false }, cacheTtl: 1000 }, 1);
		const entry = service._cacheTokens.get('token');
		const remaining = entry.expiresAt - LibraryMomentUtility.getTimestamp();
		assert.ok((remaining > 0) && (remaining <= 1000), `remaining ${remaining}`);
	});

	it('falls back to five minutes for a missing or invalid value', async () => {
		for (const cacheTtl of [ undefined, -1, 'soon' ]) {
			const { service } = await lookupsFor({ claims: { useDefault: false }, cacheTtl }, 1);
			assert.equal(service._cacheTokensTtlMs(), 5 * 60 * 1000);
		}
	});

	it('invalidateAll empties the cache', async () => {
		const { lookups, service } = await lookupsFor({ claims: { useDefault: false } }, 2);
		assert.equal(lookups, 1);
		service.invalidateAll();
		assert.equal(service._cacheTokens.size, 0);
		assert.equal(service._cacheTokensByUid.size, 0);
	});
});

describe('the token cache', () => {
	const TTL = 5 * 60 * 1000;

	afterEach(() => {
		mock.timers.reset();
	});

	// A page load fires several requests carrying the same fresh token at once.
	it('shares one verification between concurrent requests with the same token', async () => {
		let lookups = 0;
		let release;
		const gate = new Promise((resolve) => { release = resolve; });
		const { service } = newService({
			async fetchByExternalId() { lookups++; await gate; return existing; },
			async update() { throw new Error('must not be called'); }
		});

		const pending = Promise.all([ service.verifyToken('a', 'token'), service.verifyToken('b', 'token'), service.verifyToken('c', 'token') ]);
		assert.equal(service._cacheTokensPending.size, 1);
		release();
		const results = await pending;

		assert.equal(lookups, 1);
		assert.deepEqual(results[1], results[0]);
		assert.deepEqual(results[2], results[0]);
		assert.notEqual(results[1], results[0], 'each caller gets its own copy');
		assert.equal(service._cacheTokensPending.size, 0, 'nothing left in flight');
	});

	it('shares a failed verification too, and caches nothing from it', async () => {
		const { service } = newService({
			async fetchByExternalId() { return notFound; },
			async update() { return { success: false, results: null }; }
		});
		const results = await Promise.all([ service.verifyToken('a', 'token'), service.verifyToken('b', 'token') ]);
		assert.equal(results[0].success, false);
		assert.equal(results[1].success, false);
		assert.equal(service._cacheTokens.size, 0);
		assert.equal(service._cacheTokensPending.size, 0);
	});

	// Regression: an entry was only removed when its exact token was presented
	// again. Firebase rotates tokens hourly, so old ones never were, and the map
	// gained one entry per user per hour for the life of the process.
	it('sweeps an expired entry on the timer without the token being presented again', async () => {
		mock.timers.enable({ apis: [ 'Date', 'setInterval' ], now: 1_000_000 });
		const { service } = newService({
			async fetchByExternalId() { return existing; },
			async update() { throw new Error('must not be called'); }
		});

		await service.verifyToken('cid', 'token');
		assert.equal(service._cacheTokens.size, 1);
		assert.notEqual(service._cacheTokensSweepHandle, null, 'the sweep starts with the first entry');

		mock.timers.tick(TTL);
		assert.equal(service._cacheTokens.size, 1, 'still inside the ttl at the first tick');

		mock.timers.tick(TTL);
		assert.equal(service._cacheTokens.size, 0);
		assert.equal(service._cacheTokensSweepHandle, null, 'and the timer stops once the cache is empty');
	});

	it('drops the oldest entries past the ceiling', async () => {
		const { service } = newService({
			async fetchByExternalId() { return existing; },
			async update() { throw new Error('must not be called'); }
		});
		service._cacheTokensMax = 2;

		await service.verifyToken('cid', 'token-1');
		await service.verifyToken('cid', 'token-2');
		await service.verifyToken('cid', 'token-3');

		assert.equal(service._cacheTokens.size, 2);
		assert.equal(service._cacheTokens.has('token-1'), false);
		assert.equal(service._cacheTokens.has('token-3'), true);
	});

	it('reads without a lock', async () => {
		const { service } = newService({
			async fetchByExternalId() { return existing; },
			async update() { throw new Error('must not be called'); }
		});
		await service.verifyToken('cid', 'token');
		assert.equal(service._mutexCache, undefined);
	});

	it('cleanup stops the sweep timer', async () => {
		mock.timers.enable({ apis: [ 'setInterval' ] });
		const { service } = newService({
			async fetchByExternalId() { return existing; },
			async update() { throw new Error('must not be called'); }
		});
		await service.verifyToken('cid', 'token');
		assert.notEqual(service._cacheTokensSweepHandle, null);

		const response = await service.cleanup('cid');
		assert.equal(service._hasSucceeded(response), true);
		assert.equal(service._cacheTokensSweepHandle, null);
	});
});

describe('verifyToken, revoked or deleted users', () => {
	for (const code of [ 'auth/user-not-found', 'auth/user-disabled', 'auth/id-token-revoked' ]) {
		it(`refuses ${code} without creating a record`, async () => {
			let updates = 0;
			const { service } = newService({
				async fetchByExternalId() { return notFound; },
				async update() { updates++; return created; }
			});
			service._auth = () => ({ verifyIdToken: async () => { throw Object.assign(new Error(code), { code }); } });
			const results = await service.verifyToken('cid', `token-${code}`);
			assert.equal(results.success, false);
			assert.equal(updates, 0);
		});
	}

	it('asks firebase to check for revocation', async () => {
		let checkRevoked;
		const { service } = newService({ async fetchByExternalId() { return existing; } });
		service._auth = () => ({ verifyIdToken: async (token, check) => { checkRevoked = check; return { uid: 'uid-1' }; } });
		await service.verifyToken('cid', 'token-check');
		assert.equal(checkRevoked, true);
	});
});
