// Security checkpoint for every route the plugin registers, run against a Strapi 5 test app
// that has the plugin enabled. Do not run it against production: it creates and deletes
// an entry, two admin users and a role.
//
// node tests/security.mjs --url http://localhost:1337 --email <super admin email> --password <password>
//
// Each route in server/routes/index.js must have a sample request in SAMPLE_REQUESTS below,
// so a new route fails this check until it is covered. For every route it checks that:
// - an anonymous client is refused (401),
// - an admin without content-manager permissions is refused (403),
// - an Author (who may only edit their own entries) cannot read or change another admin's entry,
// - malformed ids and unknown content types do not crash the server or touch data,
// - responses never carry private fields such as password hashes or reset tokens.

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseArgs } from 'node:util';
import routes from '../server/routes/index.js';

const SAMPLE_REQUESTS = {
  'POST /bulk-update': ({ contentType, documentId, field, value }) => ({
    contentType,
    updates: [{ id: documentId, data: { [field]: value } }],
    publish: true,
  }),
  'POST /get-populated': ({ contentType, documentId }) => ({ contentType, documentIds: [documentId] }),
};

const PRIVATE_FIELDS = new Set(['password', 'resetPasswordToken', 'registrationToken']);

const { values: options } = parseArgs({
  options: {
    url: { type: 'string', default: 'http://localhost:1337' },
    email: { type: 'string' },
    password: { type: 'string' },
  },
});

const request = async (method, path, body, token) => {
  const headers = { 'Content-Type': 'application/json' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const response = await fetch(options.url + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, text, body: text ? JSON.parse(text) : null };
};

const findPrivateField = (value) => {
  if (!value || typeof value !== 'object') {
    return undefined;
  }
  for (const [key, child] of Object.entries(value)) {
    if (PRIVATE_FIELDS.has(key) && child !== undefined) {
      return key;
    }
    const found = findPrivateField(child);
    if (found) {
      return found;
    }
  }
  return undefined;
};

// A collection type with a string field, so the check needs no knowledge of the app.
const findTestContentType = async (token) => {
  const contentTypes = (await request('GET', '/content-manager/content-types', undefined, token)).body.data;
  for (const contentType of contentTypes) {
    const stringField = Object.entries(contentType.attributes).find(([, attribute]) => attribute.type === 'string');
    if (contentType.uid.startsWith('api::') && contentType.kind === 'collectionType' && stringField) {
      return { contentType: contentType.uid, field: stringField[0] };
    }
  }
  throw new Error('The app needs an api:: collection type with a string field');
};

const createAdmin = async (superAdminToken, roleId) => {
  const email = `bulk-editor-check-${randomUUID()}@example.com`;
  const invite = await request('POST', '/admin/users', { firstname: 'Check', lastname: 'User', email, roles: [roleId] }, superAdminToken);
  const registration = await request('POST', '/admin/register', {
    registrationToken: invite.body.data.registrationToken,
    userInfo: { firstname: 'Check', lastname: 'User', password: `Check-${randomUUID()}` },
  });
  return { id: invite.body.data.id, token: registration.body.data.token };
};

const superAdminToken = (await request('POST', '/admin/login', { email: options.email, password: options.password })).body.data.token;
const { contentType, field } = await findTestContentType(superAdminToken);
const entryPath = `/content-manager/collection-types/${contentType}`;
const marker = `private-${randomUUID()}`;
const entry = await request('POST', entryPath, { [field]: marker }, superAdminToken);
const documentId = entry.body.data.documentId;

const roles = (await request('GET', '/admin/roles', undefined, superAdminToken)).body.data;
const emptyRole = (await request('POST', '/admin/roles', { name: `Bulk editor check ${randomUUID()}`, description: 'No permissions' }, superAdminToken)).body.data;
const author = await createAdmin(superAdminToken, roles.find((role) => role.code === 'strapi-author').id);
const noAccess = await createAdmin(superAdminToken, emptyRole.id);

const entryIsUnchanged = async () => {
  const current = await request('GET', `${entryPath}/${documentId}`, undefined, superAdminToken);
  assert.equal(current.body.data[field], marker, 'the entry was changed');
};

let failures = 0;

const check = async (name, test) => {
  try {
    await test();
    console.log(`PASS ${name}`);
  } catch (error) {
    failures += 1;
    console.log(`FAIL ${name}: ${error.message}`);
  }
};

try {
  for (const route of routes) {
    const key = `${route.method} ${route.path}`;
    const sample = SAMPLE_REQUESTS[key];
    const path = `/bulk-editor${route.path}`;
    const valid = { contentType, documentId, field, value: 'changed-by-check' };

    if (!sample) {
      await check(key, () => assert.fail('no sample request in SAMPLE_REQUESTS'));
      continue;
    }

    await check(`${key}: anonymous client is refused`, async () => {
      assert.equal((await request(route.method, path, sample(valid))).status, 401);
      await entryIsUnchanged();
    });

    await check(`${key}: admin without permissions is refused`, async () => {
      assert.equal((await request(route.method, path, sample(valid), noAccess.token)).status, 403);
      await entryIsUnchanged();
    });

    await check(`${key}: Author cannot read or change another admin's entry`, async () => {
      const response = await request(route.method, path, sample(valid), author.token);
      assert.ok(!response.text.includes(marker), 'the response leaks the entry');
      await entryIsUnchanged();
    });

    await check(`${key}: malformed ids are handled`, async () => {
      const response = await request(route.method, path, sample({ ...valid, documentId: { $ne: null } }), superAdminToken);
      assert.ok(response.status < 500, `status ${response.status}`);
      assert.ok(!response.text.includes(marker), 'the response leaks the entry');
      await entryIsUnchanged();
    });

    await check(`${key}: unknown content type is a bad request`, async () => {
      const response = await request(route.method, path, sample({ ...valid, contentType: 'api::missing.missing' }), superAdminToken);
      assert.equal(response.status, 400);
    });

    await check(`${key}: super admin succeeds without private fields in the response`, async () => {
      const response = await request(route.method, path, sample(valid), superAdminToken);
      assert.ok(response.status < 300, `status ${response.status}`);
      assert.equal(findPrivateField(response.body), undefined, 'private field in the response');
      await request('PUT', `${entryPath}/${documentId}`, { [field]: marker }, superAdminToken);
    });
  }
} finally {
  await request('DELETE', `${entryPath}/${documentId}`, undefined, superAdminToken);
  await request('DELETE', `/admin/users/${author.id}`, undefined, superAdminToken);
  await request('DELETE', `/admin/users/${noAccess.id}`, undefined, superAdminToken);
  await request('DELETE', `/admin/roles/${emptyRole.id}`, undefined, superAdminToken);
}

process.exitCode = failures ? 1 : 0;
