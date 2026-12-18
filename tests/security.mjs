// Security check against a running Strapi 5 app that has this plugin enabled.
// It makes an Author admin and one entry per admin, then checks who can read and edit what.
//
// node tests/security.mjs --url http://localhost:1337 --email <super admin email> --password <password>
//   --content-type api::article.article --field title
//
// The content type must be a collection type with a string field (--field).

import assert from 'node:assert/strict';
import { parseArgs } from 'node:util';

const { values: options } = parseArgs({
  options: {
    url: { type: 'string', default: 'http://localhost:1337' },
    email: { type: 'string' },
    password: { type: 'string' },
    'content-type': { type: 'string' },
    field: { type: 'string' },
  },
});

const contentType = options['content-type'];
const field = options.field;

const request = async (path, body, token) => {
  const headers = { 'Content-Type': 'application/json' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const response = await fetch(options.url + path, {
    method: body === undefined ? 'GET' : 'POST',
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : null };
};

const check = async (name, test) => {
  await test();
  console.log(`PASS ${name}`);
};

const createEntry = async (token, value) => {
  const response = await request(`/content-manager/collection-types/${contentType}`, { [field]: value }, token);
  assert.equal(response.status, 201, JSON.stringify(response.body));
  return response.body.data.documentId;
};

const bulkUpdate = (token, model, documentId, value, publish) =>
  request('/bulk-editor/bulk-update', { contentType: model, updates: [{ id: documentId, data: { [field]: value } }], publish }, token);

const superAdminToken = (await request('/admin/login', { email: options.email, password: options.password })).body.data.token;
const superAdminEntry = await createEntry(superAdminToken, 'original');

const roles = (await request('/admin/roles', undefined, superAdminToken)).body.data;
const authorRole = roles.find((role) => role.code === 'strapi-author');
const authorEmail = `bulk-editor-author-${Date.now()}@example.com`;
const invite = await request('/admin/users', { firstname: 'Bulk', lastname: 'Author', email: authorEmail, roles: [authorRole.id] }, superAdminToken);
const registration = await request('/admin/register', {
  registrationToken: invite.body.data.registrationToken,
  userInfo: { firstname: 'Bulk', lastname: 'Author', password: 'Author-Passw0rd' },
});
const authorToken = registration.body.data.token;
const authorEntry = await createEntry(authorToken, 'author original');

await check('anonymous bulk-update is refused', async () => {
  const response = await bulkUpdate(undefined, contentType, superAdminEntry, 'anonymous', true);
  assert.equal(response.status, 401);
});

await check('anonymous get-populated is refused', async () => {
  const response = await request('/bulk-editor/get-populated', { contentType, documentIds: [superAdminEntry] });
  assert.equal(response.status, 401);
});

await check('unknown content type is a bad request', async () => {
  const response = await bulkUpdate(superAdminToken, 'api::missing.missing', superAdminEntry, 'value');
  assert.equal(response.status, 400);
});

await check('Author cannot edit users-permissions users', async () => {
  const response = await bulkUpdate(authorToken, 'plugin::users-permissions.user', superAdminEntry, 'value');
  assert.equal(response.status, 403);
});

await check('Author cannot edit an entry of another admin', async () => {
  const response = await bulkUpdate(authorToken, contentType, superAdminEntry, 'author was here');
  assert.equal(response.status, 200);
  assert.equal(response.body.results[0].success, false);
  const read = await request('/bulk-editor/get-populated', { contentType, documentIds: [superAdminEntry] }, superAdminToken);
  assert.equal(read.body.documents[0][field], 'original');
});

await check('Author cannot read an entry of another admin', async () => {
  const response = await request('/bulk-editor/get-populated', { contentType, documentIds: [superAdminEntry] }, authorToken);
  assert.deepEqual(response.body.documents, []);
});

await check('Author can edit and read an own entry', async () => {
  const response = await bulkUpdate(authorToken, contentType, authorEntry, 'author changed');
  assert.equal(response.body.results[0].success, true, JSON.stringify(response.body));
  const read = await request('/bulk-editor/get-populated', { contentType, documentIds: [authorEntry] }, authorToken);
  assert.equal(read.body.documents[0][field], 'author changed');
});

await check('Super admin can edit and publish, output has no private admin fields', async () => {
  const response = await bulkUpdate(superAdminToken, contentType, superAdminEntry, 'changed', true);
  const result = response.body.results[0];
  assert.equal(result.success, true, JSON.stringify(response.body));
  assert.equal(result.data[field], 'changed');
  assert.equal(result.data.createdBy?.password, undefined);
});

await check('Malformed document ids are a bad request', async () => {
  const response = await request('/bulk-editor/get-populated', { contentType, documentIds: [{ $ne: null }] }, superAdminToken);
  assert.equal(response.status, 400);
});
