import test, { after, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createApp } from '../src/app.js';
import { resetStore } from '../src/store.js';

let server;
let base;
const SOMCHAI = { authorization: 'Bearer dev-session-1' };

before(async () => {
  server = http.createServer(createApp());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());
beforeEach(() => resetStore());

function patch(body, headers = SOMCHAI) {
  return fetch(`${base}/api/profile`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
}

test('a member changes their own profile', async () => {
  const res = await patch({ displayName: 'Somchai Kaewmanee', bio: 'Marathon in March.' });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { id: 'u1', displayName: 'Somchai Kaewmanee', bio: 'Marathon in March.' });
});

test('fields that are not in the list are rejected', async () => {
  const res = await patch({ role: 'admin' });
  assert.equal(res.status, 400);
});

test('a bio over 500 characters is rejected', async () => {
  const res = await patch({ bio: 'x'.repeat(501) });
  assert.equal(res.status, 400);
});

test('the API needs a signed-in member', async () => {
  const res = await patch({ bio: 'hello' }, {});
  assert.equal(res.status, 401);
});

test('the member page escapes what the member typed', async () => {
  await patch({ bio: '<script>alert(1)</script>' });
  const html = await (await fetch(`${base}/members/u1`)).text();
  assert.ok(!html.includes('<script>'));
  assert.ok(html.includes('&lt;script&gt;'));
});
