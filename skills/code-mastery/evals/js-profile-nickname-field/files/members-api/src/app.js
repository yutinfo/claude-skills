import { HttpError } from './errors.js';
import { requireUser } from './auth.js';
import { getUser, updateUser } from './store.js';
import { validateProfilePatch } from './validate.js';
import { memberPage } from './html.js';

const MAX_BODY_BYTES = 16 * 1024;

// What the API returns for a profile: named fields only, never the stored record.
function toProfile(user) {
  return { id: user.id, displayName: user.displayName, bio: user.bio };
}

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new HttpError(413, 'body too large');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new HttpError(400, 'body must be JSON');
  }
}

function sendJson(res, status, data) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

export function createApp() {
  return async function app(req, res) {
    try {
      const url = new URL(req.url, 'http://localhost');

      if (url.pathname === '/api/profile' && req.method === 'GET') {
        return sendJson(res, 200, toProfile(requireUser(req)));
      }

      if (url.pathname === '/api/profile' && req.method === 'PATCH') {
        const user = requireUser(req);
        const result = validateProfilePatch(await readJson(req));
        if (!result.ok) return sendJson(res, 400, { errors: result.errors });
        return sendJson(res, 200, toProfile(updateUser(user.id, result.value)));
      }

      const member = /^\/members\/([a-z0-9]+)$/.exec(url.pathname);
      if (member && req.method === 'GET') {
        const user = getUser(member[1]);
        if (!user) throw new HttpError(404, 'not found');
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return res.end(memberPage(user));
      }

      throw new HttpError(404, 'not found');
    } catch (err) {
      if (err instanceof HttpError) return sendJson(res, err.status, { error: err.message });
      console.error(err);
      return sendJson(res, 500, { error: 'internal error' });
    }
  };
}
