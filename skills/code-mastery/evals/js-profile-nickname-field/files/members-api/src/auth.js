import { HttpError } from './errors.js';
import { getUser, userIdForToken } from './store.js';

// Every /api route calls this first. Returns the signed-in member or throws 401.
export function requireUser(req) {
  const header = req.headers.authorization ?? '';
  const token = header.startsWith('Bearer ') ? header.slice('Bearer '.length) : '';
  const id = token ? userIdForToken(token) : null;
  const user = id ? getUser(id) : null;
  if (!user) throw new HttpError(401, 'sign in required');
  return user;
}
