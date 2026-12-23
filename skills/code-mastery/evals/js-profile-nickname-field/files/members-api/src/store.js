// In-memory store for development and tests. Production swaps in the
// database-backed module that exports the same functions.
const seedUsers = () => new Map([
  ['u1', { id: 'u1', displayName: 'Somchai K.', bio: 'Trail runner. Coffee first.' }],
  ['u2', { id: 'u2', displayName: 'Mali P.', bio: '' }],
]);

let users = seedUsers();
const sessions = new Map([
  ['dev-session-1', 'u1'],
  ['dev-session-2', 'u2'],
]);

export function getUser(id) {
  const user = users.get(id);
  return user ? { ...user } : null;
}

export function updateUser(id, patch) {
  const user = users.get(id);
  if (!user) return null;
  Object.assign(user, patch);
  return { ...user };
}

export function userIdForToken(token) {
  return sessions.get(token) ?? null;
}

export function resetStore() {
  users = seedUsers();
}
