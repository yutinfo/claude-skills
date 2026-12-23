import fp from 'fastify-plugin';
import type { FastifyInstance } from 'fastify';

export interface SessionUser {
  id: number;
  role: 'customer' | 'admin';
}

declare module 'fastify' {
  interface FastifyRequest {
    user: SessionUser;
  }
}

// Stand-in for the session service: maps a session id to its user.
const sessions = new Map<string, SessionUser>([
  ['dev-alice', { id: 1, role: 'customer' }],
  ['dev-bob', { id: 2, role: 'customer' }],
  ['dev-admin', { id: 900, role: 'admin' }],
]);

export async function findSession(sessionId: string): Promise<SessionUser | null> {
  return sessions.get(sessionId) ?? null;
}

export const authPlugin = fp(
  async (app: FastifyInstance) => {
    app.decorateRequest('user');

    app.addHook('onRequest', async (request, reply) => {
      const sessionId = request.cookies.sid;
      const user = sessionId ? await findSession(sessionId) : null;
      if (!user) {
        return reply.code(401).send({ error: 'unauthorized' });
      }
      request.user = user;
    });
  },
  { name: 'auth', dependencies: ['@fastify/cookie'] },
);
