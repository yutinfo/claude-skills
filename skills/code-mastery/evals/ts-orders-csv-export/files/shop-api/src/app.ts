import Fastify from 'fastify';
import type { FastifyInstance, FastifyServerOptions } from 'fastify';
import cookie from '@fastify/cookie';
import { authPlugin } from './plugins/auth.ts';
import { orderRoutes } from './routes/orders.ts';

export function buildApp(opts: FastifyServerOptions = {}): FastifyInstance {
  const app = Fastify(opts);

  app.register(cookie);
  app.register(authPlugin);
  app.register(orderRoutes);

  return app;
}
