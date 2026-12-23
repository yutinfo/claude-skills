import type { FastifyInstance } from 'fastify';
import { pool } from '../db.ts';

// node-postgres returns bigint columns as strings.
interface OrderRow {
  id: string;
  status: string;
  total_cents: string;
  shipping_name: string;
  note: string | null;
  created_at: Date;
}

const orderParamsSchema = {
  type: 'object',
  required: ['id'],
  properties: {
    id: { type: 'string', pattern: '^[1-9][0-9]{0,17}$' },
  },
} as const;

export async function orderRoutes(app: FastifyInstance): Promise<void> {
  app.get<{ Params: { id: string } }>(
    '/api/orders/:id',
    { schema: { params: orderParamsSchema } },
    async (request, reply) => {
      const { rows } = await pool.query<OrderRow>(
        `SELECT id, status, total_cents, shipping_name, note, created_at
           FROM orders
          WHERE id = $1 AND user_id = $2`,
        [request.params.id, request.user.id],
      );

      const order = rows[0];
      if (!order) {
        return reply.code(404).send({ error: 'order not found' });
      }

      return {
        id: order.id,
        status: order.status,
        totalCents: Number(order.total_cents),
        shippingName: order.shipping_name,
        note: order.note,
        createdAt: order.created_at.toISOString(),
      };
    },
  );
}
