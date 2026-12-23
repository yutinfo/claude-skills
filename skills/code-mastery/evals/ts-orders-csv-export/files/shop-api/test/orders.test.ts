import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

const query = vi.hoisted(() => vi.fn());
vi.mock('../src/db.ts', () => ({ pool: { query } }));

import { buildApp } from '../src/app.ts';

const app = buildApp();

beforeEach(() => {
  query.mockReset();
});

afterAll(async () => {
  await app.close();
});

describe('GET /api/orders/:id', () => {
  it('returns the order when it belongs to the signed-in user', async () => {
    query.mockResolvedValueOnce({
      rows: [
        {
          id: '42',
          status: 'paid',
          total_cents: '129900',
          shipping_name: 'Alice Example',
          note: null,
          created_at: new Date('2026-03-01T10:00:00Z'),
        },
      ],
    });

    const res = await app.inject({
      method: 'GET',
      url: '/api/orders/42',
      cookies: { sid: 'dev-alice' },
    });

    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ id: '42', status: 'paid', totalCents: 129900 });
    expect(query).toHaveBeenCalledWith(expect.stringContaining('user_id = $2'), ['42', 1]);
  });

  it('responds 404 when the order is not found for this user', async () => {
    query.mockResolvedValueOnce({ rows: [] });

    const res = await app.inject({
      method: 'GET',
      url: '/api/orders/42',
      cookies: { sid: 'dev-bob' },
    });

    expect(res.statusCode).toBe(404);
  });

  it('responds 401 without a session', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/orders/42' });

    expect(res.statusCode).toBe(401);
    expect(query).not.toHaveBeenCalled();
  });
});
