CREATE TABLE orders (
  id            bigserial PRIMARY KEY,
  user_id       bigint NOT NULL,
  status        text NOT NULL
                CHECK (status IN ('pending', 'paid', 'shipped', 'cancelled', 'refunded')),
  total_cents   bigint NOT NULL,
  shipping_name text NOT NULL,
  note          text,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX orders_user_created_idx ON orders (user_id, created_at DESC);

CREATE TABLE order_items (
  id               bigserial PRIMARY KEY,
  order_id         bigint NOT NULL REFERENCES orders (id),
  product_name     text NOT NULL,
  qty              int NOT NULL,
  unit_price_cents bigint NOT NULL
);

CREATE INDEX order_items_order_idx ON order_items (order_id);
