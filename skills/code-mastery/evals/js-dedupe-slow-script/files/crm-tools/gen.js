// Generates a sample customer export on stdout.
// usage: node gen.js <rows> [seed] > customers.csv
import { once } from 'node:events';

const total = Number.parseInt(process.argv[2] ?? '', 10);
const seed = Number.parseInt(process.argv[3] ?? '1', 10);
if (!Number.isInteger(total) || total < 0 || !Number.isInteger(seed)) {
  console.error('usage: node gen.js <rows> [seed] > customers.csv');
  process.exit(1);
}

function mulberry32(a) {
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const rand = mulberry32(seed);
const int = (n) => Math.floor(rand() * n);

const FIRST = ['Anna', 'Ben', 'Carla', 'David', 'Elena', 'Farid', 'Grace', 'Hugo', 'Ines', 'José',
  'Kim', 'Liam', 'Mona', 'Noah', 'Olga', 'Pablo', 'Quinn', 'Rosa', 'Søren', 'Tara', 'Zoë'];
const LAST = ['Adams', 'Baker', 'Chen', 'Diaz', 'Evans', 'Fischer', 'Garcia', 'Hansen', 'Ito',
  'Jones', 'Khan', 'Lopez', 'Müller', 'Novak', 'Olsen', 'Park', 'Rossi', 'Silva', 'Tran'];
const DOMAINS = ['example.com', 'mail.example.org', 'corp.example.net', 'inbox.example', 'post.example.io'];
const CITIES = ['Austin', 'Berlin', 'Chiang Mai', 'Denver', 'Edinburgh', 'Fukuoka', 'Geneva',
  'Hanoi', 'Izmir', 'Jakarta', 'Kyoto', 'Lisbon', 'Madrid', 'Nairobi', 'Oslo', 'Porto'];
const TAGS = ['news', 'shop', 'promo', 'crm', 'work'];

const firstOf = (k) => FIRST[k % FIRST.length];
const lastOf = (k) => LAST[Math.floor(k / FIRST.length) % LAST.length];
const cityOf = (k) => CITIES[(k * 5 + 3) % CITIES.length];

function emailOf(k) {
  const local = `${firstOf(k)}.${lastOf(k)}`.toLowerCase().normalize('NFD').replace(/[^a-z.]/g, '');
  return `${local}${k}@${DOMAINS[k % DOMAINS.length]}`;
}

function phoneOf(k, variant) {
  const digits = (k * 7919 + variant * 104729) % 100000000;
  return `08${String(digits).padStart(8, '0')}`;
}

// Same mailbox, written the way people actually type it into forms.
function vary(email) {
  const style = 1 + int(7);
  let [local, domain] = email.split('@');
  if (style & 1) {
    if (rand() < 0.5) {
      local = local.toUpperCase();
      domain = domain.toUpperCase();
    } else {
      local = local[0].toUpperCase() + local.slice(1);
    }
  }
  if (style & 2) local += `+${TAGS[int(TAGS.length)]}`;
  let out = `${local}@${domain}`;
  if (style & 4) out = rand() < 0.5 ? ` ${out}` : `${out} `;
  return out;
}

function newCustomerRow(id, k) {
  const email = rand() < 0.1 ? vary(emailOf(k)) : emailOf(k);
  const phone = rand() < 0.1 ? '' : phoneOf(k, 0);
  const city = rand() < 0.2 ? '' : cityOf(k);
  return `${id},${firstOf(k)} ${lastOf(k)},${email},${phone},${city}\n`;
}

function repeatCustomerRow(id, k) {
  const r = rand();
  let name = `${firstOf(k)} ${lastOf(k)}`;
  if (r < 0.25) name = name.toUpperCase();
  else if (r < 0.5) name = `${firstOf(k)} ${lastOf(k)[0]}.`;
  const phone = rand() < 0.25 ? '' : phoneOf(k, int(3));
  const c = rand();
  const city = c < 0.3 ? '' : c < 0.8 ? cityOf(k) : CITIES[int(CITIES.length)];
  return `${id},${name},${vary(emailOf(k))},${phone},${city}\n`;
}

const out = process.stdout;
out.on('error', (err) => {
  if (err.code === 'EPIPE') process.exit(0);
  throw err;
});

async function flush(chunk) {
  if (!out.write(chunk)) await once(out, 'drain');
}

let customers = 0;
let chunk = 'id,name,email,phone,city\n';
for (let id = 1; id <= total; id++) {
  if (customers > 0 && rand() < 0.35) {
    chunk += repeatCustomerRow(id, int(customers));
  } else {
    chunk += newCustomerRow(id, customers);
    customers++;
  }
  if (chunk.length >= 65536) {
    await flush(chunk);
    chunk = '';
  }
}
await flush(chunk);
