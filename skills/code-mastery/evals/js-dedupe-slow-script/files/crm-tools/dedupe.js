// Merges duplicate customers in a CRM export. Two rows are the same customer
// when their emails match after normalization.
// usage: node dedupe.js <input.csv> <output.csv>
import { readFileSync, writeFileSync } from 'node:fs';

const [inputPath, outputPath] = process.argv.slice(2);
if (!inputPath || !outputPath) {
  console.error('usage: node dedupe.js <input.csv> <output.csv>');
  process.exit(1);
}

function normalize(email) {
  return email.trim().toLowerCase().replace(/\+[^@]*@/, '@');
}

const lines = readFileSync(inputPath, 'utf8').split('\n');

const rows = [];
for (const line of lines.slice(1)) {
  if (line.trim() === '') continue;
  const [id, name, email, phone, city] = line.split(',');
  rows.push({ id, name, email, phones: phone ? [phone] : [], city });
}

const result = [];
for (const row of rows) {
  const existing = result.find((r) => normalize(r.email) === normalize(row.email));
  if (existing) {
    for (const phone of row.phones) {
      if (!existing.phones.includes(phone)) {
        existing.phones = existing.phones.concat([phone]);
      }
    }
    if (!existing.city) existing.city = row.city;
  } else {
    result.push(row);
  }
}

let output = 'id,name,email,phones,city\n';
for (const r of result) {
  output += `${r.id},${r.name},${r.email},${r.phones.join('|')},${r.city}\n`;
}
writeFileSync(outputPath, output);

console.log(`${rows.length} rows in, ${result.length} rows out`);
