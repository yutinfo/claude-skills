# crm-tools

Generate a sample export: `node gen.js 200000 > customers.csv` (optional second argument: seed).
Merge duplicate customers by email: `node dedupe.js customers.csv out.csv`
