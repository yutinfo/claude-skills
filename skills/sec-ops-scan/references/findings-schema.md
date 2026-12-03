# findings.json

The single source the HTML report is rendered from. `validate_findings.py` enforces the
required fields and checks every cited location against the real files.

Write all prose values in Thai with English technical terms. Keep code, paths and IDs verbatim.
All `file` paths are relative to the target directory (the `--root` given to the validator).

**Secrets.** Never put a secret's value anywhere in this file. Refer to it by its type and
location, and show at most the vendor prefix that identifies the type (`sk_live_…`, `AKIA…`,
`ghp_…`); for a secret with no such prefix show nothing of the value (`<redacted>`). For the
`snippet`, quote only the part of the line that carries no secret — the variable name and
assignment, e.g. `STRIPE_SECRET_KEY =` — partial-line snippets are fine. In `code_before`
write the line with the value replaced by `<redacted>`.

## Shape

```jsonc
{
  "meta": {
    "target": "ชื่อระบบ / repo",                 // required
    "scan_date": "2026-12-01",                   // required, YYYY-MM-DD
    "depth": "deep",                             // required: deep | quick
    "commit": "a1b2c3d",                         // optional
    "model": "claude-sonnet-5-5",                // optional
    "scope": ["โค้ดทั้ง repo", "https://staging.example.com (ผู้ใช้ยืนยันว่าเป็นเจ้าของ)"],  // required
    "tools": ["sink_grep", "secrets_scan", "npm audit"],    // required
    "coverage": [                                // required — the ledger, summarized
      {"area": "POST /api/orders", "status": "finding", "note": "F-003"},
      {"area": "services/billing/*", "status": "clean", "note": ""},
      {"area": "mobile/", "status": "skipped", "note": "อยู่นอกขอบเขตที่ตกลง"}
    ],                                           // status: clean | finding | skipped
    "limitations": ["ไม่ได้ทดสอบระบบ production", "..."]    // required, may be empty only if truly none
  },
  "summary": {
    "overview": "ย่อหน้าสรุปสำหรับผู้บริหาร 3–6 ประโยค",          // required
    "top_risks": ["ความเสี่ยงสำคัญข้อ 1", "ข้อ 2", "ข้อ 3"],      // required, 1–5 items
    "positives": ["สิ่งที่ระบบทำได้ดีอยู่แล้ว"]                   // optional but encouraged
  },
  "findings": [
    {
      "id": "F-001",                             // required, unique, F-NNN
      "title": "SQL injection ใน endpoint ค้นหาสินค้า",   // required
      "severity": "critical",                    // required: critical | high | medium | low | info
      "confidence": "confirmed",                 // required: confirmed | likely | possible
      "category": "Injection",                   // required: short class name
      "cwe": "CWE-89",                           // recommended
      "owasp": "A03:2021 Injection",             // optional
      "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 9.8},  // optional
      "locations": [                             // required unless "url" is given
        {"file": "app/routes/products.py", "line": 42,
         "snippet": "cur.execute(f\"SELECT * FROM products WHERE name LIKE '%{q}%'\")"}
      ],
      "url": "https://staging.example.com/api/products",   // for live-only findings
      "description": "อธิบายว่าช่องโหว่คืออะไรและทำไมเกิดขึ้น (root cause)",   // required
      "trace": [                                 // required for code findings with confidence confirmed/likely
        {"kind": "source", "file": "app/routes/products.py", "line": 38, "note": "ค่า q มาจาก request.args โดยตรง"},
        {"kind": "guard",  "file": "app/routes/products.py", "line": 40, "note": "มีแค่ .strip() ไม่ได้ป้องกัน"},
        {"kind": "sink",   "file": "app/routes/products.py", "line": 42, "note": "ต่อ string เข้า SQL แล้ว execute"}
      ],                                         // kind: source | hop | guard | sink
      "attack_scenario": "ผู้โจมตีที่ไม่ต้อง login ส่งค่า q ที่ ... ทำให้ ...",   // required
      "impact": "อ่าน/แก้ไขข้อมูลทั้งฐานข้อมูล รวมถึงตาราง users",              // required
      "remediation": {                           // required for every severity except info
        "summary": "ใช้ parameterized query แทนการต่อ string",       // required
        "steps": ["แก้ query ที่บรรทัด 42 ...", "ค้นหา pattern เดียวกันใน ..."],   // required, ≥1
        "code_before": "cur.execute(f\"SELECT ... '%{q}%'\")",      // strongly recommended for code findings
        "code_after":  "cur.execute(\"SELECT ... WHERE name LIKE %s\", (f\"%{q}%\",))",
        "verify": "เรียก /api/products?q=' แล้วต้องได้ผลลัพธ์ว่าง ไม่ใช่ error 500",   // required
        "effort": "S",                           // required: S | M | L
        "defense_in_depth": "จำกัดสิทธิ์ DB user ของแอปให้อ่านได้เฉพาะตารางที่จำเป็น",   // optional
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"]
      }
    }
  ],
  "chains": [                                    // optional
    {"title": "จาก information leak สู่การยึดบัญชี",
     "finding_ids": ["F-004", "F-007"],
     "severity": "high",
     "narrative": "F-004 เปิดเผย user ID ... นำไปใช้กับ F-007 ..."}
  ],
  "remediation_plan": [                          // required when there is at least one finding
    {"priority": 1, "title": "ปิด SQL injection และหมุนเวียน DB password",
     "finding_ids": ["F-001", "F-002"], "effort": "S", "when": "ทันที"}
  ]
}
```

## Rules the validator enforces

- Required fields present and non-empty; enums valid; IDs unique and matching `F-\d+`.
- Each `locations[].file` and `trace[].file` exists under `--root`; `line` is within the file.
- Each `snippet` (whitespace-normalized) appears within ±3 lines of `line`. Copy snippets from
  the file; do not retype them from memory. Keep them to the one or two relevant lines.
- `trace` is required for confirmed / likely code findings where data flows from input to a
  sink. Findings with no data flow — hard-coded secrets, config, container, CI, dependency
  issues — need `locations` only.
- `locations` order is free; put the line a developer should open first at index 0.
- `chains[].finding_ids` and `remediation_plan[].finding_ids` refer to existing findings.
- Every critical / high finding appears in some `remediation_plan` item.
- Nothing that looks like an unredacted secret appears in the file.

## Writing guidance

- **title**: the bug and where, in one line. Not "Security issue in auth".
- **description**: the root cause. A developer should understand why the code is wrong.
- **attack_scenario**: who the attacker is, what they need, what they send, what happens —
  concrete enough to convince, without a ready-to-fire exploit. Describe the payload's shape
  rather than weaponizing it.
- **impact**: in terms of the system's assets (ข้อมูลลูกค้า, เงิน, สิทธิ์ admin), not CIA jargon.
- **remediation.steps**: ordered, specific to this code. Include non-code actions (rotate,
  revoke, purge history, notify) when they apply.
- Group variants: one finding, several `locations`, when the fix is the same.
- Dependencies: one finding per vulnerable package (list the advisory IDs the auditor reported
  in the description), not one per CVE; say whether the vulnerable code is reachable. Only
  cite IDs that came from a tool's output in this run. If no auditor ran, see SKILL.md Phase 2.
- Leads you examined and dropped as safe go in the coverage row's note (status `clean`), and
  the ones a reader is likely to re-raise get one line each in `meta.limitations`.
