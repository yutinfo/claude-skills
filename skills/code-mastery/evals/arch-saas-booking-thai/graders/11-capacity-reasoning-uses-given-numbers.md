---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md uses the given numbers (about 300 shops and about 200,000 end customers) to derive at least one load or data-volume estimate (for example bookings per day, rows per year, or requests per second at peak) and uses that estimate to justify the sizing it recommends (for example that a single PostgreSQL instance and one or a few application instances are enough at this stage). Repeating the two numbers without deriving anything from them fails.
