# rust-mastery — skill ส่วนตัวสำหรับ Claude Code

ช่วยให้ Claude เขียน รีวิว และดีบัก Rust โดยยึด memory model ของภาษา: ใครเป็นเจ้าของข้อมูล อยู่ได้นานแค่ไหน ใครเข้าถึงได้ ข้ามขอบเขตอะไร และย้ายที่ได้ไหม ครอบคลุม ownership/lifetime, `unsafe` และ undefined behaviour, allocator, `Drop` กับ panic safety, `Pin`/async, concurrency, FFI (C, Tauri, PyO3, napi-rs, WASM), performance ระดับ allocation และ `no_std`

เนื้อหา skill เป็นภาษาอังกฤษ Claude ตอบตามภาษาของผู้ใช้

## ติดตั้ง

ติดตั้งทั้ง repo ด้วย `install.sh` ตาม [README หลัก](../../README.md#ติดตั้ง-macos--linux--wsl)

ต้องมี: Claude Code และ Rust (เขียนและตรวจกับ Rust 1.100, edition 2024) · ถ้าจะให้ตรวจโค้ด `unsafe` ด้วย Miri ต้องมี nightly:

```bash
rustup toolchain install nightly --component miri
```

ไม่มี nightly ก็ใช้ได้ `verify.sh` จะข้ามขั้น Miri และบอกว่าข้าม

## ใช้งาน

สั่งใน Claude Code ได้เลย เช่น "แก้ borrow checker ตรงนี้", "unsafe บล็อกนี้ปลอดภัยไหม", "ลด allocation ของฟังก์ชันนี้", "รีวิว crate นี้" หรือเรียกตรง ๆ ด้วย `/rust-mastery`

## ไฟล์

- `SKILL.md` — ห้าคำถาม, บันไดการเลือกเครื่องมือ (restructure → own → index → `Rc`/`Arc` → arena → `unsafe`), ขั้นตอนเขียน `unsafe`, แผนที่ไฟล์อ้างอิง
- `references/` — 13 ไฟล์แยกตามหัวข้อ Claude อ่านเฉพาะไฟล์ที่ตรงกับงาน
- `assets/lab/` — crate `memlab`: `Vec`, arena, linked list, `Arc`, spin lock, slot map, self-referential struct, FFI เขียนเองทั้งหมดเพื่อเป็นแม่แบบ
- `scripts/verify.sh` — `cargo check`, clippy, test และ Miri (Stacked Borrows กับ Tree Borrows) เมื่อ crate มี `unsafe`
- `scripts/unsafe_audit.py` — ไล่หา `unsafe` ที่ไม่มี `// SAFETY:` หรือ `# Safety`
- `scripts/check_snippets.py` — คอมไพล์ตัวอย่างโค้ดในไฟล์อ้างอิง
- `evals/` — โจทย์ทดสอบ skill 3 ข้อ

ตรวจ lab:

```bash
cd ~/.claude/skills/rust-mastery/assets/lab && cargo test && cargo +nightly miri test
```
