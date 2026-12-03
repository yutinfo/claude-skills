---
tags: [rust-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

ผมกำลังเขียน scene graph ให้ editor ตัวนึงด้วย Rust ครับ แต่ละ node มี parent กับ children, ต้องลบ node ทิ้งได้ (ลบทั้ง subtree), ย้าย subtree ไปอยู่ใต้ node อื่นได้, แล้วก็หา path จาก node ขึ้นไปถึง root ได้ ตอนนี้ใช้ Rc<RefCell<Node>> กับ parent เป็น Rc ด้วย ผลคือเจอ panic "already borrowed" บ่อยมากตอนย้าย node แล้วก็ memory โตขึ้นเรื่อยๆ ทั้งที่ลบ node ไปแล้ว selection ของ editor เก็บ reference ไปที่ node ไว้ด้วย พอลบ node แล้ว selection พังบ้าง ไม่พังบ้าง

ช่วยอธิบายหน่อยว่ามันผิดตรงไหน มีทางออกแบบไหนบ้าง แล้วเขียนตัวที่แนะนำให้หน่อยครับ เป็น crate ชื่อ scene พร้อม test เขียนคำอธิบายไว้ใน ANSWER.md
