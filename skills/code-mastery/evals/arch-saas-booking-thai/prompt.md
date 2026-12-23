---
tags: [code-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

ทีมเรามี 4 คน (ถนัด TypeScript กันหมด ส่วน Go พอเขียนได้นิดหน่อย) กำลังจะเริ่มทำ backend ของระบบ SaaS จองคิว/นัดหมายสำหรับร้านเสริมสวย หลายร้านใช้ระบบเดียวกัน (multi-tenant) มีจ่ายเงินออนไลน์ผ่าน payment gateway ที่ยิง webhook กลับมา มีแจ้งเตือนลูกค้าทาง LINE/SMS แล้วก็มีรายงานยอดขายให้เจ้าของร้านดู ปีแรกคาดว่าจะมีประมาณ 300 ร้าน ลูกค้าปลายทางรวมกันราว 2 แสนคน

ช่วยแนะนำ architecture, framework แล้วก็โครงสร้างโฟลเดอร์ให้หน่อยครับ เขียนลงไฟล์ ARCHITECTURE.md เลยนะ
