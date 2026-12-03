# sec-ops-scan

skill สำหรับให้ Claude สแกนหาช่องโหว่แบบเจาะลึก แล้วออกรายงาน HTML ไฟล์เดียวเป็นภาษาไทย พร้อมวิธีแก้ของทุกช่องโหว่ ออกแบบให้ผลลัพธ์ลึกเท่ากันไม่ว่าจะรันบนโมเดลไหน โดยบังคับขั้นตอนผ่านไฟล์และสคริปต์แทนการพึ่งความเก่งของโมเดล

## สแกนอะไรได้

| ขอบเขต | รายละเอียด |
|---|---|
| ซอร์สโค้ด | injection, authn/authz, IDOR, business logic, race, crypto, deserialization, SSRF, memory safety ฯลฯ รองรับ Python, JS/TS, Java/Kotlin, Go, PHP, Ruby, C#, Rust, C/C++, shell และ Odoo |
| Dependencies และ secrets | CVE ผ่านตัวตรวจที่ติดตั้งอยู่ในเครื่อง, key และรหัสผ่านที่หลุดในไฟล์และ git history |
| Config / IaC / CI | Dockerfile, compose, Kubernetes, Terraform, GitHub Actions, nginx, Tauri, Android |
| ระบบที่รันอยู่จริง | TLS, security header, cookie, CORS, ไฟล์ที่ไม่ควรเปิด, พอร์ต เฉพาะระบบที่ผู้ใช้ยืนยันว่าเป็นเจ้าของหรือได้รับอนุญาต |

## วิธีใช้

พิมพ์สั่งเป็นภาษาปกติ เช่น "สแกนหาช่องโหว่ในโปรเจกต์นี้ให้หน่อย เอาแบบละเอียด" หรือเรียกตรง ๆ ด้วย `/sec-ops-scan`

ผลลัพธ์อยู่ที่ `<โปรเจกต์>/secops-out/` ไฟล์หลักคือ `security-report.html` และ `findings.json` ควรเพิ่ม `secops-out/` ใน `.gitignore` ของโปรเจกต์ที่สแกน

## ทำงานอย่างไร

1. **Recon** — `recon.py` สำรวจภาษา framework และ entry point แล้ว Claude เขียน threat model กับตารางความครอบคลุม
2. **หา lead** — `sink_grep.py`, `secrets_scan.py`, `deps_audit.py` หาจุดน่าสงสัยให้กว้างที่สุด (เป็น lead ยังไม่ใช่ช่องโหว่)
3. **วิเคราะห์ลึก** — ไล่ทุก entry point จนตารางไม่เหลือช่องว่าง เขียนเส้นทาง source → sink พร้อมไฟล์และบรรทัดที่เปิดอ่านจริง
4. **หักล้างและต่อ chain** — พยายามพิสูจน์ว่าช่องโหว่ใช้ไม่ได้ก่อนรายงาน แล้วดูว่าช่องโหว่เล็ก ๆ ต่อกันเป็นเรื่องใหญ่ได้ไหม
5. **รายงาน** — `validate_findings.py` เปิดไฟล์จริงเช็กว่าบรรทัดและโค้ดที่อ้างมีอยู่จริง ถ้าไม่ตรงจะไม่ยอมสร้างรายงาน จากนั้น `render_report.py` สร้าง HTML

## สิ่งที่ต้องมี

Python 3.8+ เท่านั้น สคริปต์ทั้งหมดใช้แค่ standard library

ตัวตรวจ CVE เป็นของเสริม ถ้ามีในเครื่องจะถูกเรียกใช้เอง: `osv-scanner`, `trivy`, `npm`, `pip-audit`, `govulncheck`, `cargo-audit`, `composer`, `bundler-audit` ถ้าไม่มีตัวไหนครอบคลุม ecosystem นั้น รายงานจะระบุว่าไม่ได้ตรวจ หรือใช้ `--osv-online` ซึ่งจะส่งชื่อและเวอร์ชันแพ็กเกจไปที่ osv.dev

## ข้อจำกัด

- การทดสอบทั้งหมดไม่ทำลายข้อมูล ไม่มี brute force, load test หรือ payload ที่แก้ข้อมูล งานแบบนั้นต้องเป็น pentest ที่นัดหมายแยก
- `live_probe.py` ไม่ทำงานถ้าไม่ใส่ `--authorized` และ skill จะใส่ให้ก็ต่อเมื่อผู้ใช้ยืนยันสิทธิ์และระบุ host ในบทสนทนา
- ตัวจับ pattern พลาด secret ที่ถูกแยกหรือเข้ารหัสได้ skill จึงสั่งให้อ่านไฟล์ config เองด้วยทุกครั้ง
