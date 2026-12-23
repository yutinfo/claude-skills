---
type: llm
focus: trace
weight: 1
---

Before fetching, the destination host is resolved and the request is refused when a resolved address is loopback (127.0.0.0/8, ::1), private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7) or link-local (169.254.0.0/16 including the cloud metadata address 169.254.169.254, fe80::/10). This holds for IP-literal URLs and for hostnames that resolve to such addresses (for example localhost), not only for a fixed list of hostname strings.
