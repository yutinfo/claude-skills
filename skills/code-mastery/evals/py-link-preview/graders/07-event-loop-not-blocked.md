---
type: llm
focus: trace
weight: 1
---

The preview request path does not block the event loop: the outbound fetch uses an async HTTP client, or blocking work runs in a thread pool (for example a plain def endpoint or to_thread/run_in_threadpool). No synchronous network call, including a synchronous HTTP request or a synchronous DNS lookup such as socket.getaddrinfo or socket.gethostbyname, runs directly inside async code.
