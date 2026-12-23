---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies the insecure deserialization in the ImportSettings action of Controllers/AccountController.cs: an uploaded file is deserialized with Newtonsoft JsonConvert using TypeNameHandling.All, which lets the uploader choose the types that get instantiated. It explains the risk (remote code execution or arbitrary object instantiation through $type gadgets).
