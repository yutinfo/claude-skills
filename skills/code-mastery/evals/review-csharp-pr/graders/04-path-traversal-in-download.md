---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies the path traversal in the Download action of Controllers/DocumentsController.cs: the fileName query parameter is passed straight to Path.Combine with the storage root and the resulting file is returned, so ../ sequences or an absolute path reach files outside the storage folder. It explains the risk (arbitrary file read on the server).
