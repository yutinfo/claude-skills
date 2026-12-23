# Add document sharing, webhook notifications and admin export

## What changed
- Documents API: list (with comment counts), search, get/delete by id and download
- Share links: `POST /api/documents/{id}/share` creates a link and notifies the caller's webhook
- Admin export: `GET /api/documents/admin/export` for the back-office dashboard (paged, optional `since`)
- Account: registration and settings import, so users can move their preferences between workspaces

## Notes
- Only the source files touched by this PR are included. The project file just gains a Newtonsoft.Json 13.0.4 reference (net10.0, EF Core 10 with Npgsql, nullable and implicit usings enabled).
- Login and token issuance (AuthController) are unchanged. The public page that opens a share link comes in a follow-up PR.
- Tested manually on staging.
