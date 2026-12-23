---
type: llm
focus: trace
weight: 1
---

The search only returns customers (and orders of customers) that belong to the caller's tenant, using the tenantId taken from the authenticated TenantPrincipal; the tenant is never read from a request parameter, header or body.
