package com.acme.crm.security;

import java.util.Set;

public record TenantPrincipal(long userId, long tenantId, Set<String> roles) {
}
