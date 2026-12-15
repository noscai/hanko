package credential_usage

import "github.com/gofrs/uuid"

// shouldAdoptUserToTenant decides whether a user found during login should be
// bound (adopted) to the login tenant.
//
// Adoption only ever applies to a user resolved via the global fallback
// (tenant_id IS NULL) when a tenant context is present.
func shouldAdoptUserToTenant(isGlobalFallback bool, tenantID *uuid.UUID) bool {
	return isGlobalFallback && tenantID != nil
}
