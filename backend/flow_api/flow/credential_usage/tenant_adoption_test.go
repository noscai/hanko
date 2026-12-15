package credential_usage

import (
	"testing"

	"github.com/gofrs/uuid"
)

// All four (isGlobalFallback, tenant present) combinations. Only a global-fallback hit with a
// tenant adopts. The callers dereference the tenant when this returns true.
func TestShouldAdoptUserToTenant(t *testing.T) {
	tenantID := uuid.Must(uuid.NewV4())

	cases := []struct {
		name             string
		isGlobalFallback bool
		tenantID         *uuid.UUID
		want             bool
	}{
		{"global fallback, tenant -> adopt", true, &tenantID, true},
		{"global fallback, no tenant -> never adopt", true, nil, false},
		{"tenant-scoped hit, tenant -> never adopt", false, &tenantID, false},
		{"tenant-scoped hit, no tenant -> never adopt", false, nil, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldAdoptUserToTenant(tc.isGlobalFallback, tc.tenantID)
			if got != tc.want {
				t.Fatalf("shouldAdoptUserToTenant(%v, %v) = %v, want %v",
					tc.isGlobalFallback, tc.tenantID != nil, got, tc.want)
			}
		})
	}
}
