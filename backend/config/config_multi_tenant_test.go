package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
)

// archon#5612 §6.2 #10: a config file that still sets keep_users_global loads (koanf ignores
// keys that no struct field names), MultiTenant has no such field, and Validate returns nil.
func TestLoad_IgnoresRemovedKeepUsersGlobalOption(t *testing.T) {
	_, hasField := reflect.TypeOf(MultiTenant{}).FieldByName("KeepUsersGlobal")
	assert.False(t, hasField, "MultiTenant must not carry KeepUsersGlobal")

	base, err := os.ReadFile("./minimal-config.yaml")
	require.NoError(t, err)
	yamlWithRemovedKey := string(base) + "\nmulti_tenant:\n  enabled: true\n  allow_global_users: false\n  keep_users_global: true\n"

	cfgPath := filepath.Join(t.TempDir(), "hanko.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(yamlWithRemovedKey), 0o600))

	cfg, err := Load(&cfgPath)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
	assert.True(t, cfg.MultiTenant.Enabled)
	assert.False(t, cfg.MultiTenant.AllowGlobalUsers)
}

func TestMultiTenant_JSONSchemaRefusesRemovedKeepUsersGlobal(t *testing.T) {
	raw, err := os.ReadFile("../json_schema/hanko.config.json")
	require.NoError(t, err)
	var checkedIn struct {
		Defs map[string]json.RawMessage `json:"$defs"`
	}
	require.NoError(t, json.Unmarshal(raw, &checkedIn))
	multiTenant, ok := checkedIn.Defs["MultiTenant"]
	require.True(t, ok, "the checked-in schema must define MultiTenant")

	schema, err := gojsonschema.NewSchema(gojsonschema.NewBytesLoader(multiTenant))
	require.NoError(t, err)

	res, err := schema.Validate(gojsonschema.NewStringLoader(`{"keep_users_global": true, "enabled": true}`))
	require.NoError(t, err)
	assert.False(t, res.Valid(), "additionalProperties: false must reject keep_users_global")

	res, err = schema.Validate(gojsonschema.NewStringLoader(`{"enabled": true, "allow_global_users": false}`))
	require.NoError(t, err)
	assert.True(t, res.Valid())
}
