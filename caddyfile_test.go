package aegis

import (
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"
)

func TestCaddyfile(t *testing.T) {
	for _, tc := range []struct {
		name      string
		directive string
		wantErr   bool
	}{
		{"bare directive", "web_bot_auth", false},
		{"with a matcher", "web_bot_auth /api/*", false},
		{"with an argument", "web_bot_auth enforce", true},
		{"with an unknown subdirective", "web_bot_auth {\n\t\tno_such_setting on\n\t}", true},
		{"mode without a value", "web_bot_auth {\n\t\tmode\n\t}", true},
		{"mode with two values", "web_bot_auth {\n\t\tmode enforce require\n\t}", true},
		{"identity_header without a value", "web_bot_auth {\n\t\tidentity_header\n\t}", true},
		{"identity_header with two values", "web_bot_auth {\n\t\tidentity_header Web-Bot-Auth-Agent X-Agent\n\t}", true},
		{"allowed_hosts without a host", "web_bot_auth {\n\t\tallowed_hosts\n\t}", true},
		{"algorithms without a name", "web_bot_auth {\n\t\talgorithms\n\t}", true},
		{"algorithms with names", "web_bot_auth {\n\t\talgorithms ml-dsa-44 ed25519 rsa-pss-sha512\n\t}", false},
		{"a setting without a value", "web_bot_auth {\n\t\tfetch_timeout\n\t}", true},
		{"a setting with two values", "web_bot_auth {\n\t\tfetch_timeout 1s 2s\n\t}", true},
		{"a duration that does not parse", "web_bot_auth {\n\t\tfetch_timeout soon\n\t}", true},
		{"a size that does not parse", "web_bot_auth {\n\t\tmax_directory_size big\n\t}", true},
		{"a count that does not parse", "web_bot_auth {\n\t\tmax_signatures many\n\t}", true},
		{"nonce_store without a name", "web_bot_auth {\n\t\tnonce_store\n\t}", true},
		{"nonce_store with an unknown module", "web_bot_auth {\n\t\tnonce_store nosuch\n\t}", true},
		{"nonce_store with a module", "web_bot_auth {\n\t\tnonce_store test {\n\t\t\tname a\n\t\t}\n\t}", false},
		{"nonce_store_timeout without a value", "web_bot_auth {\n\t\tnonce_store_timeout\n\t}", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caddyfile := "example.com {\n\t" + tc.directive + "\n}\n"
			_, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(caddyfile), nil)
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Errorf("Adapt error = %v, want error: %t", err, tc.wantErr)
			}
		})
	}
}
