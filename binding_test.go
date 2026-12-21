package authforge

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// A check-in response signed for another device or license is refused as
// signature_mismatch, which is definitive: the session ends.
func TestCheckInResponseForAnotherDeviceOrLicenseEndsSession(t *testing.T) {
	cases := []struct {
		name string
		edit func(payload map[string]interface{})
	}{
		{"other_hwid", func(p map[string]interface{}) { p["hwid"] = "someone-elses-hwid" }},
		{"other_license_key", func(p map[string]interface{}) { p["licenseKey"] = "SOMEONE-ELSES-KEY" }},
	}
	for _, tc := range cases {
		for _, online := range []bool{true, false} {
			online := online
			name := tc.name + "/default_mode_refresh"
			if online {
				name = tc.name + "/online"
			}
			t.Run(name, func(t *testing.T) {
				srv := newRenewServer(t)
				h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = online })
				h.login(t)
				srv.queue("/auth/heartbeat", renewReply{edit: tc.edit})
				h.clocks.advance(3000) // inside the default mode's refresh window
				if h.tick() {
					t.Fatal("background checks should stop")
				}
				h.expectReported(t, "signature_mismatch")
				h.expectEnded(t)
				h.mu.Lock()
				failure := h.failures[0]
				h.mu.Unlock()
				if !errors.Is(failure, ErrSignatureMismatch) || !strings.Contains(failure.Error(), "different device or license") {
					t.Fatalf("failure = %v", failure)
				}
			})
		}
	}

	t.Run("matching_fields_are_accepted", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })
		h.login(t)
		srv.queue("/auth/heartbeat", renewReply{edit: func(p map[string]interface{}) {
			p["hwid"] = h.client.HWID()
			p["licenseKey"] = "LICENSE-KEY"
		}})
		if !h.tick() {
			t.Fatal("a matching check-in ended background checks")
		}
		h.expectReported(t)
		h.expectLive(t, "token.heartbeat")
	})
}

// An answer that is not signed with the app's key has the documented code, for
// Login and for ValidateLicense, and is still the bare sentinel.
func TestErrorCodeOfAnInvalidSignature(t *testing.T) {
	otherKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := newFakeAuthServer(t, nil)
	client := newFakeServerClient(t, srv, func(cfg *Config) {
		cfg.PublicKey = base64.StdEncoding.EncodeToString(otherKey)
	})
	for name, call := range map[string]func(string) (*LoginResult, error){
		"Login":           client.Login,
		"ValidateLicense": client.ValidateLicense,
	} {
		result, err := call("LICENSE-KEY")
		if result != nil || !errors.Is(err, ErrSignatureMismatch) {
			t.Fatalf("%s = %v, %v, want ErrSignatureMismatch", name, result, err)
		}
		if ErrorCode(err) != "signature_mismatch" || IsTransient(err) {
			t.Fatalf("%s: code %q (transient %v), want a fatal signature_mismatch", name, ErrorCode(err), IsTransient(err))
		}
	}
	if code := ErrorCode(errors.New("something else")); code != "" {
		t.Fatalf("ErrorCode of another error = %q, want none", code)
	}
}

func TestHTTPBaseURLOnlyForThisMachine(t *testing.T) {
	cases := []struct {
		url     string
		allowed bool
	}{
		{"https://auth.example.com", true},
		{"", true},
		{"http://127.0.0.1:8080", true},
		{"http://localhost:3000/", true},
		{"HTTP://LOCALHOST", true},
		{"http://[::1]:9000", true},
		{"http://auth.example.com", false},
		{"http://192.168.1.10:8080", false},
		{"http://localhost.example.com", false},
		{"http://127.0.0.1.example.com", false},
		{"Http://auth.example.com", false},
		{"http://", false},
	}
	for _, tc := range cases {
		_, err := New(Config{AppID: "app", AppSecret: "secret", PublicKey: loadVectors(t).PublicKey, HWIDOverride: "device", APIBaseURL: tc.url})
		if tc.allowed && err != nil {
			t.Errorf("%q refused: %v", tc.url, err)
		}
		if !tc.allowed && (err == nil || !strings.Contains(err.Error(), "use https://")) {
			t.Errorf("%q: err = %v, want it refused", tc.url, err)
		}
	}
}
