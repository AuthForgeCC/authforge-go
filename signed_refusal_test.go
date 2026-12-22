package authforge

import (
	"encoding/base64"
	"testing"
)

// FIX-10 (AuthForge issue #221): a refusal the server signed is never a
// session, whatever the unsigned status beside it says.

// killSwitchRefusal is the kill switch's signed refusal to a request, as the
// server writes it (public-auth/signed-failure.ts). unsigned replaces
// unsigned members of the answer, as someone between the app and the server
// can; a nil value drops one. The answer has HTTP status 200 unless the
// reply is given another (signedRefusal gives it the real server's).
func killSwitchRefusal(licenseKey string, unsigned map[string]interface{}) renewReply {
	return renewReply{signed: func(request map[string]interface{}) (map[string]interface{}, map[string]interface{}) {
		payload := map[string]interface{}{
			"status":     "failed",
			"error":      "kill_switch",
			"message":    "This version has been withdrawn.",
			"appId":      request["appId"],
			"licenseKey": licenseKey,
			"hwid":       request["hwid"],
			"nonce":      request["nonce"],
			"timestamp":  "2026-12-15T12:00:00.000Z",
			"requestId":  "00000000-0000-4000-8000-000000000001",
		}
		answer := map[string]interface{}{"status": "failed", "error": "app_disabled", "keyId": "test-key"}
		for name, value := range unsigned {
			if value == nil {
				delete(answer, name)
			} else {
				answer[name] = value
			}
		}
		return payload, answer
	}}
}

// signedRefusal is a signed refusal as the real server answers it: the code
// signedError inside the payload, the unsigned code and the HTTP status that
// go with it (session_expired and 401 for signed_out, app_disabled and 403
// otherwise), and message as the seller's text ("" leaves the member out).
func signedRefusal(licenseKey, signedError, message string) renewReply {
	unsignedError, status := "app_disabled", 403
	if signedError == "signed_out" {
		unsignedError, status = "session_expired", 401
	}
	reply := killSwitchRefusal(licenseKey, map[string]interface{}{"error": unsignedError})
	reply.status = status
	return reply.editing(func(payload map[string]interface{}) {
		payload["error"] = signedError
		if message == "" {
			delete(payload, "message")
		} else {
			payload["message"] = message
		}
	})
}

// editing returns the reply with one more change to its payload, made
// before the payload is signed and after the changes it already has.
func (r renewReply) editing(edit func(payload map[string]interface{})) renewReply {
	earlier := r.edit
	r.edit = func(payload map[string]interface{}) {
		if earlier != nil {
			earlier(payload)
		}
		edit(payload)
	}
	return r
}

// changedOnTheWay returns the reply with a change to the answer, made after
// the payload and its signature are in it.
func (r renewReply) changedOnTheWay(change func(answer map[string]interface{})) renewReply {
	earlier := r.outer
	r.outer = func(answer map[string]interface{}) {
		if earlier != nil {
			earlier(answer)
		}
		change(answer)
	}
	return r
}

func TestSignedRefusalWithItsStatusChangedToSuccessIsNoSession(t *testing.T) {
	// The third case is the one that logged in with the C++ SDK: the license
	// key is the text sessionToken and the device ID has the form of a
	// session token with an expiry of its own.
	tokenShaped := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":4102444800}`)) + ".x"
	cases := []struct {
		name       string
		licenseKey string
		hwid       string
		unsigned   map[string]interface{}
	}{
		{"status_changed", "LICENSE-KEY", "device-1", map[string]interface{}{"status": "success"}},
		{"error_removed", "LICENSE-KEY", "device-1", map[string]interface{}{"status": "success", "error": nil}},
		{"key_sessionToken", "sessionToken", tokenShaped, map[string]interface{}{"status": "success"}},
		{"key_expiresIn", "expiresIn", "4102444800", map[string]interface{}{"status": "success"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, func(cfg *Config) { cfg.HWIDOverride = tc.hwid })
			calls := map[string]func(string) (*LoginResult, error){
				"ValidateLicense": h.client.ValidateLicense,
				"Login":           h.client.Login,
			}
			for _, name := range []string{"ValidateLicense", "Login"} {
				srv.queue("/auth/validate", killSwitchRefusal(tc.licenseKey, tc.unsigned))
				result, err := calls[name](tc.licenseKey)
				if result != nil || err == nil {
					t.Fatalf("%s = %v, %v, want a refusal", name, result, err)
				}
				if code := ErrorCode(err); code != "unexpected_response" || !IsTransient(err) {
					t.Fatalf("%s: code %q (transient %v), want the transient unexpected_response", name, code, IsTransient(err))
				}
				sent := srv.last(t, "/auth/validate")
				if sent["licenseKey"] != tc.licenseKey || sent["hwid"] != tc.hwid {
					t.Fatalf("%s sent %v and %v", name, sent["licenseKey"], sent["hwid"])
				}
				h.expectEnded(t)
				if len(h.client.GetSessionData()) != 0 {
					t.Fatalf("%s stored session data", name)
				}
			}
			h.expectPaths(t, "/auth/validate", "/auth/validate")
			h.expectReported(t)
		})
	}
}

func TestSignedRefusalAsASuccessToACheckInOrARenewalKeepsTheSession(t *testing.T) {
	for _, refused := range []string{"/auth/heartbeat", "/auth/renew"} {
		t.Run(refused, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })
			h.login(t)
			if refused == "/auth/renew" {
				srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
			}
			srv.queue(refused, killSwitchRefusal("LICENSE-KEY", map[string]interface{}{"status": "success"}))
			h.clocks.advance(60)
			if !h.tick() {
				t.Fatal("background checks should go on")
			}
			if paths := srv.paths(); paths[len(paths)-1] != refused {
				t.Fatalf("requests = %v, want the last one to be %s", paths, refused)
			}
			h.expectReported(t, "unexpected_response")
			h.mu.Lock()
			failure := h.failures[0]
			h.mu.Unlock()
			if !IsTransient(failure) {
				t.Fatalf("failure %v should be transient", failure)
			}
			h.expectLive(t, "token.validate")
		})
	}
}
