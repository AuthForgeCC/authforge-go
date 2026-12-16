package authforge

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// pinNonce makes every request in this test send nonce, so the shared signed
// vectors (which embed theirs) can be served as responses.
func pinNonce(t *testing.T, nonce string) {
	t.Helper()
	nonceOverrideForTest = func() string { return nonce }
	t.Cleanup(func() { nonceOverrideForTest = nil })
}

type fakeAuthRequest struct {
	path   string
	header http.Header
	body   map[string]interface{}
}

// fakeAuthServer stands in for the AuthForge API. It signs payloads with its
// own Ed25519 key and, like the real server, echoes the request nonce on
// every signed response and the HWID and license key on validate only.
type fakeAuthServer struct {
	*httptest.Server
	publicKey string

	mu            sync.Mutex
	requests      []fakeAuthRequest
	lastSignature string
	// rateLimitNext is how many upcoming requests are answered 429 rate_limited.
	rateLimitNext int
	// checkInExtra is added to every check-in payload before it is signed.
	checkInExtra map[string]interface{}
}

// setCheckInExtra makes later check-in payloads carry these fields too.
func (s *fakeAuthServer) setCheckInExtra(extra map[string]interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkInExtra = extra
}

var (
	fakeAppVariables     = map[string]interface{}{"tier": "pro"}
	fakeLicenseVariables = map[string]interface{}{"plan": "gold"}
)

// newFakeAuthServer starts the server. editValidate, when non-nil, changes
// the validate payload before it is signed.
func newFakeAuthServer(t *testing.T, editValidate func(payload map[string]interface{})) *fakeAuthServer {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	s := &fakeAuthServer{publicKey: base64.StdEncoding.EncodeToString(publicKey)}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]interface{}
		_ = json.Unmarshal(raw, &body)
		s.mu.Lock()
		s.requests = append(s.requests, fakeAuthRequest{path: r.URL.Path, header: r.Header.Clone(), body: body})
		rateLimited := s.rateLimitNext > 0
		if rateLimited {
			s.rateLimitNext--
		}
		checkInExtra := s.checkInExtra
		s.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if rateLimited {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(failedBody("rate_limited")))
			return
		}
		now := time.Now()
		var payload map[string]interface{}
		switch r.URL.Path {
		case "/auth/validate":
			payload = map[string]interface{}{
				"sessionToken":     "session.validate.token",
				"timestamp":        now.UTC().Format(time.RFC3339),
				"expiresIn":        now.Add(time.Hour).Unix(),
				"nonce":            body["nonce"],
				"requestId":        "req-validate",
				"hwid":             body["hwid"],
				"licenseKey":       body["licenseKey"],
				"appVariables":     fakeAppVariables,
				"licenseVariables": fakeLicenseVariables,
			}
			if editValidate != nil {
				editValidate(payload)
			}
		case "/auth/heartbeat":
			payload = map[string]interface{}{
				"sessionToken": "session.heartbeat.token",
				"timestamp":    now.UTC().Format(time.RFC3339),
				"expiresIn":    now.Add(2 * time.Hour).Unix(),
				"nonce":        body["nonce"],
			}
			for key, value := range checkInExtra {
				payload[key] = value
			}
		case "/auth/selfban":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(failedBody("offline_activation_disabled")))
			return
		}

		encoded, _ := json.Marshal(payload)
		payloadB64 := base64.StdEncoding.EncodeToString(encoded)
		signature := base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(payloadB64)))
		s.mu.Lock()
		s.lastSignature = signature
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":    "ok",
			"payload":   payloadB64,
			"signature": signature,
		})
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *fakeAuthServer) recorded() []fakeAuthRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]fakeAuthRequest(nil), s.requests...)
}

func (s *fakeAuthServer) signatureSent() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSignature
}

// newFakeServerClient returns a client that trusts srv's key and is logged
// out when the test ends, stopping the background loop Login starts.
func newFakeServerClient(t *testing.T, srv *fakeAuthServer, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		AppID:      "app",
		AppSecret:  "secret",
		PublicKey:  srv.publicKey,
		APIBaseURL: srv.URL,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	client.sleep = func(time.Duration) {}
	t.Cleanup(client.Logout)
	return client
}

// backgroundContext returns the context of the loop Login started.
func backgroundContext(t *testing.T, client *Client) context.Context {
	t.Helper()
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.heartbeatCtx == nil {
		t.Fatal("Login should start background checks")
	}
	return client.heartbeatCtx
}

// The default mode re-verifies the stored session on every background tick,
// so what a real Login stores has to pass that check.
func TestLoginSessionSurvivesGracePeriodTick(t *testing.T) {
	srv := newFakeAuthServer(t, nil)
	var failures []*Error
	client := newFakeServerClient(t, srv, func(cfg *Config) {
		cfg.OnHeartbeatFailure = func(err *Error) { failures = append(failures, err) }
	})

	if _, err := client.Login("license-key"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	client.mu.Lock()
	stored := client.signature
	client.mu.Unlock()
	if sent := srv.signatureSent(); stored != sent {
		t.Fatalf("stored signature %q differs from the one received %q", stored, sent)
	}

	if !client.heartbeatTick(backgroundContext(t, client), false) {
		t.Fatalf("grace period tick ended the session: %v", failures)
	}
	if len(failures) != 0 {
		t.Fatalf("unexpected background failures: %v", failures)
	}
	if !client.IsAuthenticated() {
		t.Fatal("session should survive the grace period tick")
	}
}

func TestValidateRejectsResponseForAnotherDeviceOrLicense(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		edit   func(payload map[string]interface{})
	}{
		{"other_hwid", nil, func(p map[string]interface{}) { p["hwid"] = "someone-elses-hwid" }},
		{"other_license_key", nil, func(p map[string]interface{}) { p["licenseKey"] = "SOMEONE-ELSES-KEY" }},
		{"license_key_differs_in_case", nil, func(p map[string]interface{}) { p["licenseKey"] = "license-key" }},
		{"hwid_with_extra_whitespace", nil, func(p map[string]interface{}) { p["hwid"] = p["hwid"].(string) + " " }},
		{
			"other_hwid_override",
			func(cfg *Config) { cfg.HWIDOverride = "tg:123456" },
			func(p map[string]interface{}) { p["hwid"] = "tg:654321" },
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			srv := newFakeAuthServer(t, tc.edit)
			client := newFakeServerClient(t, srv, tc.mutate)

			calls := map[string]func(string) (*LoginResult, error){
				"Login":           client.Login,
				"ValidateLicense": client.ValidateLicense,
			}
			for name, call := range calls {
				result, err := call("LICENSE-KEY")
				if result != nil || err == nil {
					t.Fatalf("%s accepted a response for another device or license", name)
				}
				if !errors.Is(err, ErrSignatureMismatch) || ErrorCode(err) != "signature_mismatch" || IsTransient(err) {
					t.Fatalf("%s: err = %v (code %q), want a fatal signature_mismatch", name, err, ErrorCode(err))
				}
				if !strings.Contains(err.Error(), "different device or license") {
					t.Fatalf("%s: message %q should say why", name, err.Error())
				}
			}

			if client.IsAuthenticated() {
				t.Fatal("a rejected response must not authenticate")
			}
			client.mu.Lock()
			token, started := client.sessionToken, client.heartbeatCancel != nil
			client.mu.Unlock()
			if token != "" || started {
				t.Fatalf("session state stored after a rejected response (token=%q background=%v)", token, started)
			}
		})
	}
}

func TestValidateAcceptsMatchingOrUnboundPayload(t *testing.T) {
	cases := []struct {
		name     string
		override string
		edit     func(payload map[string]interface{})
	}{
		{"machine_hwid_echoed", "", nil},
		{"hwid_override_echoed", "tg:123456", nil},
		// The request encoder replaces invalid UTF-8, and the server echoes
		// what it received.
		{"hwid_override_with_invalid_utf8", "device-\xff\xfe", nil},
		{"fields_absent", "", func(p map[string]interface{}) {
			delete(p, "hwid")
			delete(p, "licenseKey")
		}},
		{"fields_not_strings", "", func(p map[string]interface{}) {
			p["hwid"] = 7
			p["licenseKey"] = nil
		}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			srv := newFakeAuthServer(t, tc.edit)
			client := newFakeServerClient(t, srv, func(cfg *Config) { cfg.HWIDOverride = tc.override })

			if _, err := client.ValidateLicense("LICENSE-KEY"); err != nil {
				t.Fatalf("ValidateLicense: %v", err)
			}
			if _, err := client.Login("  LICENSE-KEY  "); err != nil {
				t.Fatalf("Login: %v", err)
			}
			if !client.IsAuthenticated() {
				t.Fatal("expected an authenticated session")
			}
			for _, req := range srv.recorded() {
				if req.body["licenseKey"] != "LICENSE-KEY" {
					t.Fatalf("license key sent = %q", req.body["licenseKey"])
				}
				if tc.override != "" && req.body["hwid"] != asSentInJSON(tc.override) {
					t.Fatalf("hwid sent = %q, want the override %q", req.body["hwid"], tc.override)
				}
			}
		})
	}
}

// A check-in response carries no variables; the ones from Login stay.
func TestHeartbeatWithoutVariablesKeepsLoginVariables(t *testing.T) {
	srv := newFakeAuthServer(t, nil)
	var failures []*Error
	client := newFakeServerClient(t, srv, func(cfg *Config) {
		cfg.OnlineHeartbeat = true
		cfg.OnHeartbeatFailure = func(err *Error) { failures = append(failures, err) }
	})

	result, err := client.Login("license-key")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !reflect.DeepEqual(result.AppVariables, fakeAppVariables) || !reflect.DeepEqual(result.LicenseVariables, fakeLicenseVariables) {
		t.Fatalf("login variables = %v / %v", result.AppVariables, result.LicenseVariables)
	}

	if !client.heartbeatTick(backgroundContext(t, client), true) {
		t.Fatalf("check-in failed: %v", failures)
	}
	if len(failures) != 0 {
		t.Fatalf("unexpected background failures: %v", failures)
	}

	client.mu.Lock()
	token := client.sessionToken
	client.mu.Unlock()
	if token != "session.heartbeat.token" {
		t.Fatalf("check-in response was not applied: token %q", token)
	}
	if got := client.AppVariables(); !reflect.DeepEqual(got, fakeAppVariables) {
		t.Fatalf("app variables after a check-in = %v, want %v", got, fakeAppVariables)
	}
	if got := client.LicenseVariables(); !reflect.DeepEqual(got, fakeLicenseVariables) {
		t.Fatalf("license variables after a check-in = %v, want %v", got, fakeLicenseVariables)
	}
	if !client.IsAuthenticated() {
		t.Fatal("session should survive a successful check-in")
	}
}

func TestEveryRequestCarriesSDKHeader(t *testing.T) {
	if !regexp.MustCompile(`^authforge-go/\d+\.\d+\.\d+$`).MatchString(sdkHeaderValue) {
		t.Fatalf("SDK header value = %q, want authforge-go/<semver>", sdkHeaderValue)
	}
	if want := "authforge-go/" + strings.TrimPrefix(activationRequestSDKTag, "go/"); sdkHeaderValue != want {
		t.Fatalf("SDK header value = %q, want %q", sdkHeaderValue, want)
	}

	srv := newFakeAuthServer(t, nil)
	client := newFakeServerClient(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })

	if err := client.ActivateOffline("license-key", ""); !errors.Is(err, ErrOfflineActivationDisabled) {
		t.Fatalf("ActivateOffline: %v", err)
	}
	if _, err := client.SelfBan("license-key", "", false, true, false); err != nil {
		t.Fatalf("pre-session SelfBan: %v", err)
	}
	if _, err := client.Login("license-key"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !client.heartbeatTick(backgroundContext(t, client), true) {
		t.Fatal("check-in failed")
	}
	if _, err := client.SelfBan("", "", false, true, false); err != nil {
		t.Fatalf("session SelfBan: %v", err)
	}

	var paths []string
	for _, req := range srv.recorded() {
		paths = append(paths, req.path)
		if got := req.header.Get("X-AuthForge-SDK"); got != sdkHeaderValue {
			t.Fatalf("%s: X-AuthForge-SDK = %q, want %q", req.path, got, sdkHeaderValue)
		}
	}
	want := []string{"/auth/offline/activate", "/auth/selfban", "/auth/validate", "/auth/heartbeat", "/auth/selfban"}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("requests = %v, want %v", paths, want)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The network retry builds a second request; it has to be identified too,
// and it carries a fresh nonce.
func TestNetworkRetryCarriesSDKHeader(t *testing.T) {
	client, err := New(Config{AppID: "app", AppSecret: "secret", PublicKey: loadVectors(t).PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	client.sleep = func(time.Duration) {}
	var seen, nonces []string
	client.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r.Header.Get("X-AuthForge-SDK"))
		var body map[string]interface{}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		nonce, _ := body["nonce"].(string)
		nonces = append(nonces, nonce)
		return nil, errors.New("connection refused")
	})

	if _, err := client.ValidateLicense("license-key"); ErrorCode(err) != "network_error" {
		t.Fatalf("err = %v, want network_error", err)
	}
	if !reflect.DeepEqual(seen, []string{sdkHeaderValue, sdkHeaderValue}) {
		t.Fatalf("X-AuthForge-SDK on the attempts = %q, want %q twice", seen, sdkHeaderValue)
	}
	if len(nonces) != 2 || nonces[0] == "" || nonces[0] == nonces[1] {
		t.Fatalf("nonces on the attempts = %q, want two different ones", nonces)
	}
}

// The echoed nonce is the only freshness check on a signed response, so the
// process environment must not be able to pin it.
func TestGenerateNonceIgnoresEnvironment(t *testing.T) {
	t.Setenv("AUTHFORGE_SDK_TEST_NONCE", "pinned-nonce")

	first, err := generateNonce()
	if err != nil {
		t.Fatal(err)
	}
	second, err := generateNonce()
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := hex.DecodeString(first); err != nil || len(raw) != 16 {
		t.Fatalf("nonce %q is not 128 random bits in hex", first)
	}
	if first == second {
		t.Fatalf("two nonces were equal: %q", first)
	}
}

// A rate-limited request is retried with a fresh nonce, and the server echoes
// the nonce of the request it answered. Checking the response against the
// first nonce made every retried login and check-in fail with nonce_mismatch.
func TestRateLimitedRequestSucceedsOnRetry(t *testing.T) {
	srv := newFakeAuthServer(t, nil)
	client := newFakeServerClient(t, srv, func(cfg *Config) {
		cfg.OnlineHeartbeat = true
	})

	srv.mu.Lock()
	srv.rateLimitNext = 1
	srv.mu.Unlock()
	if _, err := client.Login("license-key"); err != nil {
		t.Fatalf("Login after one rate-limited attempt: %v", err)
	}
	requests := srv.recorded()
	if len(requests) != 2 {
		t.Fatalf("expected the validate request and one retry, got %d requests", len(requests))
	}
	if requests[0].body["nonce"] == requests[1].body["nonce"] {
		t.Fatal("the retry should carry a fresh nonce")
	}

	srv.mu.Lock()
	srv.rateLimitNext = 1
	srv.mu.Unlock()
	if !client.heartbeatTick(backgroundContext(t, client), true) {
		t.Fatal("online check-in after one rate-limited attempt ended the session")
	}
	if !client.IsAuthenticated() {
		t.Fatal("session should survive a rate-limited check-in that then succeeds")
	}
}
