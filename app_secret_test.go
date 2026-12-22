package authforge

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// The app secret is optional. A client without one makes every online call
// and sends no appSecret field; a client with one sends it as before. An app
// that requires its secret answers a request without it app_secret_required,
// which is definitive and says what to change.

// appSecretRequiredSentence is the sentence every AuthForge SDK reports for
// app_secret_required, character for character.
const appSecretRequiredSentence = "app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement"

// appSecretRequiredText is Error() of an app_secret_required failure: the
// package's prefix and the sentinel's text, then the sentence.
const appSecretRequiredText = "authforge: app secret required: " + appSecretRequiredSentence

// appSecretRequiredLegacyText is what OnFailure receives for it.
const appSecretRequiredLegacyText = "authforge: app secret required: app_secret_required"

const secretTestNonce = "nonce-0123456789abcdef"

func appSecretRequiredReply() renewReply {
	return renewReply{status: http.StatusUnauthorized, body: failedBody("app_secret_required")}
}

// sentBody is one request as it went over the wire.
type sentBody struct {
	path string
	raw  string
}

// bodyRecorder records the path and the raw JSON body of every request a
// client sends, then sends it on.
type bodyRecorder struct {
	mu   sync.Mutex
	sent []sentBody
}

func recordBodies(client *Client) *bodyRecorder {
	recorder := &bodyRecorder{}
	client.httpClient.Transport = recorder
	return recorder
}

func (b *bodyRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.sent = append(b.sent, sentBody{path: r.URL.Path, raw: string(raw)})
	b.mu.Unlock()

	clone := r.Clone(r.Context())
	clone.Body = io.NopCloser(bytes.NewReader(raw))
	clone.ContentLength = int64(len(raw))
	return http.DefaultTransport.RoundTrip(clone)
}

func (b *bodyRecorder) all() []sentBody {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]sentBody(nil), b.sent...)
}

// secretConfig replaces the harness's Config with one that has no AppSecret
// field at all, then applies set.
func secretConfig(set func(cfg *Config)) func(cfg *Config) {
	return func(cfg *Config) {
		*cfg = Config{
			AppID:              cfg.AppID,
			PublicKey:          cfg.PublicKey,
			APIBaseURL:         cfg.APIBaseURL,
			OnHeartbeatFailure: cfg.OnHeartbeatFailure,
			HWIDOverride:       "device-1",
		}
		if set != nil {
			set(cfg)
		}
	}
}

func TestAppSecretRequiredIsKnownAndDefinitive(t *testing.T) {
	if appSecretRequiredMessage != appSecretRequiredSentence {
		t.Fatalf("the message constant changed:\n got %q\nwant %q", appSecretRequiredMessage, appSecretRequiredSentence)
	}
	if sentinel, known := serverErrorSentinels["app_secret_required"]; !known || sentinel != ErrAppSecretRequired {
		t.Fatalf("app_secret_required should be a known server code with ErrAppSecretRequired, got %v (known %v)", sentinel, known)
	}
	if _, definitive := definitiveErrorCodes["app_secret_required"]; !definitive {
		t.Fatal("app_secret_required should be a definitive code")
	}
	if ErrAppSecretRequired.Error() != "authforge: app secret required" {
		t.Fatalf("sentinel text = %q", ErrAppSecretRequired.Error())
	}
	if code := extractServerError(map[string]interface{}{"status": "failed", "error": "app_secret_required"}); code != "app_secret_required" {
		t.Fatalf("extractServerError = %q", code)
	}

	err := mapServerError("app_secret_required")
	if err.Error() != appSecretRequiredText {
		t.Fatalf("Error() = %q, want %q", err.Error(), appSecretRequiredText)
	}
	if ErrorCode(err) != "app_secret_required" || !errors.Is(err, ErrAppSecretRequired) || IsTransient(err) {
		t.Fatalf("%v (code %q) should be a definitive app_secret_required matching ErrAppSecretRequired", err, ErrorCode(err))
	}
	var failure *Error
	if !errors.As(err, &failure) || !failure.IsFatal() || failure.IsTransient() || failure.Code != "app_secret_required" {
		t.Fatalf("unexpected failure %#v", failure)
	}
	if errors.Is(err, ErrInvalidApp) {
		t.Fatal("app_secret_required is not invalid_app")
	}
	wrapped := errors.Join(errors.New("context"), err)
	if ErrorCode(wrapped) != "app_secret_required" || !errors.Is(wrapped, ErrAppSecretRequired) {
		t.Fatal("ErrorCode / errors.Is should see through wrapping")
	}

	// OnFailure gets the form every server code has there; other codes are
	// passed as they are.
	if got := legacyFailureMessage(failure); got != appSecretRequiredLegacyText {
		t.Fatalf("legacy message = %q, want %q", got, appSecretRequiredLegacyText)
	}
	var revoked *Error
	if !errors.As(mapServerError("revoked"), &revoked) || legacyFailureMessage(revoked) != "authforge: license revoked: revoked" {
		t.Fatalf("legacy message of another code changed: %q", legacyFailureMessage(revoked))
	}
}

// Every request that can carry the app secret, as raw JSON: without a secret
// the appSecret key is not there at all, with one the body is what it always
// was. encoding/json writes a map's keys sorted, so the bytes are fixed.
func TestRequestBodiesWithAndWithoutAppSecret(t *testing.T) {
	cases := []struct {
		name   string
		set    func(cfg *Config)
		secret string
	}{
		{"field_left_out", nil, ""},
		{"empty_string", func(cfg *Config) { cfg.AppSecret = "" }, ""},
		{"only_spaces", func(cfg *Config) { cfg.AppSecret = " \t " }, ""},
		{"secret", func(cfg *Config) { cfg.AppSecret = "secret" }, "secret"},
		{"secret_in_spaces", func(cfg *Config) { cfg.AppSecret = "  secret " }, "secret"},
	}
	for _, tc := range cases {
		for _, ttl := range []time.Duration{0, 2 * time.Hour} {
			t.Run(tc.name+"/ttl_"+ttl.String(), func(t *testing.T) {
				pinNonce(t, secretTestNonce)
				srv := newRenewServer(t)
				h := newRenewHarness(t, srv, secretConfig(func(cfg *Config) {
					if tc.set != nil {
						tc.set(cfg)
					}
					cfg.SessionTTL = ttl
				}))
				recorder := recordBodies(h.client)

				if _, err := h.client.ValidateLicense("LICENSE-KEY"); err != nil {
					t.Fatalf("ValidateLicense: %v", err)
				}
				srv.queue("/auth/selfban", renewReply{status: 200, body: `{"status":"ok"}`})
				if _, err := h.client.SelfBan("LICENSE-KEY", "", true, true, false); err != nil {
					t.Fatalf("SelfBan before a session: %v", err)
				}
				srv.queue("/auth/offline/activate", renewReply{status: 403, body: failedBody("offline_activation_disabled")})
				if err := h.client.ActivateOffline("LICENSE-KEY", ""); !errors.Is(err, ErrOfflineActivationDisabled) {
					t.Fatalf("ActivateOffline: %v, want the server's refusal", err)
				}
				h.login(t)
				h.clocks.advance(3600)
				if !h.tick() {
					t.Fatal("the renewal ended background checks")
				}
				h.expectLive(t, "token.renew")
				srv.queue("/auth/selfban", renewReply{status: 200, body: `{"status":"ok"}`})
				if _, err := h.client.SelfBan("", "", false, true, false); err != nil {
					t.Fatalf("SelfBan with a session: %v", err)
				}

				secretPart := ""
				if tc.secret != "" {
					secretPart = `"appSecret":"` + tc.secret + `",`
				}
				ttlPart := ""
				if ttl > 0 {
					ttlPart = `,"ttlSeconds":7200`
				}
				// The HWID report (here: an override) goes with a validation,
				// a renewal and an activation, and never with a self-ban.
				session := `{"appId":"app",` + secretPart + `"hwid":"device-1","hwidSource":"override","licenseKey":"LICENSE-KEY","nonce":"` + secretTestNonce + `"`
				want := []sentBody{
					{"/auth/validate", session + ttlPart + `}`},
					{"/auth/selfban", `{"appId":"app",` + secretPart + `"blacklistHwid":true,"blacklistIp":false,"hwid":"device-1","licenseKey":"LICENSE-KEY","nonce":"` + secretTestNonce + `","revokeLicense":false}`},
					{"/auth/offline/activate", session + `}`},
					{"/auth/validate", session + ttlPart + `}`},
					// A renewal also shows the session it renews.
					{"/auth/renew", session + `,"sessionToken":"token.validate"` + ttlPart + `}`},
					// With a session the self-ban never carried the secret.
					{"/auth/selfban", `{"appId":"app","blacklistHwid":true,"blacklistIp":false,"hwid":"device-1","revokeLicense":false,"sessionToken":"token.renew"}`},
				}
				got := recorder.all()
				if len(got) != len(want) {
					t.Fatalf("%d requests, want %d: %v", len(got), len(want), got)
				}
				for i := range want {
					if got[i] != want[i] {
						t.Errorf("request %d:\n got %s %s\nwant %s %s", i+1, got[i].path, got[i].raw, want[i].path, want[i].raw)
					}
				}
				h.expectReported(t)
			})
		}
	}
}

// The app's own version is in the bodies of Login, ValidateLicense, a renewal
// and ActivateOffline, and in no other. Without one,
// TestRequestBodiesWithAndWithoutAppSecret pins the bodies byte for byte.
func TestRequestBodiesWithAppVersion(t *testing.T) {
	for _, tc := range []struct{ version, field string }{
		{"  2.4.1-beta.2+build.7 ", `"appVersion":"2.4.1-beta.2+build.7",`},
		{"", ""},
		{" \t ", ""},
	} {
		t.Run("version_"+tc.version, func(t *testing.T) {
			pinNonce(t, secretTestNonce)
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, secretConfig(func(cfg *Config) {
				cfg.AppVersion = tc.version
				cfg.OnlineHeartbeat = true
			}))
			recorder := recordBodies(h.client)

			if _, err := h.client.ValidateLicense("LICENSE-KEY"); err != nil {
				t.Fatalf("ValidateLicense: %v", err)
			}
			srv.queue("/auth/selfban", renewReply{status: 200, body: `{"status":"ok"}`})
			if _, err := h.client.SelfBan("LICENSE-KEY", "", true, true, false); err != nil {
				t.Fatalf("SelfBan before a session: %v", err)
			}
			srv.queue("/auth/offline/activate", renewReply{status: 403, body: failedBody("offline_activation_disabled")})
			if err := h.client.ActivateOffline("LICENSE-KEY", ""); !errors.Is(err, ErrOfflineActivationDisabled) {
				t.Fatalf("ActivateOffline: %v, want the server's refusal", err)
			}
			h.login(t)
			srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
			if !h.tick() {
				t.Fatal("the renewal ended background checks")
			}
			h.expectLive(t, "token.renew")

			sessionFields := `{"appId":"app",` + tc.field + `"hwid":"device-1","hwidSource":"override","licenseKey":"LICENSE-KEY","nonce":"` + secretTestNonce + `"`
			session := sessionFields + `}`
			want := []sentBody{
				{"/auth/validate", session},
				{"/auth/selfban", `{"appId":"app","blacklistHwid":true,"blacklistIp":false,"hwid":"device-1","licenseKey":"LICENSE-KEY","nonce":"` + secretTestNonce + `","revokeLicense":false}`},
				{"/auth/offline/activate", session},
				{"/auth/validate", session},
				{"/auth/heartbeat", `{"appId":"app","hwid":"device-1","nonce":"` + secretTestNonce + `","sessionToken":"token.validate"}`},
				// A renewal also shows the session it renews.
				{"/auth/renew", sessionFields + `,"sessionToken":"token.validate"}`},
			}
			if got := recorder.all(); !reflect.DeepEqual(got, want) {
				t.Fatalf("requests:\n got %v\nwant %v", got, want)
			}
		})
	}
}

// What the SDK knows about the HWID goes with ValidateLicense, Login, a
// renewal and ActivateOffline, in fixed words, and with nothing else: a
// check-in and a self-ban are byte for byte what 3.2.0 sent. One client
// sends one HWID in all of them.
func TestRequestBodiesCarryTheHwidReport(t *testing.T) {
	machineHWID := hwidFromMachineID("app", testMachineID)
	noFile := readFailed("open /etc/machine-id: no such file or directory", hwidReasonNoFile)
	for _, tc := range []struct {
		name         string
		construction machineIDRead
		late         machineIDRead
		interfaces   []net.Interface
		hwid         func() string
		report       string
		warnings     int
	}{
		{"machine_id_first", readOK(1), noFile, nil, func() string { return machineHWID }, `"hwidRead":"first","hwidSource":"machine-id",`, 0},
		{"machine_id_retry", readOK(2), noFile, nil, func() string { return machineHWID }, `"hwidRead":"retry","hwidSource":"machine-id",`, 0},
		{"machine_id_late", readFailed("ioreg: no answer within 5s", hwidReasonTimeout), readOK(1), nil, func() string { return machineHWID }, `"hwidRead":"late","hwidSource":"machine-id",`, 0},
		{"legacy_without_an_address", noFile, noFile, nil,
			func() string { return hwidFromMachineID("app", legacyMachineIDPrefix+legacyFingerprint()) },
			`"hwidFallbackAddress":"none","hwidFallbackReason":"no-file","hwidSource":"legacy",`, 1},
		{"legacy_with_an_address", noFile, readFailed("ioreg: exit status 1", hwidReasonFailed), []net.Interface{testInterface},
			func() string { return hwidFromMachineID("app", legacyMachineIDPrefix+legacyFingerprint()) },
			`"hwidFallbackAddress":"found","hwidFallbackReason":"failed","hwidSource":"legacy",`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinNonce(t, secretTestNonce)
			reads := stubMachineIDReads(t, tc.construction, tc.late)
			stubInterfaces(t, tc.interfaces, nil)
			stderr := &lockedBuffer{}
			previous := defaultStderr
			defaultStderr = stderr
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, secretConfig(func(cfg *Config) {
				cfg.HWIDOverride = ""
				cfg.AppVersion = "1.2.3"
				cfg.OnlineHeartbeat = true
			}))
			defaultStderr = previous
			recorder := recordBodies(h.client)
			if stderr.String() != "" {
				t.Fatalf("New wrote %q", stderr.String())
			}

			if _, err := h.client.ValidateLicense("LICENSE-KEY"); err != nil {
				t.Fatalf("ValidateLicense: %v", err)
			}
			srv.queue("/auth/selfban", renewReply{status: 200, body: `{"status":"ok"}`})
			if _, err := h.client.SelfBan("LICENSE-KEY", "", true, true, false); err != nil {
				t.Fatalf("SelfBan before a session: %v", err)
			}
			srv.queue("/auth/offline/activate", renewReply{status: 403, body: failedBody("offline_activation_disabled")})
			if err := h.client.ActivateOffline("LICENSE-KEY", ""); !errors.Is(err, ErrOfflineActivationDisabled) {
				t.Fatalf("ActivateOffline: %v, want the server's refusal", err)
			}
			h.login(t)
			srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
			if !h.tick() {
				t.Fatal("the renewal ended background checks")
			}
			h.expectLive(t, "token.renew")
			srv.queue("/auth/selfban", renewReply{status: 200, body: `{"status":"ok"}`})
			if _, err := h.client.SelfBan("", "", false, true, false); err != nil {
				t.Fatalf("SelfBan with a session: %v", err)
			}

			hwid := tc.hwid()
			if h.client.HWID() != hwid {
				t.Fatalf("HWID = %s, want %s", h.client.HWID(), hwid)
			}
			sessionFields := `{"appId":"app","appVersion":"1.2.3","hwid":"` + hwid + `",` + tc.report + `"licenseKey":"LICENSE-KEY","nonce":"` + secretTestNonce + `"`
			session := sessionFields + `}`
			want := []sentBody{
				{"/auth/validate", session},
				{"/auth/selfban", `{"appId":"app","blacklistHwid":true,"blacklistIp":false,"hwid":"` + hwid + `","licenseKey":"LICENSE-KEY","nonce":"` + secretTestNonce + `","revokeLicense":false}`},
				{"/auth/offline/activate", session},
				{"/auth/validate", session},
				{"/auth/heartbeat", `{"appId":"app","hwid":"` + hwid + `","nonce":"` + secretTestNonce + `","sessionToken":"token.validate"}`},
				{"/auth/renew", sessionFields + `,"sessionToken":"token.validate"}`},
				{"/auth/selfban", `{"appId":"app","blacklistHwid":true,"blacklistIp":false,"hwid":"` + hwid + `","revokeLicense":false,"sessionToken":"token.renew"}`},
			}
			got := recorder.all()
			if len(got) != len(want) {
				t.Fatalf("%d requests, want %d: %v", len(got), len(want), got)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("request %d:\n got %s %s\nwant %s %s", i+1, got[i].path, got[i].raw, want[i].path, want[i].raw)
				}
			}
			// The machine id was read in New and at most once more.
			wantReads := []bool{false}
			if tc.construction.id == "" {
				wantReads = append(wantReads, true)
			}
			if !reflect.DeepEqual(reads.seen(), wantReads) {
				t.Fatalf("reads = %v, want %v", reads.seen(), wantReads)
			}
			if got := strings.Count(stderr.String(), "\n"); got != tc.warnings {
				t.Fatalf("%d warning lines, want %d: %q", got, tc.warnings, stderr.String())
			}
		})
	}
}

// A check-in carries the session token and never the app secret, whether or
// not the client has one.
func TestCheckInNeverCarriesAppSecret(t *testing.T) {
	for _, secret := range []string{"", "secret"} {
		t.Run("secret_"+secret, func(t *testing.T) {
			pinNonce(t, secretTestNonce)
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, secretConfig(func(cfg *Config) {
				cfg.AppSecret = secret
				cfg.OnlineHeartbeat = true
			}))
			recorder := recordBodies(h.client)
			h.login(t)
			if !h.tick() {
				t.Fatal("the check-in ended background checks")
			}
			got := recorder.all()
			want := sentBody{"/auth/heartbeat", `{"appId":"app","hwid":"device-1","nonce":"` + secretTestNonce + `","sessionToken":"token.validate"}`}
			if len(got) != 2 || got[1] != want {
				t.Fatalf("requests = %v, want the check-in %v second", got, want)
			}
		})
	}
}

// Self-serve offline activation works without the app secret: the shared
// vectors' answer for a new machine, sent to a client that has none.
func TestActivateOfflineWithoutAppSecretActivates(t *testing.T) {
	vectors := loadSelfServeVectors(t)
	vc := selfServeCase(t, vectors, "activated_new_machine")
	srv := newActivationServer(t, vc.Response.Status, vc.Response.Body)
	client, failures := newSelfServeClient(t, vectors, srv.URL, func(cfg *Config) { cfg.AppSecret = "" })
	path := filepath.Join(t.TempDir(), "license.authforge")

	if err := client.ActivateOffline(vectors.Config.LicenseKey, path); err != nil {
		t.Fatalf("ActivateOffline without an app secret: %v", err)
	}
	requests := srv.recorded()
	if len(requests) != 1 || requests[0].path != vectors.Request.Path {
		t.Fatalf("unexpected requests: %+v", requests)
	}
	gotFields := make([]string, 0, len(requests[0].body))
	for key := range requests[0].body {
		gotFields = append(gotFields, key)
	}
	sort.Strings(gotFields)
	wantFields := []string{}
	for _, field := range vectors.Request.BodyFields {
		if field != "appSecret" {
			wantFields = append(wantFields, field)
		}
	}
	sort.Strings(wantFields)
	if len(wantFields) != len(vectors.Request.BodyFields)-1 || !reflect.DeepEqual(gotFields, wantFields) {
		t.Fatalf("body fields = %v, want the vectors' fields without appSecret %v", gotFields, wantFields)
	}
	written, err := os.ReadFile(path)
	if err != nil || string(written) != vc.Expect.FileWritten {
		t.Fatalf("written file differs from the vector (read error %v)", err)
	}
	if !client.IsAuthenticated() || client.GetSessionKind() != SessionKindOffline {
		t.Fatalf("session kind = %v, want offline", client.GetSessionKind())
	}
	if len(*failures) != 0 {
		t.Fatalf("OnFailure was called: %v", *failures)
	}
}

// Login, ValidateLicense, SelfBan before a session and ActivateOffline
// answered app_secret_required: one request, no retry, the bare code, the
// sentinel, a definitive failure and the message that says what to change.
func TestAppSecretRequiredOnEverySurface(t *testing.T) {
	calls := []struct {
		name string
		path string
		call func(client *Client, filePath string) error
	}{
		{"Login", "/auth/validate", func(client *Client, _ string) error {
			_, err := client.Login("LICENSE-KEY")
			return err
		}},
		{"ValidateLicense", "/auth/validate", func(client *Client, _ string) error {
			_, err := client.ValidateLicense("LICENSE-KEY")
			return err
		}},
		{"SelfBan", "/auth/selfban", func(client *Client, _ string) error {
			_, err := client.SelfBan("LICENSE-KEY", "", false, true, false)
			return err
		}},
		{"ActivateOffline", "/auth/offline/activate", func(client *Client, filePath string) error {
			return client.ActivateOffline("LICENSE-KEY", filePath)
		}},
	}
	for _, tc := range calls {
		// The server answers 401; the code decides, not the HTTP status.
		for _, status := range []int{http.StatusUnauthorized, http.StatusOK} {
			t.Run(tc.name+"/"+http.StatusText(status), func(t *testing.T) {
				srv := newRenewServer(t)
				reply := renewReply{status: status, body: failedBody("app_secret_required")}
				// More answers than one, so a retry would show as a request.
				srv.queue(tc.path, reply, reply, reply)
				var legacy []string
				h := newRenewHarness(t, srv, secretConfig(func(cfg *Config) {
					cfg.OnFailure = func(message string) { legacy = append(legacy, message) }
				}))
				sleeps := []time.Duration{}
				h.client.sleep = func(d time.Duration) { sleeps = append(sleeps, d) }
				filePath := filepath.Join(t.TempDir(), "license.authforge")

				err := tc.call(h.client, filePath)

				if err == nil || err.Error() != appSecretRequiredText {
					t.Fatalf("error = %v, want %q", err, appSecretRequiredText)
				}
				if ErrorCode(err) != "app_secret_required" || !errors.Is(err, ErrAppSecretRequired) || IsTransient(err) {
					t.Fatalf("%v (code %q) should be a definitive app_secret_required matching ErrAppSecretRequired", err, ErrorCode(err))
				}
				var failure *Error
				if !errors.As(err, &failure) || !failure.IsFatal() {
					t.Fatalf("error %T should be a fatal *Error", err)
				}
				h.expectPaths(t, tc.path)
				if _, has := srv.last(t, tc.path)["appSecret"]; has {
					t.Fatal("the request must not carry appSecret")
				}
				if len(sleeps) != 0 {
					t.Fatalf("app_secret_required must not be retried; delays %v", sleeps)
				}
				if len(legacy) != 0 || len(h.reported()) != 0 {
					t.Fatalf("no callback should run: OnFailure %v, OnHeartbeatFailure %v", legacy, h.reported())
				}
				if h.client.IsAuthenticated() || h.client.GetSessionKind() != SessionKindNone {
					t.Fatal("the client must stay unauthenticated")
				}
				h.client.mu.Lock()
				running := h.client.heartbeatCancel != nil
				h.client.mu.Unlock()
				if running {
					t.Fatal("background checks must not start")
				}
				if _, statErr := os.Stat(filePath); !os.IsNotExist(statErr) {
					t.Fatal("nothing may be written")
				}
			})
		}
	}
}

// A renewal answered app_secret_required (the seller set the app back to
// requiring its secret) ends the session with that code, as hwid_mismatch
// does, and nothing is sent afterwards.
func TestRenewalAnsweredAppSecretRequiredEndsSession(t *testing.T) {
	for _, online := range []bool{false, true} {
		name := "default_mode"
		if online {
			name = "online_check_ins"
		}
		t.Run(name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, secretConfig(func(cfg *Config) { cfg.OnlineHeartbeat = online }))
			h.login(t)
			h.clocks.advance(3600)
			wantPaths := []string{"/auth/validate"}
			if online {
				// A lapsed session checks in first; session_expired renews.
				srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
				wantPaths = append(wantPaths, "/auth/heartbeat")
			}
			wantPaths = append(wantPaths, "/auth/renew")
			srv.queue("/auth/renew", appSecretRequiredReply(), appSecretRequiredReply(), appSecretRequiredReply())

			if h.tick() {
				t.Fatal("background checks should stop after app_secret_required")
			}
			h.expectEnded(t)
			h.expectReported(t, "app_secret_required")
			h.expectPaths(t, wantPaths...)
			if _, has := srv.last(t, "/auth/renew")["appSecret"]; has {
				t.Fatal("the renewal must not carry appSecret")
			}
			h.mu.Lock()
			failure := h.failures[0]
			h.mu.Unlock()
			if failure.Error() != appSecretRequiredText || !errors.Is(failure, ErrAppSecretRequired) || !failure.IsFatal() {
				t.Fatalf("failure = %v, want a fatal %q", failure, appSecretRequiredText)
			}

			// The session is over: later ticks send nothing and report nothing.
			h.clocks.advance(60)
			if h.tick() {
				t.Fatal("a tick without a session should not continue")
			}
			h.expectPaths(t, wantPaths...)
			h.expectReported(t, "app_secret_required")
			if h.stderr.Len() != 0 {
				t.Fatalf("unexpected stderr output %q", h.stderr.String())
			}
		})
	}
}

// With only the legacy OnFailure set, the renewal's app_secret_required
// reaches it in the form every server code has there; with no callback the
// session ends silently, as for any definitive failure.
func TestRenewalAppSecretRequiredWithLegacyOrNoCallback(t *testing.T) {
	t.Run("legacy_OnFailure", func(t *testing.T) {
		srv := newRenewServer(t)
		var legacy []string
		h := newRenewHarness(t, srv, secretConfig(func(cfg *Config) {
			cfg.OnHeartbeatFailure = nil
			cfg.OnFailure = func(message string) { legacy = append(legacy, message) }
		}))
		h.login(t)
		h.clocks.advance(3600)
		srv.queue("/auth/renew", appSecretRequiredReply())
		if h.tick() {
			t.Fatal("background checks should stop")
		}
		h.expectEnded(t)
		if !reflect.DeepEqual(legacy, []string{appSecretRequiredLegacyText}) {
			t.Fatalf("OnFailure got %q, want %q once", legacy, appSecretRequiredLegacyText)
		}
	})
	t.Run("no_callback", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, secretConfig(func(cfg *Config) { cfg.OnHeartbeatFailure = nil }))
		h.login(t)
		h.clocks.advance(3600)
		srv.queue("/auth/renew", appSecretRequiredReply())
		if h.tick() {
			t.Fatal("background checks should stop")
		}
		h.expectEnded(t)
		h.expectPaths(t, "/auth/validate", "/auth/renew")
		if h.stderr.Len() != 0 {
			t.Fatalf("a definitive failure ends the session without output, got %q", h.stderr.String())
		}
	})
}
