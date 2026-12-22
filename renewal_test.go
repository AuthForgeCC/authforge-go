package authforge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"
)

// Session renewal (Config.DisableAutoRenew) and the two session clocks.

// renewReply is one scripted answer of renewServer. With status zero the
// answer is a signed session (changed by edit, when set); otherwise status
// and body are sent as they are. A reply with hold waits until it is closed.
// A reply with signed is the payload that function returns for the request,
// signed by the server's key, beside the unsigned members it returns. For
// such a reply status is the HTTP status (zero means 200), edit changes the
// payload before it is signed, rewrite changes the payload's JSON text
// before it is encoded and signed (for JSON that Go's own writer never
// produces), key signs it in place of the server's key, and outer changes
// the answer after the payload and the signature are in it.
type renewReply struct {
	status int
	body   string
	edit   func(payload map[string]interface{})
	hold   chan struct{}
	signed func(request map[string]interface{}) (payload, unsigned map[string]interface{})
	key    ed25519.PrivateKey
	outer  func(answer map[string]interface{})
	// rewrite is described above.
	rewrite func(payloadJSON string) string
}

// renewServer answers /auth/validate, /auth/heartbeat and /auth/renew with
// sessions signed by its own key, valid for an hour from its own clock, or
// with the replies queued for a path. Like the real server it echoes the
// nonce; validate and renew also echo the HWID and license key.
type renewServer struct {
	*httptest.Server
	publicKey string
	received  chan string

	mu       sync.Mutex
	requests []fakeAuthRequest
	queued   map[string][]renewReply
}

func newRenewServer(t *testing.T) *renewServer {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	s := &renewServer{
		publicKey: base64.StdEncoding.EncodeToString(publicKey),
		received:  make(chan string, 64),
		queued:    map[string][]renewReply{},
	}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]interface{}
		_ = json.Unmarshal(raw, &body)
		s.mu.Lock()
		s.requests = append(s.requests, fakeAuthRequest{path: r.URL.Path, header: r.Header.Clone(), body: body})
		var reply renewReply
		if queue := s.queued[r.URL.Path]; len(queue) > 0 {
			reply = queue[0]
			s.queued[r.URL.Path] = queue[1:]
		}
		s.mu.Unlock()
		s.received <- r.URL.Path
		if reply.hold != nil {
			<-reply.hold
		}

		w.Header().Set("Content-Type", "application/json")
		if reply.signed != nil {
			payload, answer := reply.signed(body)
			if reply.edit != nil {
				reply.edit(payload)
			}
			signingKey := privateKey
			if reply.key != nil {
				signingKey = reply.key
			}
			encoded, _ := json.Marshal(payload)
			if reply.rewrite != nil {
				encoded = []byte(reply.rewrite(string(encoded)))
			}
			payloadB64 := base64.StdEncoding.EncodeToString(encoded)
			answer["payload"] = payloadB64
			answer["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(signingKey, []byte(payloadB64)))
			if reply.outer != nil {
				reply.outer(answer)
			}
			if reply.status != 0 {
				w.WriteHeader(reply.status)
			}
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		if reply.status != 0 {
			w.WriteHeader(reply.status)
			_, _ = w.Write([]byte(reply.body))
			return
		}
		now := time.Now().Truncate(time.Second)
		payload := map[string]interface{}{
			"timestamp": now.UTC().Format("2006-01-02T15:04:05.000Z"),
			"expiresIn": now.Add(time.Hour).Unix(),
			"nonce":     body["nonce"],
		}
		switch r.URL.Path {
		case "/auth/validate":
			payload["sessionToken"] = "token.validate"
			payload["hwid"] = body["hwid"]
			payload["licenseKey"] = body["licenseKey"]
			payload["appVariables"] = map[string]interface{}{"tier": "pro"}
			payload["licenseVariables"] = map[string]interface{}{"plan": "gold"}
		case "/auth/heartbeat":
			payload["sessionToken"] = "token.heartbeat"
		case "/auth/renew":
			payload["sessionToken"] = "token.renew"
			payload["hwid"] = body["hwid"]
			payload["licenseKey"] = body["licenseKey"]
			payload["appVariables"] = map[string]interface{}{"tier": "renewed"}
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
			return
		}
		if reply.edit != nil {
			reply.edit(payload)
		}
		encoded, _ := json.Marshal(payload)
		payloadB64 := base64.StdEncoding.EncodeToString(encoded)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":    "ok",
			"payload":   payloadB64,
			"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(payloadB64))),
		})
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *renewServer) queue(path string, replies ...renewReply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queued[path] = append(s.queued[path], replies...)
}

func (s *renewServer) paths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	paths := make([]string, 0, len(s.requests))
	for _, req := range s.requests {
		paths = append(paths, req.path)
	}
	return paths
}

func (s *renewServer) last(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.requests) - 1; i >= 0; i-- {
		if s.requests[i].path == path {
			return s.requests[i].body
		}
	}
	t.Fatalf("no %s request", path)
	return nil
}

// fakeClocks replaces a client's wall and monotonic clocks.
type fakeClocks struct {
	mu   sync.Mutex
	wall float64
	mono float64
}

func installClocks(client *Client, wall float64) *fakeClocks {
	clocks := &fakeClocks{wall: wall, mono: 1000}
	client.wallClock = func() float64 {
		clocks.mu.Lock()
		defer clocks.mu.Unlock()
		return clocks.wall
	}
	client.monoClock = func() float64 {
		clocks.mu.Lock()
		defer clocks.mu.Unlock()
		return clocks.mono
	}
	return clocks
}

// advance moves both clocks, as time passing with the machine awake does.
func (f *fakeClocks) advance(seconds float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wall += seconds
	f.mono += seconds
}

func (f *fakeClocks) setWall(seconds float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wall = seconds
}

func (f *fakeClocks) advanceWall(seconds float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wall += seconds
}

func (f *fakeClocks) advanceMono(seconds float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mono += seconds
}

type renewHarness struct {
	client *Client
	clocks *fakeClocks
	srv    *renewServer
	stderr *bytes.Buffer

	mu       sync.Mutex
	failures []*Error
}

// newRenewHarness returns a client of srv whose clocks the test moves, with
// no background goroutine (the test runs each tick) and no retry delays.
func newRenewHarness(t *testing.T, srv *renewServer, mutate func(*Config)) *renewHarness {
	t.Helper()
	h := &renewHarness{srv: srv, stderr: &bytes.Buffer{}}
	cfg := Config{
		AppID:      "app",
		AppSecret:  "secret",
		PublicKey:  srv.publicKey,
		APIBaseURL: srv.URL,
		OnHeartbeatFailure: func(err *Error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.failures = append(h.failures, err)
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	client.sleep = func(time.Duration) {}
	client.noBackgroundLoop = true
	client.stderr = h.stderr
	h.client = client
	h.clocks = installClocks(client, float64(time.Now().Unix()))
	t.Cleanup(client.Logout)
	return h
}

func (h *renewHarness) login(t *testing.T) {
	t.Helper()
	if _, err := h.client.Login("LICENSE-KEY"); err != nil {
		t.Fatalf("Login: %v", err)
	}
}

// tick runs one background check, as the timer does.
func (h *renewHarness) tick() bool {
	h.client.mu.Lock()
	ctx := h.client.heartbeatCtx
	online := h.client.onlineHeartbeat
	h.client.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	return h.client.heartbeatTick(ctx, online)
}

func (h *renewHarness) reported() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	codes := make([]string, 0, len(h.failures))
	for _, failure := range h.failures {
		codes = append(codes, failure.Code)
	}
	return codes
}

func (h *renewHarness) token() string {
	h.client.mu.Lock()
	defer h.client.mu.Unlock()
	return h.client.sessionToken
}

func (h *renewHarness) expectPaths(t *testing.T, want ...string) {
	t.Helper()
	if got := h.srv.paths(); !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %v, want %v", got, want)
	}
}

func (h *renewHarness) expectReported(t *testing.T, want ...string) {
	t.Helper()
	got := h.reported()
	if len(want) == 0 && len(got) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reported failures = %v, want %v", got, want)
	}
}

func (h *renewHarness) expectEnded(t *testing.T) {
	t.Helper()
	if h.client.IsAuthenticated() || h.token() != "" || h.client.GetSessionKind() != SessionKindNone {
		t.Fatal("the session should have ended")
	}
}

func (h *renewHarness) expectLive(t *testing.T, token string) {
	t.Helper()
	if !h.client.IsAuthenticated() {
		t.Fatal("the session should be live")
	}
	if got := h.token(); got != token {
		t.Fatalf("session token = %q, want %q", got, token)
	}
}

// expiresAfter sets a signed session's end lifetime seconds after its
// timestamp.
func expiresAfter(lifetime int64) func(payload map[string]interface{}) {
	return func(payload map[string]interface{}) {
		issued, _ := time.Parse(time.RFC3339Nano, payload["timestamp"].(string))
		payload["expiresIn"] = issued.Unix() + lifetime
	}
}

func isoSeconds(seconds int64) string {
	return time.Unix(seconds, 0).UTC().Format("2006-01-02T15:04:05.000Z")
}

func TestSessionLifetimeComesFromSignedValues(t *testing.T) {
	base := time.Now().Truncate(time.Second).Unix()
	monthAgo := base - 30*86400
	cases := []struct {
		name string
		edit func(payload map[string]interface{})
		want float64
	}{
		// A server clock a month behind the local one changes nothing.
		{"iso_timestamp", func(p map[string]interface{}) {
			p["timestamp"] = isoSeconds(monthAgo)
			p["expiresIn"] = monthAgo + 3600
		}, 3600},
		{"unix_seconds_timestamp", func(p map[string]interface{}) {
			p["timestamp"] = monthAgo
			p["expiresIn"] = monthAgo + 1800
		}, 1800},
		{"license_expires_first", func(p map[string]interface{}) {
			p["timestamp"] = isoSeconds(base)
			p["expiresIn"] = base + 3600
			p["licenseExpiresAt"] = isoSeconds(base + 600)
		}, 600},
		{"license_expires_later", func(p map[string]interface{}) {
			p["timestamp"] = isoSeconds(base)
			p["expiresIn"] = base + 3600
			p["licenseExpiresAt"] = isoSeconds(base + 7200)
		}, 3600},
		{"license_expiry_unparseable", func(p map[string]interface{}) {
			p["timestamp"] = isoSeconds(base)
			p["expiresIn"] = base + 3600
			p["licenseExpiresAt"] = "never"
		}, 3600},
		{"license_expiry_null", func(p map[string]interface{}) {
			p["timestamp"] = isoSeconds(base)
			p["expiresIn"] = base + 3600
			p["licenseExpiresAt"] = nil
		}, 3600},
		// Without a usable timestamp the lifetime starts at the local wall clock.
		{"timestamp_absent", func(p map[string]interface{}) {
			delete(p, "timestamp")
			p["expiresIn"] = base + 900
		}, 900},
		{"timestamp_unparseable", func(p map[string]interface{}) {
			p["timestamp"] = "yesterday"
			p["expiresIn"] = base + 900
		}, 900},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			h.clocks.setWall(float64(base))
			srv.queue("/auth/validate", renewReply{edit: tc.edit})
			h.login(t)

			h.client.mu.Lock()
			lifetime := h.client.sessionLifetime
			h.client.mu.Unlock()
			if lifetime != tc.want {
				t.Fatalf("lifetime = %v, want %v", lifetime, tc.want)
			}
			h.clocks.advance(tc.want - 1)
			if !h.client.IsAuthenticated() {
				t.Fatal("authenticated one second before the end")
			}
			h.clocks.advance(1)
			if h.client.IsAuthenticated() {
				t.Fatal("still authenticated when no time is left")
			}
		})
	}
}

func TestLoginRejectsSessionWithNoTimeLeft(t *testing.T) {
	base := time.Now().Truncate(time.Second).Unix()
	cases := []struct {
		name string
		edit func(payload map[string]interface{})
	}{
		{"expires_at_timestamp", func(p map[string]interface{}) {
			p["timestamp"] = isoSeconds(base)
			p["expiresIn"] = base
		}},
		{"expires_before_timestamp", func(p map[string]interface{}) {
			p["timestamp"] = isoSeconds(base)
			p["expiresIn"] = base - 60
		}},
		{"license_already_expired", func(p map[string]interface{}) {
			p["timestamp"] = isoSeconds(base)
			p["expiresIn"] = base + 3600
			p["licenseExpiresAt"] = isoSeconds(base - 1)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			srv.queue("/auth/validate", renewReply{edit: tc.edit})

			result, err := h.client.Login("LICENSE-KEY")
			if result != nil || !errors.Is(err, ErrSessionExpired) || ErrorCode(err) != "session_expired" || IsTransient(err) {
				t.Fatalf("Login = %v, %v (code %q), want a definitive session_expired", result, err, ErrorCode(err))
			}
			h.client.mu.Lock()
			started := h.client.heartbeatCancel != nil
			h.client.mu.Unlock()
			if h.client.IsAuthenticated() || started {
				t.Fatalf("a session with no time left was stored (background started: %v)", started)
			}
		})
	}
}

// The monotonic clock cannot be set back and the wall clock counts a sleep;
// whichever moved further counts. IsAuthenticated only answers: it ends
// nothing and reports nothing.
func TestIsAuthenticatedCountsTheFurtherClock(t *testing.T) {
	cases := []struct {
		name string
		move func(*fakeClocks)
	}{
		{"both_clocks", func(c *fakeClocks) { c.advance(3600) }},
		{"wall_clock_set_back", func(c *fakeClocks) { c.advanceWall(-2 * 86400); c.advanceMono(3600) }},
		{"machine_slept", func(c *fakeClocks) { c.advanceWall(3600) }},
		{"wall_clock_set_forward", func(c *fakeClocks) { c.advanceWall(3600); c.advanceMono(5) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			h.login(t)
			if !h.client.IsAuthenticated() {
				t.Fatal("expected a live session after Login")
			}
			tc.move(h.clocks)
			if h.client.IsAuthenticated() {
				t.Fatal("IsAuthenticated stayed true after the lifetime ran out")
			}
			if h.token() != "token.validate" || h.client.GetSessionKind() != SessionKindOnline {
				t.Fatal("IsAuthenticated must not end the session")
			}
			h.expectReported(t)
			h.expectPaths(t, "/auth/validate")
		})
	}

	t.Run("constant_clock_error", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, nil)
		h.clocks.advanceWall(10 * 86400) // a local clock ten days fast
		h.login(t)
		h.clocks.advance(3599)
		if !h.client.IsAuthenticated() {
			t.Fatal("a wrong but steady local clock must not shorten the session")
		}
	})
}

func TestOfflineFileIsAuthenticatedUntilItsExpiry(t *testing.T) {
	vectors := loadOfflineVectors(t)
	bound := offlineCase(t, vectors, "good_bound")
	client, failures := newOfflineTestClient(t, bound, nil)
	clocks := installClocks(client, unixSeconds(parseVectorTime(t, bound.Now)))
	if _, err := client.LoginFromFile(bound.File); err != nil {
		t.Fatalf("LoginFromFile: %v", err)
	}
	expiry := unixSeconds(parseVectorTime(t, "2027-01-01T00:00:00.000Z"))
	clocks.setWall(expiry - 1)
	if !client.IsAuthenticated() {
		t.Fatal("authenticated one second before expiresAt")
	}
	clocks.setWall(expiry)
	if client.IsAuthenticated() {
		t.Fatal("still authenticated at expiresAt")
	}
	if client.GetSessionKind() != SessionKindOffline || client.OfflineLicense() == nil || len(*failures) != 0 {
		t.Fatal("an expired file must not end the session or report anything")
	}

	lifetime := offlineCase(t, vectors, "good_lifetime")
	forever, _ := newOfflineTestClient(t, lifetime, nil)
	foreverClocks := installClocks(forever, unixSeconds(parseVectorTime(t, lifetime.Now)))
	if _, err := forever.LoginFromFile(lifetime.File); err != nil {
		t.Fatalf("LoginFromFile: %v", err)
	}
	foreverClocks.advanceWall(500 * 365 * 86400)
	if !forever.IsAuthenticated() {
		t.Fatal("a file without expiresAt never expires")
	}
}

// The default mode refreshes with one check-in once at most
// max(lifetime/5, 2*HeartbeatInterval) is left.
func TestDefaultModeRefreshesNearTheEnd(t *testing.T) {
	cases := []struct {
		name     string
		lifetime int64
		interval time.Duration
		window   float64
	}{
		{"two_intervals", 3600, 15 * time.Minute, 1800},
		{"fifth_of_lifetime", 7 * 86400, 15 * time.Minute, 7 * 86400 / 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, func(cfg *Config) { cfg.HeartbeatInterval = tc.interval })
			srv.queue("/auth/validate", renewReply{edit: expiresAfter(tc.lifetime)})
			h.login(t)

			h.clocks.advance(float64(tc.lifetime) - tc.window - 1)
			if !h.tick() {
				t.Fatal("the tick ended background checks")
			}
			h.expectPaths(t, "/auth/validate")

			h.clocks.advance(1)
			if !h.tick() {
				t.Fatal("the refresh ended background checks")
			}
			h.expectPaths(t, "/auth/validate", "/auth/heartbeat")
			h.expectLive(t, "token.heartbeat")
			h.expectReported(t)
			if got := h.client.AppVariables(); !reflect.DeepEqual(got, map[string]interface{}{"tier": "pro"}) {
				t.Fatalf("a refresh without variables must keep them: %v", got)
			}

			// The refreshed session runs a full hour from its receipt.
			h.clocks.advance(3599)
			if !h.client.IsAuthenticated() {
				t.Fatal("the refreshed session should last its own lifetime")
			}
		})
	}
}

func TestDefaultModeRefreshAnswers(t *testing.T) {
	t.Run("session_expired_renews", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, nil)
		h.login(t)
		srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
		h.clocks.advance(3000)
		if !h.tick() {
			t.Fatal("the renewal ended background checks")
		}
		h.expectPaths(t, "/auth/validate", "/auth/heartbeat", "/auth/renew")
		h.expectLive(t, "token.renew")
		h.expectReported(t)
		// A renewal replaces both variable maps; absent means none.
		if got := h.client.AppVariables(); !reflect.DeepEqual(got, map[string]interface{}{"tier": "renewed"}) {
			t.Fatalf("app variables after renewal = %v", got)
		}
		if got := h.client.LicenseVariables(); len(got) != 0 {
			t.Fatalf("license variables after renewal = %v, want none", got)
		}
	})

	t.Run("definitive_ends_and_reports", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, nil)
		h.login(t)
		srv.queue("/auth/heartbeat", renewReply{status: 410, body: failedBody("revoked")})
		h.clocks.advance(3000)
		if h.tick() {
			t.Fatal("a definitive answer should stop background checks")
		}
		h.expectReported(t, "revoked")
		h.expectEnded(t)
		h.expectPaths(t, "/auth/validate", "/auth/heartbeat")
	})

	for _, reply := range []renewReply{
		{status: 500, body: failedBody("system_error")},
		{status: 503, body: "<html>unavailable</html>"},
		{status: 429, body: failedBody("no_credits")},
	} {
		reply := reply
		t.Run("transient_is_silent/"+http.StatusText(reply.status), func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			h.client.onHeartbeatFailure = nil // a transient must not even warn
			h.login(t)
			srv.queue("/auth/heartbeat", reply)
			h.clocks.advance(3000)
			if !h.tick() {
				t.Fatal("a transient refresh failure ended background checks")
			}
			h.expectReported(t)
			if h.stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want nothing", h.stderr.String())
			}
			h.expectLive(t, "token.validate")
			// The next tick tries again.
			if !h.tick() {
				t.Fatal("the retry ended background checks")
			}
			h.expectPaths(t, "/auth/validate", "/auth/heartbeat", "/auth/heartbeat")
			h.expectLive(t, "token.heartbeat")
		})
	}
}

func TestDefaultModeRenewsLapsedSession(t *testing.T) {
	for _, ttl := range []time.Duration{0, 2 * time.Hour} {
		ttl := ttl
		t.Run(ttl.String(), func(t *testing.T) {
			stubMachineIDReads(t, readOK(1), readOK(1))
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, func(cfg *Config) { cfg.SessionTTL = ttl })
			h.login(t)
			h.clocks.advance(3600)
			if h.client.IsAuthenticated() {
				t.Fatal("the session should have lapsed")
			}
			if !h.tick() {
				t.Fatal("the renewal ended background checks")
			}
			h.expectPaths(t, "/auth/validate", "/auth/renew")
			h.expectLive(t, "token.renew")
			h.expectReported(t)

			body := h.srv.last(t, "/auth/renew")
			keys := make([]string, 0, len(body))
			for key := range body {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			// The harness has no HWID override: the machine id read is the
			// stubbed one, so the report says machine-id and its read.
			want := []string{"appId", "appSecret", "hwid", "hwidRead", "hwidSource", "licenseKey", "nonce", "sessionToken"}
			if body["hwidSource"] != "machine-id" || body["hwidRead"] != "first" {
				t.Fatalf("renewal report = %v %v, want machine-id first", body["hwidSource"], body["hwidRead"])
			}
			if ttl > 0 {
				want = []string{"appId", "appSecret", "hwid", "hwidRead", "hwidSource", "licenseKey", "nonce", "sessionToken", "ttlSeconds"}
				if body["ttlSeconds"] != float64(7200) {
					t.Fatalf("ttlSeconds = %v, want 7200", body["ttlSeconds"])
				}
			}
			if !reflect.DeepEqual(keys, want) {
				t.Fatalf("renew request fields = %v, want %v", keys, want)
			}
			// The session being renewed, although its lifetime has run out.
			if body["sessionToken"] != "token.validate" {
				t.Fatalf("renew sent the session token %v, want the lapsed session's", body["sessionToken"])
			}
			if body["appId"] != "app" || body["appSecret"] != "secret" || body["licenseKey"] != "LICENSE-KEY" || body["hwid"] != h.client.HWID() {
				t.Fatalf("renew request = %v", body)
			}
			if nonce, _ := body["nonce"].(string); nonce == "" || nonce == h.srv.last(t, "/auth/validate")["nonce"] {
				t.Fatalf("renew needs a fresh nonce, got %v", body["nonce"])
			}

			h.clocks.advance(3599)
			if !h.client.IsAuthenticated() {
				t.Fatal("the renewed session should run its own lifetime")
			}
		})
	}
}

func TestRenewalFailures(t *testing.T) {
	cases := []struct {
		name      string
		reply     renewReply
		wantCode  string
		wantCause string
	}{
		{"hwid_mismatch", renewReply{status: 403, body: failedBody("hwid_mismatch")}, "hwid_mismatch", ""},
		{"revoked", renewReply{status: 410, body: failedBody("revoked")}, "revoked", ""},
		{"transient_after_lifetime", renewReply{status: 500, body: failedBody("system_error")}, "session_expired", "system_error"},
		// A server without the route: transient, and the lifetime is over.
		{"old_server_404_json", renewReply{status: 404, body: `{"message":"Not Found"}`}, "session_expired", "unexpected_response"},
		{"old_server_404_html", renewReply{status: 404, body: "<html>Not Found</html>"}, "session_expired", "http_error_404"},
		{"signed_for_another_device", renewReply{edit: func(p map[string]interface{}) { p["hwid"] = "other-device" }}, "signature_mismatch", ""},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			h.login(t)
			srv.queue("/auth/renew", tc.reply)
			h.clocks.advance(4000)
			if h.tick() {
				t.Fatal("the failed renewal should stop background checks")
			}
			h.expectReported(t, tc.wantCode)
			h.expectEnded(t)
			if tc.wantCause != "" {
				h.mu.Lock()
				cause, _ := h.failures[0].cause.(*Error)
				h.mu.Unlock()
				if cause == nil || cause.Code != tc.wantCause {
					t.Fatalf("cause = %v, want %s", cause, tc.wantCause)
				}
			}
		})
	}
}

// A check-in answered session_expired while the local lifetime still runs
// renews; a transient renewal failure then keeps the session, silently in
// the default mode and reported (with the renewal's code) for check-ins.
func TestRenewalTransientWhileTimeLeftKeepsSession(t *testing.T) {
	for _, online := range []bool{false, true} {
		online := online
		name := "default_mode"
		if online {
			name = "online_check_ins"
		}
		t.Run(name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = online })
			h.login(t)
			srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
			srv.queue("/auth/renew", renewReply{status: 503, body: failedBody("system_error")})
			h.clocks.advance(3000)
			if !h.tick() {
				t.Fatal("a transient renewal failure with time left ended background checks")
			}
			h.expectPaths(t, "/auth/validate", "/auth/heartbeat", "/auth/renew")
			h.expectLive(t, "token.validate")
			if online {
				h.expectReported(t, "system_error")
			} else {
				h.expectReported(t)
			}
		})
	}
}

func TestOnlineCheckInRenews(t *testing.T) {
	online := func(cfg *Config) { cfg.OnlineHeartbeat = true }

	t.Run("session_expired_answer", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, online)
		h.login(t)
		srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
		if !h.tick() {
			t.Fatal("the renewal ended background checks")
		}
		h.expectPaths(t, "/auth/validate", "/auth/heartbeat", "/auth/renew")
		h.expectLive(t, "token.renew")
		h.expectReported(t)
	})

	t.Run("transient_after_lifetime", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, online)
		h.login(t)
		srv.queue("/auth/heartbeat", renewReply{status: 500, body: failedBody("system_error")})
		h.clocks.advance(3600)
		if !h.tick() {
			t.Fatal("the renewal ended background checks")
		}
		h.expectPaths(t, "/auth/validate", "/auth/heartbeat", "/auth/renew")
		h.expectLive(t, "token.renew")
		h.expectReported(t)
	})

	t.Run("transient_with_time_left_is_reported", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, online)
		h.login(t)
		srv.queue("/auth/heartbeat", renewReply{status: 500, body: failedBody("system_error")})
		h.clocks.advance(60)
		if !h.tick() {
			t.Fatal("a transient failure ended background checks")
		}
		h.expectPaths(t, "/auth/validate", "/auth/heartbeat")
		h.expectReported(t, "system_error")
		h.expectLive(t, "token.validate")
	})
}

// With DisableAutoRenew the default mode makes no request after Login, as
// in 2.0.1, and the session ends when its lifetime runs out.
func TestDisableAutoRenewKeepsOldDefaultMode(t *testing.T) {
	srv := newRenewServer(t)
	h := newRenewHarness(t, srv, func(cfg *Config) { cfg.DisableAutoRenew = true })
	h.login(t)
	h.clocks.advance(3599)
	if !h.tick() {
		t.Fatal("the tick ended background checks with time left")
	}
	h.expectPaths(t, "/auth/validate")
	h.clocks.advance(1)
	if h.tick() {
		t.Fatal("background checks should stop once the session lapsed")
	}
	h.expectPaths(t, "/auth/validate")
	h.expectReported(t, "session_expired")
	h.expectEnded(t)
}

// Logout or Login while a renewal is in flight discards its result.
func TestRenewalInFlightIsDiscarded(t *testing.T) {
	for _, action := range []string{"Logout", "Login"} {
		action := action
		t.Run(action, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			h.login(t)
			<-srv.received
			release := make(chan struct{})
			srv.queue("/auth/renew", renewReply{hold: release})
			h.clocks.advance(3600)

			done := make(chan bool)
			go func() { done <- h.tick() }()
			if path := <-srv.received; path != "/auth/renew" {
				t.Fatalf("request = %s, want /auth/renew", path)
			}
			if action == "Logout" {
				h.client.Logout()
			} else {
				h.login(t)
			}
			close(release)
			<-done

			h.expectReported(t)
			if action == "Logout" {
				h.expectEnded(t)
			} else {
				h.expectLive(t, "token.validate")
			}
		})
	}
}

func TestIntervalWarningAtConstruction(t *testing.T) {
	cases := []struct {
		name     string
		interval time.Duration
		ttl      time.Duration
		online   bool
		want     string
	}{
		{"default_interval", 0, 0, false, ""},
		{"just_under_half", 12*time.Hour - time.Second, 0, false, ""},
		{"half_default_ttl", 12 * time.Hour, 0, false, "43200s is at least half the session TTL 86400s"},
		{"online_mode_too", 12 * time.Hour, 0, true, "43200s is at least half the session TTL 86400s"},
		{"requested_ttl", time.Hour, 2 * time.Hour, false, "3600s is at least half the session TTL 7200s"},
		{"ttl_raised_to_an_hour", 30 * time.Minute, 10 * time.Minute, false, "1800s is at least half the session TTL 3600s"},
		{"ttl_lowered_to_a_week", 84 * time.Hour, 30 * 24 * time.Hour, false, "302400s is at least half the session TTL 604800s"},
		{"fraction_of_a_second", 1800*time.Second + 500*time.Millisecond, time.Hour, false, "1800.5s is at least half the session TTL 3600s"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			previous := defaultStderr
			defaultStderr = &stderr
			defer func() { defaultStderr = previous }()

			_, err := New(Config{
				AppID:             "app",
				AppSecret:         "secret",
				PublicKey:         loadVectors(t).PublicKey,
				HWIDOverride:      "device",
				HeartbeatInterval: tc.interval,
				SessionTTL:        tc.ttl,
				OnlineHeartbeat:   tc.online,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			want := ""
			if tc.want != "" {
				want = "AuthForge: heartbeatInterval " + tc.want + "; sessions may lapse between background checks\n"
			}
			if stderr.String() != want {
				t.Fatalf("stderr = %q, want %q", stderr.String(), want)
			}
		})
	}
}
