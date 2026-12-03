package authforge

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// lossyTransport delivers requests to the server but, for the first lose[path]
// requests to a path, throws the answer away and fails as a reset
// connection would: the server saw the request, the client got no response.
type lossyTransport struct {
	mu     sync.Mutex
	lose   map[string]int
	nonces map[string][]string
}

func (l *lossyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		return nil, err
	}
	var body map[string]interface{}
	_ = json.Unmarshal(raw, &body)
	nonce, _ := body["nonce"].(string)

	l.mu.Lock()
	if l.nonces == nil {
		l.nonces = map[string][]string{}
	}
	l.nonces[r.URL.Path] = append(l.nonces[r.URL.Path], nonce)
	lost := l.lose[r.URL.Path] > 0
	if lost {
		l.lose[r.URL.Path]--
	}
	l.mu.Unlock()

	clone := r.Clone(r.Context())
	clone.Body = io.NopCloser(bytes.NewReader(raw))
	clone.ContentLength = int64(len(raw))
	response, err := http.DefaultTransport.RoundTrip(clone)
	if err != nil || !lost {
		return response, err
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	return nil, errors.New("read tcp: connection reset by peer")
}

func (l *lossyTransport) sent(path string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.nonces[path]...)
}

// A request whose answer was lost is sent again once, with a fresh nonce,
// and the answer is checked against the nonce of the attempt it answers.
func TestLostResponseIsRetriedWithFreshNonce(t *testing.T) {
	srv := newRenewServer(t)
	h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })
	transport := &lossyTransport{lose: map[string]int{"/auth/validate": 1, "/auth/heartbeat": 1, "/auth/renew": 1}}
	h.client.httpClient.Transport = transport
	var sleeps []time.Duration
	h.client.sleep = func(d time.Duration) { sleeps = append(sleeps, d) }

	h.login(t)
	if !h.tick() {
		t.Fatal("the check-in ended background checks")
	}
	srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
	if !h.tick() {
		t.Fatal("the renewal ended background checks")
	}

	h.expectPaths(t, "/auth/validate", "/auth/validate", "/auth/heartbeat", "/auth/heartbeat", "/auth/heartbeat", "/auth/renew", "/auth/renew")
	h.expectReported(t)
	h.expectLive(t, "token.renew")
	if want := []time.Duration{2 * time.Second, 2 * time.Second, 2 * time.Second}; !reflect.DeepEqual(sleeps, want) {
		t.Fatalf("retry delays = %v, want %v", sleeps, want)
	}
	seen := map[string]string{}
	for _, path := range []string{"/auth/validate", "/auth/heartbeat", "/auth/renew"} {
		for _, nonce := range transport.sent(path) {
			if nonce == "" {
				t.Fatalf("%s attempt without a nonce", path)
			}
			if previous, reused := seen[nonce]; reused {
				t.Fatalf("nonce %q sent twice (%s, then %s)", nonce, previous, path)
			}
			seen[nonce] = path
		}
	}
}

// Any HTTP response is the answer: only a request that got none is sent
// again (a rate limit aside).
func TestHTTPResponseIsNeverRetried(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		code   string
	}{
		{"html_502", 502, "<html>Bad Gateway</html>", "http_error_502"},
		{"system_error", 500, failedBody("system_error"), "system_error"},
		{"empty_200", 200, "", "invalid_json_response"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			var sleeps []time.Duration
			h.client.sleep = func(d time.Duration) { sleeps = append(sleeps, d) }
			srv.queue("/auth/validate", renewReply{status: tc.status, body: tc.body})

			if _, err := h.client.Login("LICENSE-KEY"); ErrorCode(err) != tc.code {
				t.Fatalf("Login err = %v (code %q), want %s", err, ErrorCode(err), tc.code)
			}
			h.expectPaths(t, "/auth/validate")
			if len(sleeps) != 0 {
				t.Fatalf("an HTTP response was retried after %v", sleeps)
			}
		})
	}
}

// A response cut short after its headers arrived is not sent again either.
func TestResponseCutShortIsNotRetried(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	var requests int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				request, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, request.Body)
				atomic.AddInt32(&requests, 1)
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 400\r\nConnection: close\r\n\r\n{\"status\":"))
			}(conn)
		}
	}()

	client, err := New(Config{
		AppID:        "app",
		AppSecret:    "secret",
		PublicKey:    loadVectors(t).PublicKey,
		HWIDOverride: "device",
		APIBaseURL:   "http://" + listener.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var sleeps []time.Duration
	client.sleep = func(d time.Duration) { sleeps = append(sleeps, d) }

	if _, err := client.ValidateLicense("LICENSE-KEY"); ErrorCode(err) != "network_error" {
		t.Fatalf("err = %v (code %q), want network_error", err, ErrorCode(err))
	}
	if got := atomic.LoadInt32(&requests); got != 1 || len(sleeps) != 0 {
		t.Fatalf("%d requests and delays %v, want one request and no retry", got, sleeps)
	}
}
