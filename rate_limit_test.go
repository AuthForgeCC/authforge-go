package authforge

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The server explains a rate_limited answer with three unsigned fields
// (limit, limitPerMinute, retryAfter). The SDK shows them in the failure's
// message and changes nothing else: the code, the sentinel, the
// classification and the retries stay as they were.

// bareRateLimited is the message of a rate_limited failure without an
// explanation, as every release so far reported it.
const bareRateLimited = "authforge: rate limited: rate_limited"

// rateLimitedBody is a rate_limited answer carrying fields, a comma-separated
// list of JSON members ("" for the bare answer of an older server).
func rateLimitedBody(fields string) string {
	if fields == "" {
		return failedBody("rate_limited")
	}
	return `{"status":"failed","error":"rate_limited",` + fields + `}`
}

func rateLimitedReplies(status int, bodies ...string) []renewReply {
	replies := make([]renewReply, 0, len(bodies))
	for _, body := range bodies {
		replies = append(replies, renewReply{status: status, body: body})
	}
	return replies
}

func countPath(paths []string, path string) int {
	count := 0
	for _, seen := range paths {
		if seen == path {
			count++
		}
	}
	return count
}

func recordSleeps(client *Client) *[]time.Duration {
	sleeps := &[]time.Duration{}
	client.sleep = func(d time.Duration) { *sleeps = append(*sleeps, d) }
	return sleeps
}

func TestRateLimitMessage(t *testing.T) {
	const license20 = "rate_limited: this license was checked more than 20 times in the last minute"
	const retry37 = "rate_limited: retry in 37 seconds"
	cases := []struct {
		name   string
		fields string
		want   string
	}{
		{"license", `"limit":"license","limitPerMinute":20,"retryAfter":37`, license20 + "; retry in 37 seconds"},
		{"seat_one_second", `"limit":"seat","limitPerMinute":20,"retryAfter":1`, "rate_limited: this device checked this license more than 20 times in the last minute; retry in 1 second"},
		{"device", `"limit":"device","limitPerMinute":6,"retryAfter":60`, "rate_limited: this device checked this license more than 6 times in the last minute; retry in 60 seconds"},
		{"shared_license", `"limit":"shared_license","limitPerMinute":300,"retryAfter":12`, "rate_limited: this license was checked more than 300 times in the last minute across all its devices; retry in 12 seconds"},
		{"ip", `"limit":"ip","limitPerMinute":30,"retryAfter":5`, "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds"},
		{"bare", ``, "rate_limited"},

		// Without a usable retryAfter there is no retry part.
		{"retry_after_missing", `"limit":"license","limitPerMinute":20`, license20},
		{"retry_after_61", `"limit":"license","limitPerMinute":20,"retryAfter":61`, license20},
		{"retry_after_3600", `"limit":"license","limitPerMinute":20,"retryAfter":3600`, license20},
		{"retry_after_0", `"limit":"license","limitPerMinute":20,"retryAfter":0`, license20},
		{"retry_after_negative", `"limit":"license","limitPerMinute":20,"retryAfter":-37`, license20},
		{"retry_after_string", `"limit":"license","limitPerMinute":20,"retryAfter":"37"`, license20},
		{"retry_after_fraction", `"limit":"license","limitPerMinute":20,"retryAfter":37.5`, license20},
		{"retry_after_true", `"limit":"license","limitPerMinute":20,"retryAfter":true`, license20},
		{"retry_after_null", `"limit":"license","limitPerMinute":20,"retryAfter":null`, license20},
		{"retry_after_array", `"limit":"license","limitPerMinute":20,"retryAfter":[37]`, license20},

		// The limit part needs a known limit and a usable limitPerMinute.
		{"limit_unknown", `"limit":"galaxy","limitPerMinute":20,"retryAfter":37`, retry37},
		{"limit_missing", `"limitPerMinute":20,"retryAfter":37`, retry37},
		{"limit_other_case", `"limit":"License","limitPerMinute":20,"retryAfter":37`, retry37},
		{"limit_with_space", `"limit":"license ","limitPerMinute":20,"retryAfter":37`, retry37},
		{"limit_number", `"limit":7,"limitPerMinute":20,"retryAfter":37`, retry37},
		{"limit_null", `"limit":null,"limitPerMinute":20,"retryAfter":37`, retry37},
		{"limit_array", `"limit":["license"],"limitPerMinute":20,"retryAfter":37`, retry37},
		{"per_minute_missing", `"limit":"license","retryAfter":37`, retry37},
		{"per_minute_string", `"limit":"license","limitPerMinute":"20","retryAfter":37`, retry37},
		{"per_minute_fraction", `"limit":"license","limitPerMinute":20.5,"retryAfter":37`, retry37},
		{"per_minute_0", `"limit":"license","limitPerMinute":0,"retryAfter":37`, retry37},
		{"per_minute_negative", `"limit":"license","limitPerMinute":-20,"retryAfter":37`, retry37},
		{"per_minute_true", `"limit":"license","limitPerMinute":true,"retryAfter":37`, retry37},
		{"per_minute_null", `"limit":"license","limitPerMinute":null,"retryAfter":37`, retry37},
		{"per_minute_100001", `"limit":"license","limitPerMinute":100001,"retryAfter":37`, retry37},
		{"per_minute_huge", `"limit":"license","limitPerMinute":1e300,"retryAfter":37`, retry37},

		// The ends of the ranges count.
		{"per_minute_1", `"limit":"ip","limitPerMinute":1,"retryAfter":60`, "rate_limited: this IP address sent more than 1 requests in the last minute; retry in 60 seconds"},
		{"per_minute_100000", `"limit":"license","limitPerMinute":100000`, "rate_limited: this license was checked more than 100000 times in the last minute"},
		// A whole number written another way is still that number.
		{"whole_numbers_written_otherwise", `"limit":"license","limitPerMinute":2e1,"retryAfter":37.0`, license20 + "; retry in 37 seconds"},

		{"nothing_usable", `"limit":"galaxy","limitPerMinute":"20","retryAfter":61`, "rate_limited"},
		{"fields_not_top_level", `"details":{"limit":"license","limitPerMinute":20,"retryAfter":37}`, "rate_limited"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Decoded as postJSON decodes a response body.
			var response map[string]interface{}
			if err := json.Unmarshal([]byte(rateLimitedBody(tc.fields)), &response); err != nil {
				t.Fatal(err)
			}
			if got := rateLimitMessage(response); got != tc.want {
				t.Fatalf("message = %q, want %q", got, tc.want)
			}

			failure := rateLimitedError(response)
			if want := "authforge: rate limited: " + tc.want; failure.Error() != want {
				t.Fatalf("Error() = %q, want %q", failure.Error(), want)
			}
			if ErrorCode(failure) != "rate_limited" || !errors.Is(failure, ErrRateLimited) || !IsTransient(failure) {
				t.Fatalf("%v (code %q) should be a transient rate_limited matching ErrRateLimited", failure, ErrorCode(failure))
			}
		})
	}

	// Without an explanation the failure is the one earlier releases built.
	if bare := rateLimitedError(map[string]interface{}{}); !reflect.DeepEqual(bare, mapServerError("rate_limited")) || bare.Error() != bareRateLimited {
		t.Fatalf("bare failure = %#v, want %#v", bare, mapServerError("rate_limited"))
	}
}

// Every request shares one path to the failure, so each surface must report
// the explanation, keep the code, the sentinel and the classification, and
// retry as before: three attempts, after 2s and then 5s, whatever retryAfter
// says.
func TestRateLimitedFailureOnEverySurface(t *testing.T) {
	answers := []struct {
		name string
		body string
		want string
	}{
		{
			"explained",
			rateLimitedBody(`"limit":"license","limitPerMinute":20,"retryAfter":60`),
			bareRateLimited + ": this license was checked more than 20 times in the last minute; retry in 60 seconds",
		},
		{"older_server", failedBody("rate_limited"), bareRateLimited},
		{"gateway_without_code", `{"message":"Too Many Requests"}`, bareRateLimited},
	}
	backgroundFailure := func(t *testing.T, h *renewHarness) error {
		t.Helper()
		if !h.tick() {
			t.Fatal("a rate limit ended background checks")
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.failures) != 1 {
			t.Fatalf("background failures = %v, want one", h.failures)
		}
		return h.failures[0]
	}
	surfaces := []struct {
		name string
		path string
		// session says the surface needs a login first; it runs before the
		// rate-limited answers are queued.
		session bool
		prepare func(h *renewHarness)
		run     func(t *testing.T, h *renewHarness) error
	}{
		{"Login", "/auth/validate", false, nil, func(t *testing.T, h *renewHarness) error {
			_, err := h.client.Login("LICENSE-KEY")
			return err
		}},
		{"ValidateLicense", "/auth/validate", false, nil, func(t *testing.T, h *renewHarness) error {
			_, err := h.client.ValidateLicense("LICENSE-KEY")
			return err
		}},
		{"check-in", "/auth/heartbeat", true, nil, backgroundFailure},
		{"renewal", "/auth/renew", true, func(h *renewHarness) {
			h.srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
		}, backgroundFailure},
		{"ActivateOffline", "/auth/offline/activate", false, nil, func(t *testing.T, h *renewHarness) error {
			return h.client.ActivateOffline("LICENSE-KEY", "")
		}},
		{"SelfBan", "/auth/selfban", false, nil, func(t *testing.T, h *renewHarness) error {
			_, err := h.client.SelfBan("LICENSE-KEY", "", false, true, false)
			return err
		}},
		{"SelfBan_with_session", "/auth/selfban", true, nil, func(t *testing.T, h *renewHarness) error {
			_, err := h.client.SelfBan("", "", false, true, false)
			return err
		}},
	}
	for _, surface := range surfaces {
		for _, answer := range answers {
			t.Run(surface.name+"/"+answer.name, func(t *testing.T) {
				srv := newRenewServer(t)
				h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })
				if surface.session {
					h.login(t)
				}
				if surface.prepare != nil {
					surface.prepare(h)
				}
				srv.queue(surface.path, rateLimitedReplies(429, answer.body, answer.body, answer.body)...)
				sleeps := recordSleeps(h.client)

				err := surface.run(t, h)

				if err == nil {
					t.Fatal("expected a rate_limited failure")
				}
				if err.Error() != answer.want {
					t.Fatalf("Error() = %q, want %q", err.Error(), answer.want)
				}
				var failure *Error
				if !errors.As(err, &failure) || failure.Code != "rate_limited" || ErrorCode(err) != "rate_limited" {
					t.Fatalf("code = %q (%T), want rate_limited", ErrorCode(err), err)
				}
				if !errors.Is(err, ErrRateLimited) {
					t.Fatalf("errors.Is(%v, ErrRateLimited) = false", err)
				}
				if !IsTransient(err) || !failure.IsTransient() || failure.IsFatal() {
					t.Fatal("rate_limited should be transient")
				}
				if answer.want == bareRateLimited && !reflect.DeepEqual(err, mapServerError("rate_limited")) {
					t.Fatalf("failure = %#v, want the one earlier releases returned: %#v", err, mapServerError("rate_limited"))
				}
				if got := countPath(srv.paths(), surface.path); got != 3 {
					t.Fatalf("%d requests to %s, want 3", got, surface.path)
				}
				if want := []time.Duration{2 * time.Second, 5 * time.Second}; !reflect.DeepEqual(*sleeps, want) {
					t.Fatalf("waits = %v, want %v", *sleeps, want)
				}
				if surface.session {
					h.expectLive(t, "token.validate")
				} else if h.client.IsAuthenticated() {
					t.Fatal("a rate-limited request must not authenticate")
				}
			})
		}
	}
}

// The reported failure explains the answer to the last attempt.
func TestRateLimitedFailureComesFromLastAttempt(t *testing.T) {
	explained := rateLimitedBody(`"limit":"ip","limitPerMinute":30,"retryAfter":5`)
	bare := failedBody("rate_limited")
	gateway := `{"message":"Too Many Requests"}`
	const explainedMessage = bareRateLimited + ": this IP address sent more than 30 requests in the last minute; retry in 5 seconds"
	cases := []struct {
		name   string
		bodies []string
		want   string
	}{
		{"explained_last", []string{bare, gateway, explained}, explainedMessage},
		{"bare_last", []string{explained, explained, bare}, bareRateLimited},
		{"gateway_last", []string{explained, explained, gateway}, bareRateLimited},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			srv.queue("/auth/validate", rateLimitedReplies(429, tc.bodies...)...)

			_, err := h.client.Login("LICENSE-KEY")
			if err == nil || err.Error() != tc.want || ErrorCode(err) != "rate_limited" {
				t.Fatalf("Login err = %v (code %q), want %q", err, ErrorCode(err), tc.want)
			}
			h.expectPaths(t, "/auth/validate", "/auth/validate", "/auth/validate")
		})
	}
}

// An explained rate limit is retried like a bare one: retryAfter (60 here)
// makes nothing wait, and a retry that succeeds is the answer.
func TestExplainedRateLimitIsRetriedAsBefore(t *testing.T) {
	srv := newRenewServer(t)
	h := newRenewHarness(t, srv, nil)
	explained := rateLimitedBody(`"limit":"license","limitPerMinute":20,"retryAfter":60`)
	srv.queue("/auth/validate", rateLimitedReplies(429, explained, explained)...)
	sleeps := recordSleeps(h.client)

	h.login(t)

	h.expectPaths(t, "/auth/validate", "/auth/validate", "/auth/validate")
	h.expectLive(t, "token.validate")
	if want := []time.Duration{2 * time.Second, 5 * time.Second}; !reflect.DeepEqual(*sleeps, want) {
		t.Fatalf("waits = %v, want %v", *sleeps, want)
	}
}

// The fields are read only for rate_limited: another answer that carries
// them is reported as before and is not retried.
func TestRateLimitFieldsAreIgnoredForOtherCodes(t *testing.T) {
	const fields = `,"limit":"license","limitPerMinute":20,"retryAfter":37}`
	cases := []struct {
		code   string
		status int
		want   string
	}{
		{"no_credits", 429, "authforge: no credits: no_credits"},
		{"app_burn_cap_reached", 429, "authforge: app credit burn cap reached: app_burn_cap_reached"},
		{"demo_quota_exceeded", 429, "authforge: demo_quota_exceeded"},
		{"invalid_key", 401, "authforge: invalid license key: invalid_key"},
		{"some_future_code", 429, "authforge: some_future_code"},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			srv.queue("/auth/validate", renewReply{status: tc.status, body: `{"status":"failed","error":"` + tc.code + `"` + fields})
			sleeps := recordSleeps(h.client)

			_, err := h.client.Login("LICENSE-KEY")
			if err == nil || err.Error() != tc.want || ErrorCode(err) != tc.code {
				t.Fatalf("Login err = %v (code %q), want %q", err, ErrorCode(err), tc.want)
			}
			if !reflect.DeepEqual(err, mapServerError(tc.code)) {
				t.Fatalf("failure = %#v, want %#v", err, mapServerError(tc.code))
			}
			h.expectPaths(t, "/auth/validate")
			if len(*sleeps) != 0 {
				t.Fatalf("waits = %v, want none", *sleeps)
			}
		})
	}

	// A 429 without an error code is the gateway's; its fields explain nothing.
	t.Run("gateway_with_fields", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, nil)
		body := `{"message":"Too Many Requests"` + fields
		srv.queue("/auth/validate", rateLimitedReplies(429, body, body, body)...)

		_, err := h.client.Login("LICENSE-KEY")
		if !reflect.DeepEqual(err, mapServerError("rate_limited")) {
			t.Fatalf("Login err = %#v, want the bare rate_limited", err)
		}
		h.expectPaths(t, "/auth/validate", "/auth/validate", "/auth/validate")
	})
}

// The answer is not signed, so none of its text may reach the failure: limit
// only selects one of the SDK's own sentences.
func TestRateLimitedFailureCopiesNoServerText(t *testing.T) {
	cases := []struct {
		name   string
		fields string
		want   string
	}{
		{"markup", `"limit":"<script>alert(1)</script>","limitPerMinute":20,"retryAfter":37`, bareRateLimited + ": retry in 37 seconds"},
		{"format_verbs", `"limit":"license%s%d%!v","limitPerMinute":20`, bareRateLimited},
		{"text_in_numbers", `"limit":"license","limitPerMinute":"<b>20</b>","retryAfter":"soon, call 555-0100","message":"visit evil.example"`, bareRateLimited},
		{"long_text", `"limit":"` + strings.Repeat("license ", 400) + `","limitPerMinute":20,"retryAfter":37`, bareRateLimited + ": retry in 37 seconds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			body := rateLimitedBody(tc.fields)
			srv.queue("/auth/validate", rateLimitedReplies(429, body, body, body)...)

			_, err := h.client.Login("LICENSE-KEY")
			if err == nil || err.Error() != tc.want || ErrorCode(err) != "rate_limited" {
				t.Fatalf("Login err = %v (code %q), want %q", err, ErrorCode(err), tc.want)
			}
			printed := fmt.Sprintf("%v|%+v|%#v", err, err, err)
			for _, forged := range []string{"script", "alert", "%s", "<b>", "soon", "555", "evil", "license license"} {
				if strings.Contains(printed, forged) {
					t.Fatalf("server text %q reached the failure: %s", forged, printed)
				}
			}
		})
	}
}

// OnFailure has no code, only this string, so for a rate limit it keeps
// receiving the text it always did; the stderr warning prints the code.
func TestExplainedRateLimitKeepsLegacyCallbackAndWarningText(t *testing.T) {
	explained := rateLimitedBody(`"limit":"device","limitPerMinute":6,"retryAfter":60`)

	t.Run("OnFailure", func(t *testing.T) {
		srv := newRenewServer(t)
		var messages []string
		h := newRenewHarness(t, srv, func(cfg *Config) {
			cfg.OnlineHeartbeat = true
			cfg.OnHeartbeatFailure = nil
			cfg.OnFailure = func(msg string) { messages = append(messages, msg) }
		})
		h.login(t)
		srv.queue("/auth/heartbeat", rateLimitedReplies(429, explained, explained, explained)...)

		if !h.tick() {
			t.Fatal("a rate limit ended background checks")
		}
		if !reflect.DeepEqual(messages, []string{bareRateLimited}) {
			t.Fatalf("OnFailure received %q, want %q once", messages, bareRateLimited)
		}
		h.expectLive(t, "token.validate")
	})

	t.Run("stderr", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, func(cfg *Config) {
			cfg.OnlineHeartbeat = true
			cfg.OnHeartbeatFailure = nil
		})
		h.login(t)
		srv.queue("/auth/heartbeat", rateLimitedReplies(429, explained, explained, explained)...)

		if !h.tick() {
			t.Fatal("a rate limit ended background checks")
		}
		if want := "AuthForge: background check failed (rate_limited); retrying next interval\n"; h.stderr.String() != want {
			t.Fatalf("stderr = %q, want %q", h.stderr.String(), want)
		}
	})
}
