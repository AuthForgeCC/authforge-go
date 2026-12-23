// Package authforge is the official Go SDK for AuthForge (https://authforge.cc):
// software licensing with license keys, HWID locking and Ed25519-verified
// responses. Activate a license online with Login, then keep running on the
// signed session, or opt in to online check-ins.
package authforge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultAPIBaseURL = "https://auth.authforge.cc"
	renewPath         = "/auth/renew"

	// The server's session TTL: 24h by default, requests clamped to [1h, 7d].
	defaultSessionTTLSeconds = 86400
	minSessionTTLSeconds     = 3600
	maxSessionTTLSeconds     = 604800
)

// Every API request names the SDK and its version so the server can tell
// client builds apart. The version is taken from activationRequestSDKTag,
// the one place the release tooling stamps it.
const (
	sdkHeaderName  = "X-AuthForge-SDK"
	sdkHeaderValue = "authforge-" + activationRequestSDKTag
)

var (
	ErrInvalidApp            = errors.New("authforge: invalid app credentials")
	ErrInvalidKey            = errors.New("authforge: invalid license key")
	ErrExpired               = errors.New("authforge: license expired")
	ErrRevoked               = errors.New("authforge: license revoked")
	ErrHwidMismatch          = errors.New("authforge: HWID slots full")
	ErrNoCredits             = errors.New("authforge: no credits")
	ErrAppBurnCapReached     = errors.New("authforge: app credit burn cap reached")
	ErrBlocked               = errors.New("authforge: blocked")
	ErrRateLimited           = errors.New("authforge: rate limited")
	ErrReplayDetected        = errors.New("authforge: replay detected")
	ErrAppDisabled           = errors.New("authforge: app disabled")
	ErrSessionExpired        = errors.New("authforge: session expired")
	ErrRevokeRequiresSession = errors.New("authforge: revoke requires session-authenticated self-ban")
	ErrBadRequest            = errors.New("authforge: bad request")
	ErrServerError           = errors.New("authforge: server error")
	ErrSignatureMismatch     = errors.New("authforge: signature verification failed")
	// ErrAppSecretRequired matches app_secret_required: the app requires its
	// app secret and the request sent none (the client has no
	// Config.AppSecret). It is definitive: set Config.AppSecret, or stop
	// requiring the secret in the AuthForge dashboard under the app's
	// Settings, General, "App secret requirement".
	ErrAppSecretRequired = errors.New("authforge: app secret required")
	// ErrKillSwitch matches kill_switch: the app's owner switched the app off
	// for its users (the kill switch in the dashboard). Login, ValidateLicense,
	// a renewal, a check-in and ActivateOffline fail with it while the switch
	// is on. Error.KillSwitchMessage holds the owner's text for the users, if
	// there is one. It is definitive, and reported only from a refusal the
	// server signed for the request at hand (see Error).
	ErrKillSwitch = errors.New("authforge: kill_switch")
	// ErrSignedOut matches signed_out: the session was issued before "sign
	// out everywhere" on its license, and ended at its check-in or renewal.
	// The license is still active and a new Login works. It is definitive,
	// and reported only from a signed refusal, as ErrKillSwitch is.
	ErrSignedOut = errors.New("authforge: signed_out")
	// Self-serve offline activation (ActivateOffline) refusals.
	ErrOfflineActivationDisabled          = errors.New("authforge: offline activation disabled for this app")
	ErrOfflineActivationRequiresPerpetual = errors.New("authforge: offline activation requires a perpetual license")
	ErrOfflineActivationRequiresSeats     = errors.New("authforge: offline activation requires a seat-limited license")
	ErrOfflineActivationLimitReached      = errors.New("authforge: offline activation machine limit reached")
	// ErrOfflineFileRejected is returned by ActivateOffline when the file the
	// server sent fails local verification. The verifier's reason is in the
	// message, and errors.Is also matches the ErrOffline* verifier sentinel.
	ErrOfflineFileRejected = errors.New("authforge: offline activation file rejected")
	// ErrOfflineSession is returned by SelfBan when the client authenticated
	// with LoginFromFile and no explicit license key / session token was
	// given: an offline session has no server session and never phones home.
	ErrOfflineSession = errors.New("authforge: offline_session")
)

var serverErrorSentinels = map[string]error{
	"invalid_app":             ErrInvalidApp,
	"app_secret_required":     ErrAppSecretRequired,
	"invalid_key":             ErrInvalidKey,
	"expired":                 ErrExpired,
	"revoked":                 ErrRevoked,
	"hwid_mismatch":           ErrHwidMismatch,
	"no_credits":              ErrNoCredits,
	"app_burn_cap_reached":    ErrAppBurnCapReached,
	"blocked":                 ErrBlocked,
	"rate_limited":            ErrRateLimited,
	"replay_detected":         ErrReplayDetected,
	"app_disabled":            ErrAppDisabled,
	"session_expired":         ErrSessionExpired,
	"revoke_requires_session": ErrRevokeRequiresSession,
	"bad_request":             ErrBadRequest,
	"malformed_request":       ErrBadRequest,
	"demo_quota_exceeded":     nil,
	"server_error":            ErrServerError,
	"system_error":            ErrServerError,
	// Only inside a refusal the server signed: see signedOnlyErrorCodes.
	"kill_switch": ErrKillSwitch,
	"signed_out":  ErrSignedOut,

	"offline_activation_disabled":           ErrOfflineActivationDisabled,
	"offline_activation_requires_perpetual": ErrOfflineActivationRequiresPerpetual,
	"offline_activation_requires_seats":     ErrOfflineActivationRequiresSeats,
	"offline_activation_limit_reached":      ErrOfflineActivationLimitReached,
	"offline_file_rejected":                 ErrOfflineFileRejected,
}

// appSecretRequiredMessage is what an app_secret_required failure says after
// the sentinel's text: the app requires its app secret and this client sent
// none. The failure is final until the client is given the secret or the
// app's setting is changed, so the message names both.
const appSecretRequiredMessage = "app_secret_required: this app requires its app secret and the request sent none. " +
	"Give the client the app secret, or stop requiring it in the AuthForge dashboard: " +
	"the app's Settings, General, App secret requirement"

// Codes where AuthForge definitively rejected the session or license. Every
// other code is transient: network_error, timeout, rate_limited,
// system_error, server_error, no_credits, demo_quota_exceeded,
// app_burn_cap_reached, bad_request, invalid_key, every http_error_<status>,
// invalid_json_response, unexpected_response, SDK-local codes such as
// nonce_mismatch, and codes this SDK version doesn't know yet.
//
// kill_switch (the app was switched off for its users) and signed_out ("sign
// out everywhere" on the license) are reported only from a refusal the server
// signed for the request at hand; an answer that carries either without a
// valid signature is unexpected_response, which is transient.
var definitiveErrorCodes = map[string]struct{}{
	"revoked":             {},
	"expired":             {},
	"hwid_mismatch":       {},
	"blocked":             {},
	"session_expired":     {},
	"malformed_request":   {},
	"app_disabled":        {},
	"invalid_app":         {},
	"app_secret_required": {},
	"signature_mismatch":  {},
	"kill_switch":         {},
	"signed_out":          {},

	"offline_activation_disabled":           {},
	"offline_activation_requires_perpetual": {},
	"offline_activation_requires_seats":     {},
	"offline_activation_limit_reached":      {},
	"offline_file_rejected":                 {},
}

// signedOnlyErrorCodes are the codes of the kill switch and of "sign out
// everywhere". The server sends them only inside a signed refusal, next to an
// unsigned code that older SDKs know (app_disabled, session_expired). They
// end a session, so this SDK takes them from a refusal it has verified
// (readSignedFailure) and from nowhere else: as the unsigned error of an
// answer they are unexpected_response (mapServerError).
var signedOnlyErrorCodes = map[string]struct{}{
	"kill_switch": {},
	"signed_out":  {},
}

// errSessionReplaced reports a check-in whose session was logged out or
// replaced while the request was in flight; its result is discarded.
var errSessionReplaced = errors.New("authforge: session replaced during check-in")

var serverErrorCodeRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Error is a failure with a machine-readable Code: the server's error code
// ("revoked", "hwid_mismatch", ...) or an SDK code ("network_error",
// "timeout", "http_error_502", "signature_mismatch", ...). errors.Is still
// matches the sentinel errors (ErrRevoked, ErrHwidMismatch, ...) and the
// underlying transport error.
//
// For a server code, Error() is the sentinel's text followed by the code,
// for example "authforge: license revoked: revoked". For app_secret_required
// it goes on to say what to change (set Config.AppSecret, or stop requiring
// the secret in the dashboard); Code stays "app_secret_required".
//
// Two codes come only from a refusal that AuthForge signed for the request
// at hand: "kill_switch" (the app's owner switched the app off for its
// users; ErrKillSwitch) and "signed_out" ("sign out everywhere" on the
// license; ErrSignedOut). For kill_switch, Error() is "authforge:
// kill_switch", followed by the owner's text when there is one ("authforge:
// kill_switch: <text>"), and KillSwitchMessage holds that text alone.
type Error struct {
	Code string
	// KillSwitchMessage is, for kill_switch, the text the app's owner wrote
	// for the app's users when switching the app off, taken from the refusal
	// AuthForge signed. Plain text of up to 200 characters: never render it
	// as HTML or Markdown. It is "" when the owner wrote none, and for every
	// other code.
	KillSwitchMessage string
	message           string
	sentinel          error
	cause             error
}

func (e *Error) Error() string {
	return e.message
}

func (e *Error) Unwrap() []error {
	out := make([]error, 0, 2)
	if e.sentinel != nil {
		out = append(out, e.sentinel)
	}
	if e.cause != nil {
		out = append(out, e.cause)
	}
	return out
}

// IsTransient reports whether retrying later can succeed: every code except
// the definitive revoked, expired, hwid_mismatch, blocked, session_expired,
// malformed_request, app_disabled, invalid_app, app_secret_required,
// signature_mismatch, kill_switch, signed_out, the offline_activation_*
// refusals and offline_file_rejected. Unknown codes are transient.
func (e *Error) IsTransient() bool {
	return isTransientCode(e.Code)
}

// IsFatal reports whether AuthForge definitively rejected the session or
// license (revoked, expired, hwid_mismatch, blocked, session_expired,
// malformed_request, app_disabled, invalid_app, app_secret_required,
// signature_mismatch, kill_switch, signed_out, the offline_activation_*
// refusals, offline_file_rejected).
func (e *Error) IsFatal() bool {
	return !e.IsTransient()
}

// IsTransient reports whether err is an AuthForge failure worth retrying.
func IsTransient(err error) bool {
	var afErr *Error
	return errors.As(err, &afErr) && afErr.IsTransient()
}

// ErrorCode returns the machine-readable code of an AuthForge failure, or ""
// when err is not one.
func ErrorCode(err error) string {
	var afErr *Error
	if errors.As(err, &afErr) {
		return afErr.Code
	}
	// Login and ValidateLicense return the sentinel itself for an answer with
	// an invalid signature.
	if errors.Is(err, ErrSignatureMismatch) {
		return "signature_mismatch"
	}
	return ""
}

func isTransientCode(code string) bool {
	_, definitive := definitiveErrorCodes[code]
	return !definitive
}

func newError(code string, message string) *Error {
	return &Error{Code: code, message: message}
}

// SessionKind says how the client authenticated.
type SessionKind int

const (
	// SessionKindNone means the client is not authenticated.
	SessionKindNone SessionKind = iota
	// SessionKindOnline is a server session from Login / ValidateLicense.
	SessionKindOnline
	// SessionKindOffline is a locally verified .authforge file from LoginFromFile.
	SessionKindOffline
)

func (k SessionKind) String() string {
	switch k {
	case SessionKindNone:
		return "none"
	case SessionKindOnline:
		return "online"
	case SessionKindOffline:
		return "offline"
	default:
		return fmt.Sprintf("SessionKind(%d)", int(k))
	}
}

type Config struct {
	AppID string
	// AppSecret is optional. It is needed only while the app requires its app
	// secret (the app's Settings, General, "App secret requirement" in the
	// dashboard): such an app answers a request without it
	// app_secret_required. Leave it empty for an app that does not require
	// it, and the client sends no secret on Login, ValidateLicense, renewal,
	// SelfBan and ActivateOffline; the build then contains nothing secret.
	// Also leave it empty for offline-only clients (LoginFromFile). When
	// set, it is sent as before.
	AppSecret string
	// PublicKey is the trusted Ed25519 public key (base64-encoded). For the
	// common single-key case set this directly; during a server-side rotation
	// pass the previous and current keys via PublicKeys instead so the SDK
	// trusts both for the duration of the cutover.
	PublicKey string
	// PublicKeys is the optional rotation set; when non-empty it takes
	// precedence over PublicKey. The first entry is treated as the primary
	// (current) key for telemetry/logging purposes; verification accepts a
	// signature that matches any entry.
	PublicKeys []string

	// OnlineHeartbeat enables the optional online check-ins policy: the SDK
	// calls POST /auth/heartbeat every HeartbeatInterval, so a revocation, an
	// expiry or a device reset (HWID reset) takes effect at the next check-in.
	// Check-ins do not detect two copies running under one device ID. When
	// false (the default), the SDK relies on the grace period instead: after
	// a successful activation the app keeps running on the signed session,
	// re-verified locally, and contacts AuthForge again only to keep that
	// session alive (see DisableAutoRenew).
	OnlineHeartbeat bool

	// DisableAutoRenew turns session renewal off. By default the SDK keeps a
	// session alive past its TTL: in the default mode it refreshes the
	// session with one check-in (POST /auth/heartbeat, priced as a check-in)
	// when about a fifth of it is left, and when a session has lapsed (the
	// lifetime ran out, or a check-in was answered session_expired) it
	// renews it with POST /auth/renew (1 credit, like a Login). Renewal
	// never takes a free seat: a device whose seat was reset loses its
	// session. With DisableAutoRenew the SDK behaves as 2.0.1 did: the
	// default mode makes no request after Login and the session ends when
	// its TTL runs out.
	DisableAutoRenew bool

	// Deprecated: HeartbeatMode is deprecated. Leave it empty for the default grace period behavior, or set OnlineHeartbeat to true for online check-ins ("server" maps to OnlineHeartbeat, "local" maps to the default).
	HeartbeatMode string
	// HeartbeatInterval is how often the background check runs: default 15
	// minutes, minimum 10 seconds. It is an online check-in with
	// OnlineHeartbeat, otherwise a local re-check of the signed session that
	// refreshes or renews it near its end. New prints a warning to stderr
	// when it is at least half the session TTL, since a session could then
	// lapse between two checks.
	HeartbeatInterval time.Duration
	// APIBaseURL overrides https://auth.authforge.cc. New refuses an
	// http:// URL unless its host is 127.0.0.1, ::1 or localhost.
	APIBaseURL string
	OnFailure  func(error string)
	// OnHeartbeatFailure, when set, receives background check failures
	// instead of OnFailure, as an *Error carrying the code and its
	// transient/fatal classification. Fatal failures have already cleared
	// the session when it runs; transient ones keep checking in. It runs on
	// the background goroutine with no SDK lock held, so it may call Logout.
	// With neither callback set, a transient failure prints a one-line
	// warning to stderr and a fatal one clears the session silently.
	//
	// This is where a running app learns of the kill switch (Code
	// "kill_switch", with the owner's text in err.KillSwitchMessage) and of
	// "sign out everywhere" (Code "signed_out"). The SDK never ends the
	// process, for these or for any other failure: what the app does is its
	// own decision. OnFailure receives the same failures as text only
	// ("authforge: kill_switch: <the owner's text>").
	OnHeartbeatFailure func(err *Error)
	RequestTimeout     time.Duration
	HWIDOverride       string

	// SessionTTL is the session lifetime requested from the server on Login
	// and on renewal: how long the app runs on one signed session. Zero
	// means "use the server default" (24h today). The server clamps it to
	// [1h, 7d]; out-of-range values are silently clamped. With renewal on
	// (the default) the SDK refreshes or renews a session near or at its
	// end; with DisableAutoRenew the session ends when this runs out.
	SessionTTL time.Duration

	// AppVersion is the version of your own app, for example "2.4.1". It is
	// sent with Login, ValidateLicense, a renewal and ActivateOffline and
	// recorded in the app's auth log; AuthForge decides nothing from it. Up
	// to 64 characters: ASCII letters, digits, spaces and . _ + - ( ),
	// starting with a letter or a digit; the server ignores a value of another
	// form. Left empty, nothing is sent.
	AppVersion string

	// OnMessage is called with each new message of the app's owner: during
	// Login, LoginFromFile and ActivateOffline, before they return, and on
	// the background goroutine after a check that brought one. Each message
	// once per client, by its ID. A ShowOnce message is delivered once across
	// restarts (see MessageStatePath).
	// It should return soon. Like the failure callbacks it runs with no SDK
	// lock held, so it may call any method of the client. The texts are plain
	// text: never render them as HTML or Markdown.
	OnMessage func(message AppMessage)

	// MessageStatePath is the file in which the SDK remembers which ShowOnce
	// messages OnMessage has received. Left empty, it is a file for this app in
	// the user's own data folder: %LOCALAPPDATA%\AuthForge\messages on Windows,
	// ~/Library/Application Support/AuthForge/messages on macOS, otherwise
	// $XDG_STATE_HOME/authforge/messages or ~/.local/state/authforge/messages.
	// The SDK creates the file and its folder when the first such message is
	// delivered; it holds the IDs of the messages and nothing else. A file the
	// SDK did not write is never overwritten.
	MessageStatePath string

	// DisableMessageState turns that file off: the SDK writes none, and a
	// ShowOnce message is delivered once per start.
	DisableMessageState bool
}

type LoginResult struct {
	SessionToken     string  `json:"sessionToken"`
	ExpiresIn        int64   `json:"expiresIn"`
	SessionExpiresAt string  `json:"sessionExpiresAt,omitempty"`
	LicenseExpiresAt *string `json:"licenseExpiresAt,omitempty"`
	// UpdatesUntil is the end of the license's update window (ISO 8601), or
	// empty when the license has none. Compare it with your build's date.
	// The SDK decides nothing from it.
	UpdatesUntil     string                 `json:"updatesUntil,omitempty"`
	MaxHwidSlots     *int                   `json:"maxHwidSlots,omitempty"`
	HwidCount        *int                   `json:"hwidCount,omitempty"`
	LicenseLabel     *string                `json:"licenseLabel,omitempty"`
	AppVariables     map[string]interface{} `json:"appVariables,omitempty"`
	LicenseVariables map[string]interface{} `json:"licenseVariables,omitempty"`
	RequestID        string                 `json:"requestId,omitempty"`
}

type Client struct {
	appID              string
	appSecret          string
	onlineHeartbeat    bool
	heartbeatInterval  time.Duration
	apiBaseURL         string
	onFailure          func(error string)
	onHeartbeatFailure func(err *Error)
	httpClient         *http.Client
	sleep              func(time.Duration)
	stderr             io.Writer
	// sessionTTLSeconds is the SDK-requested session TTL sent to /auth/validate.
	// Zero means "let the server pick its default".
	sessionTTLSeconds int
	// appVersion is the app's own version (Config.AppVersion), "" for none.
	appVersion string
	// onMessage is Config.OnMessage, and messageStatePath the file in use, or
	// "" for none.
	onMessage        func(message AppMessage)
	messageStatePath string
	// autoRenew keeps sessions alive past their TTL (Config.DisableAutoRenew).
	autoRenew bool
	// wallClock (Unix seconds) and monoClock (seconds on a clock that cannot
	// be set back) measure how long a session has run. Only tests replace them.
	wallClock func() float64
	monoClock func() float64
	// noBackgroundLoop keeps Login from starting the background goroutine;
	// tests run heartbeatTick themselves.
	noBackgroundLoop bool

	// The HWID with its source; pending until its first use when New could
	// not read the OS machine id. Read it through deviceID.
	hwidState *hwidState

	mu           sync.Mutex
	licenseKey   string
	sessionToken string
	// sessionKind drives IsAuthenticated, SelfBan and the heartbeat guard so
	// an offline file session can never be mistaken for a server session.
	sessionKind      SessionKind
	publicKeys       [][]byte
	sessionExpiresIn int64
	// An online session lasts sessionLifetime seconds from its receipt, as
	// signed by the server (see signedLifetime). receivedWall and
	// receivedMono are the two clocks when it arrived.
	sessionLifetime float64
	receivedWall    float64
	receivedMono    float64
	// offlineExpiry is the offline file's expiresAt in Unix seconds; zero
	// means a lifetime file.
	offlineExpiry    float64
	lastNonce        string
	rawPayloadB64    string
	signature        string
	sessionData      map[string]interface{}
	appVariables     map[string]interface{}
	licenseVariables map[string]interface{}
	authenticated    bool
	// offlineLicense is set when the client authenticated via LoginFromFile.
	offlineLicense *OfflineLicense
	// sessionGeneration changes on every Login and session reset, so a
	// check-in that was in flight across one never writes its result back.
	sessionGeneration uint64
	// deliveredMessages holds the ids handed to onMessage by this client.
	deliveredMessages  map[string]bool
	messageStateWarned bool

	heartbeatCtx    context.Context
	heartbeatCancel context.CancelFunc
	heartbeatWg     sync.WaitGroup
	// backgroundCallbacks counts the callbacks running on a background
	// goroutine. It lets Logout run from one, on the goroutine Logout would
	// otherwise wait for. A count, because a callback may log out, log in
	// again and still run while the new session's goroutine calls one too.
	backgroundCallbacks atomic.Int32
}

// collectPublicKeyStrings returns the canonical (de-duplicated, trimmed)
// list of base64 public keys configured on cfg. Both PublicKeys and
// PublicKey are honoured to keep callers that pre-date the rotation API
// working unchanged. Callers may also pass a comma-separated string in
// PublicKey for environment-variable convenience.
func collectPublicKeyStrings(cfg Config) []string {
	out := make([]string, 0, len(cfg.PublicKeys)+1)
	seen := make(map[string]struct{})
	add := func(value string) {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			return
		}
		if _, exists := seen[trimmed]; exists {
			return
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	for _, key := range cfg.PublicKeys {
		add(key)
	}
	if strings.Contains(cfg.PublicKey, ",") {
		for _, segment := range strings.Split(cfg.PublicKey, ",") {
			add(segment)
		}
	} else {
		add(cfg.PublicKey)
	}
	return out
}

func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.AppID) == "" {
		return nil, fmt.Errorf("authforge: app id is required")
	}
	publicKeyStrings := collectPublicKeyStrings(cfg)
	if len(publicKeyStrings) == 0 {
		return nil, fmt.Errorf("authforge: public key is required")
	}
	publicKeys := make([][]byte, 0, len(publicKeyStrings))
	for _, raw := range publicKeyStrings {
		decoded, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("authforge: invalid public key")
		}
		publicKeys = append(publicKeys, decoded)
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.HeartbeatMode))
	if mode != "" && mode != "local" && mode != "server" {
		return nil, fmt.Errorf("authforge: heartbeat mode must be \"local\" or \"server\" (deprecated; use OnlineHeartbeat instead)")
	}
	onlineHeartbeat := cfg.OnlineHeartbeat || mode == "server"

	interval := cfg.HeartbeatInterval
	if interval <= 0 {
		interval = 15 * time.Minute
	} else if interval < 10*time.Second {
		return nil, fmt.Errorf("authforge: heartbeat interval must be >= 10s")
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultAPIBaseURL
	}
	if err := checkAPIBaseURL(baseURL); err != nil {
		return nil, err
	}

	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	sessionTTLSeconds := 0
	if cfg.SessionTTL > 0 {
		sessionTTLSeconds = int(cfg.SessionTTL / time.Second)
		if sessionTTLSeconds < 1 {
			sessionTTLSeconds = 1
		}
	}

	hwid := newHWIDState(strings.TrimSpace(cfg.AppID), strings.TrimSpace(cfg.HWIDOverride), defaultStderr)

	messageStatePath := cfg.MessageStatePath
	if cfg.DisableMessageState {
		messageStatePath = ""
	} else if messageStatePath == "" {
		messageStatePath = defaultMessageStatePath(strings.TrimSpace(cfg.AppID), runtime.GOOS, os.Getenv)
	}

	client := &Client{
		appID:              strings.TrimSpace(cfg.AppID),
		appSecret:          strings.TrimSpace(cfg.AppSecret),
		publicKeys:         publicKeys,
		onlineHeartbeat:    onlineHeartbeat,
		heartbeatInterval:  interval,
		apiBaseURL:         baseURL,
		onFailure:          cfg.OnFailure,
		onHeartbeatFailure: cfg.OnHeartbeatFailure,
		sessionTTLSeconds:  sessionTTLSeconds,
		appVersion:         strings.TrimSpace(cfg.AppVersion),
		onMessage:          cfg.OnMessage,
		messageStatePath:   messageStatePath,
		deliveredMessages:  map[string]bool{},
		autoRenew:          !cfg.DisableAutoRenew,
		httpClient: &http.Client{
			Timeout: timeout,
		},
		sleep:            time.Sleep,
		stderr:           defaultStderr,
		wallClock:        systemWallClock,
		monoClock:        systemMonotonicClock,
		hwidState:        hwid,
		sessionData:      map[string]interface{}{},
		appVariables:     map[string]interface{}{},
		licenseVariables: map[string]interface{}{},
	}

	if ttl := expectedSessionTTLSeconds(sessionTTLSeconds); interval.Seconds() >= float64(ttl)/2 {
		fmt.Fprintf(client.stderr,
			"AuthForge: heartbeatInterval %ss is at least half the session TTL %ds; sessions may lapse between background checks\n",
			strconv.FormatFloat(interval.Seconds(), 'f', -1, 64), ttl)
	}

	return client, nil
}

// checkAPIBaseURL refuses an http:// base URL, which would send license keys
// (and the app secret, when there is one) unencrypted, unless it points at
// this machine (127.0.0.1, ::1 or localhost) for local testing.
func checkAPIBaseURL(baseURL string) error {
	parsed, err := url.Parse(baseURL)
	switch {
	case err != nil:
		if !strings.HasPrefix(strings.ToLower(baseURL), "http:") {
			return nil
		}
	case parsed.Scheme != "http":
		return nil
	default:
		switch strings.ToLower(parsed.Hostname()) {
		case "127.0.0.1", "::1", "localhost":
			return nil
		}
	}
	return fmt.Errorf("authforge: APIBaseURL %q uses http://; use https:// (http:// is allowed only for 127.0.0.1, ::1 and localhost)", baseURL)
}

// defaultStderr receives the SDK's one-line warnings. Only tests replace it.
var defaultStderr io.Writer = os.Stderr

// expectedSessionTTLSeconds is the session TTL the server grants for a
// requested one: the default when none is requested, otherwise clamped.
func expectedSessionTTLSeconds(requested int) int {
	switch {
	case requested <= 0:
		return defaultSessionTTLSeconds
	case requested < minSessionTTLSeconds:
		return minSessionTTLSeconds
	case requested > maxSessionTTLSeconds:
		return maxSessionTTLSeconds
	default:
		return requested
	}
}

// monotonicOrigin anchors systemMonotonicClock; time.Since reads Go's
// monotonic clock, which setting the system time does not move.
var monotonicOrigin = time.Now()

func systemWallClock() float64 {
	return unixSeconds(time.Now())
}

func systemMonotonicClock() float64 {
	return time.Since(monotonicOrigin).Seconds()
}

func unixSeconds(t time.Time) float64 {
	return float64(t.Unix()) + float64(t.Nanosecond())/1e9
}

// wallTime is the client's wall clock as a time.Time.
func (c *Client) wallTime() time.Time {
	seconds := c.wallClock()
	whole := math.Floor(seconds)
	return time.Unix(int64(whole), int64((seconds-whole)*1e9))
}

// HwidSource reports where HWID came from: HwidSourceMachineID
// ("machine-id", the OS machine id), HwidSourceLegacy ("legacy", the pre-2.0
// fingerprint, used when no machine id was readable in New and again at the
// first use of the HWID; a warning on stderr then says why) or
// HwidSourceOverride ("override", Config.HWIDOverride). Like HWID, the
// first call may read the machine id once more, and a Client that New did
// not build has no source: "".
func (c *Client) HwidSource() string {
	return c.hwidState.settle().source
}

// deviceID is the HWID every request, file check and activation request of
// this client uses. The first call settles a pending HWID (see hwidState).
func (c *Client) deviceID() string {
	return c.hwidState.settle().hwid
}

// addHwidReport adds to a request body what the SDK knows about the HWID it
// carries: hwidSource and, with it, hwidRead or hwidFallbackReason and
// hwidFallbackAddress. Fixed words only; the server records them and
// decides nothing from them. A check-in and a self-ban do not carry them.
func (c *Client) addHwidReport(body map[string]interface{}) {
	for key, value := range c.hwidState.reportFields() {
		body[key] = value
	}
}

// withAppSecret adds the appSecret field to a request body when the client
// has a secret. A client without one sends no appSecret field at all, never
// an empty one.
func (c *Client) withAppSecret(body map[string]interface{}) map[string]interface{} {
	if c.appSecret != "" {
		body["appSecret"] = c.appSecret
	}
	return body
}

// addAppVersion adds the appVersion field to a request body when the app gave
// its version, and leaves the body as it is otherwise.
func (c *Client) addAppVersion(body map[string]interface{}) {
	if c.appVersion != "" {
		body["appVersion"] = c.appVersion
	}
}

func (c *Client) Login(licenseKey string) (*LoginResult, error) {
	trimmedLicense := strings.TrimSpace(licenseKey)
	if trimmedLicense == "" {
		return nil, fmt.Errorf("authforge: license key is required")
	}

	result, err := c.validateWithRateLimitRetry(trimmedLicense)
	if err != nil {
		return nil, err
	}

	c.startHeartbeat()
	c.deliverMessages(false)
	return result, nil
}

// ValidateLicense performs the same /auth/validate request and signature checks as Login,
// without updating client session state or starting the heartbeat goroutine.
func (c *Client) ValidateLicense(licenseKey string) (*LoginResult, error) {
	trimmedLicense := strings.TrimSpace(licenseKey)
	if trimmedLicense == "" {
		return nil, fmt.Errorf("authforge: license key is required")
	}

	return c.validateOnce(trimmedLicense, false, false)
}

// SelfBan reports this device to AuthForge (POST /auth/selfban) when the app
// detects tampering: with a session it sends the session token, otherwise
// the license key (and the app secret when the client has one; an app that
// requires it answers app_secret_required without). blacklistHwid blocks
// this device, blacklistIP blocks the caller's IP address, and revokeLicense
// revokes the license (with a session only; without one the SDK sends
// false). Pass false for blacklistIP unless you mean it: an IP is often
// shared (an office, a school, a mobile carrier), and blocking it locks out
// everyone behind it.
func (c *Client) SelfBan(
	licenseKey string,
	sessionToken string,
	revokeLicense bool,
	blacklistHwid bool,
	blacklistIP bool,
) (map[string]interface{}, error) {
	c.mu.Lock()
	currentSession := c.sessionToken
	currentLicense := c.licenseKey
	currentKind := c.sessionKind
	c.mu.Unlock()
	hwid := c.deviceID()

	resolvedSession := strings.TrimSpace(sessionToken)
	explicitLicense := strings.TrimSpace(licenseKey)

	// An offline session has no server session and must never phone home on
	// its own. Callers who pass an explicit licenseKey/sessionToken are asking
	// about a *different* credential and still get the normal paths.
	if currentKind == SessionKindOffline && resolvedSession == "" && explicitLicense == "" {
		return nil, ErrOfflineSession
	}

	if resolvedSession == "" {
		resolvedSession = strings.TrimSpace(currentSession)
	}
	if resolvedSession != "" {
		body := map[string]interface{}{
			"appId":         c.appID,
			"sessionToken":  resolvedSession,
			"hwid":          hwid,
			"revokeLicense": revokeLicense,
			"blacklistHwid": blacklistHwid,
			"blacklistIp":   blacklistIP,
		}
		response, err := c.postJSON("/auth/selfban", body, true)
		if err != nil {
			return nil, err
		}
		if !isSuccessStatus(response["status"]) {
			return nil, mapServerError(valueAsString(response["error"]))
		}
		return response, nil
	}

	resolvedLicense := explicitLicense
	if resolvedLicense == "" {
		resolvedLicense = strings.TrimSpace(currentLicense)
	}
	if resolvedLicense == "" {
		return nil, fmt.Errorf("authforge: missing license key")
	}

	nonce, err := generateNonce()
	if err != nil {
		return nil, err
	}
	body := c.withAppSecret(map[string]interface{}{
		"appId":         c.appID,
		"licenseKey":    resolvedLicense,
		"hwid":          hwid,
		"nonce":         nonce,
		"revokeLicense": false,
		"blacklistHwid": blacklistHwid,
		"blacklistIp":   blacklistIP,
	})
	response, err := c.postJSON("/auth/selfban", body, true)
	if err != nil {
		return nil, err
	}
	if !isSuccessStatus(response["status"]) {
		return nil, mapServerError(valueAsString(response["error"]))
	}
	return response, nil
}

func (c *Client) Logout() {
	c.mu.Lock()
	cancel := c.resetSessionLocked()
	c.mu.Unlock()

	if cancel != nil {
		cancel()
		if c.backgroundCallbacks.Load() == 0 {
			c.heartbeatWg.Wait()
		}
	}
}

// resetSessionLocked clears all session state and detaches the background
// check loop, returning its cancel func. Callers hold c.mu.
func (c *Client) resetSessionLocked() context.CancelFunc {
	cancel := c.heartbeatCancel
	c.heartbeatCancel = nil
	c.heartbeatCtx = nil
	c.licenseKey = ""
	c.sessionToken = ""
	c.sessionKind = SessionKindNone
	c.sessionExpiresIn = 0
	c.sessionLifetime = 0
	c.receivedWall = 0
	c.receivedMono = 0
	c.offlineExpiry = 0
	c.lastNonce = ""
	c.rawPayloadB64 = ""
	c.signature = ""
	c.sessionData = map[string]interface{}{}
	c.appVariables = map[string]interface{}{}
	c.licenseVariables = map[string]interface{}{}
	c.authenticated = false
	c.offlineLicense = nil
	c.sessionGeneration++
	return cancel
}

// IsAuthenticated is true for an online session (Login) whose signed
// lifetime has not run out, or an offline one (LoginFromFile) whose file has
// not expired. It is judged when called, not at the last background check,
// and it never ends the session or calls a callback: a lapsed online session
// may still be renewed by the next background check.
func (c *Client) IsAuthenticated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.authenticated {
		return false
	}
	switch c.sessionKind {
	case SessionKindOnline:
		return c.sessionToken != "" && c.sessionLeftLocked() > 0
	case SessionKindOffline:
		return c.offlineExpiry == 0 || c.wallClock() < c.offlineExpiry
	case SessionKindNone:
		return false
	default:
		return false
	}
}

// sessionLeftLocked is how many seconds the online session has left: its
// signed lifetime minus the time since it arrived, counted on whichever
// clock moved further. The monotonic clock cannot be set back, so turning
// the wall clock back does not stretch a session; the wall clock keeps
// counting while the machine sleeps, so a sleep still counts. A clock that
// is wrong by a constant amount does not matter. Callers hold c.mu.
func (c *Client) sessionLeftLocked() float64 {
	elapsed := math.Max(c.monoClock()-c.receivedMono, c.wallClock()-c.receivedWall)
	return c.sessionLifetime - elapsed
}

// sessionExpired reports whether the current online session's lifetime has
// run out.
func (c *Client) sessionExpired() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionLeftLocked() <= 0
}

// GetSessionKind reports how the client authenticated: SessionKindOnline
// after Login, SessionKindOffline after LoginFromFile, SessionKindNone when
// logged out.
func (c *Client) GetSessionKind() SessionKind {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionKind
}

func (c *Client) SessionData() map[string]interface{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cloneMap(c.sessionData)
}

func (c *Client) GetSessionData() map[string]interface{} {
	return c.SessionData()
}

// UpdatesUntil returns the end of the license's update window (ISO 8601), or
// "" when the license has no window or the client holds no session. It comes
// from the latest signed payload: a login, a renewal, a check-in (so it
// follows a renewal of the customer's subscription while the app runs with
// online check-ins), or the offline file, where it is the value at the time
// the file was made. The SDK decides nothing from it: a license whose window
// has ended logs in like any other. Compare it with the date of your build.
func (c *Client) UpdatesUntil() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return updatesUntilFrom(c.sessionData)
}

func (c *Client) GetUpdatesUntil() string {
	return c.UpdatesUntil()
}

func (c *Client) AppVariables() map[string]interface{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cloneMap(c.appVariables)
}

func (c *Client) GetAppVariables() map[string]interface{} {
	return c.AppVariables()
}

func (c *Client) LicenseVariables() map[string]interface{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cloneMap(c.licenseVariables)
}

func (c *Client) GetLicenseVariables() map[string]interface{} {
	return c.LicenseVariables()
}

func (c *Client) validateWithRateLimitRetry(licenseKey string) (*LoginResult, error) {
	return c.validateOnce(licenseKey, true, true)
}

func (c *Client) validateOnce(licenseKey string, persistSession bool, invokeOnNetworkFailure bool) (*LoginResult, error) {
	nonce, err := generateNonce()
	if err != nil {
		return nil, err
	}

	body := c.withAppSecret(map[string]interface{}{
		"appId":      c.appID,
		"licenseKey": licenseKey,
		"hwid":       c.deviceID(),
		"nonce":      nonce,
	})
	if c.sessionTTLSeconds > 0 {
		body["ttlSeconds"] = c.sessionTTLSeconds
	}
	c.addAppVersion(body)
	c.addHwidReport(body)

	response, err := c.postJSON("/auth/validate", body, invokeOnNetworkFailure)
	if err != nil {
		return nil, err
	}

	return c.applySignedResponse(response, sentNonce(body, nonce), licenseKey, persistSession, responseValidate, 0)
}

func (c *Client) startHeartbeat() {
	c.mu.Lock()
	// Offline sessions have no grace period and no online check-ins: the
	// file's own expiresAt is the only clock. Never start a goroutine for them.
	if c.heartbeatCancel != nil || c.sessionKind == SessionKindOffline {
		c.mu.Unlock()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	c.heartbeatCtx = ctx
	c.heartbeatCancel = cancel
	onlineHeartbeat := c.onlineHeartbeat
	interval := c.heartbeatInterval
	if c.noBackgroundLoop {
		c.mu.Unlock()
		return
	}
	c.heartbeatWg.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.heartbeatWg.Done()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !c.heartbeatTick(ctx, onlineHeartbeat) {
					return
				}
			}
		}
	}()
}

// heartbeatTick runs one background check and reports whether checks should
// continue. With no online session (logged out, ended, or an offline file)
// it does nothing. Otherwise it runs the default mode's check
// (gracePeriodCheck) or an online check-in (onlineCheck), which renew the
// session when it has lapsed and autoRenew is on.
//
// A reported transient failure keeps the session and the next interval
// tries again; with no callback set it prints a one-line warning to stderr.
// Definitive failures clear the session before the callback runs, so
// neither the grace period nor IsAuthenticated keeps the app running on it,
// and the callback may call Login again. Callbacks run with c.mu released.
// A result that arrives after Logout or Login replaced the session is
// dropped.
func (c *Client) heartbeatTick(ctx context.Context, onlineHeartbeat bool) bool {
	c.mu.Lock()
	generation := c.sessionGeneration
	live := c.authenticated && c.sessionKind == SessionKindOnline && c.sessionToken != ""
	c.mu.Unlock()
	if !live {
		return false
	}

	var failure *Error
	var report bool
	if onlineHeartbeat {
		failure, report = c.onlineCheck(generation)
	} else {
		failure, report = c.gracePeriodCheck(generation)
	}
	if failure == nil {
		if ctx.Err() == nil {
			c.deliverMessages(true)
		}
		return ctx.Err() == nil
	}
	if ctx.Err() != nil {
		return false
	}

	c.mu.Lock()
	if c.sessionGeneration != generation {
		// The failure belongs to a session that has since been replaced.
		c.mu.Unlock()
		return ctx.Err() == nil
	}
	var cancel context.CancelFunc
	if failure.IsFatal() {
		cancel = c.resetSessionLocked()
	}
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if !report {
		return ctx.Err() == nil
	}

	c.backgroundCallbacks.Add(1)
	if c.onHeartbeatFailure != nil {
		c.onHeartbeatFailure(failure)
	} else if c.onFailure != nil {
		c.onFailure(legacyFailureMessage(failure))
	} else if failure.IsTransient() {
		fmt.Fprintf(c.stderr, "AuthForge: background check failed (%s); retrying next interval\n", failure.Code)
	}
	c.backgroundCallbacks.Add(-1)
	return failure.IsTransient() && ctx.Err() == nil
}

// legacyFailureMessage is what OnFailure receives for a background failure:
// the failure's message. OnFailure gets no code, so an app can only tell
// failures apart by this text; a rate limit therefore keeps the text it
// always had, without the explanation that Error() carries, and
// app_secret_required reaches it in the form every server code has there,
// the sentinel's text and the code, also without the explanation.
func legacyFailureMessage(failure *Error) string {
	if failure.Code == "rate_limited" {
		return mapServerError("rate_limited").Error()
	}
	if failure.Code == "app_secret_required" {
		return ErrAppSecretRequired.Error() + ": app_secret_required"
	}
	return failure.Error()
}

// onlineCheck is one online check-in. With autoRenew, a check-in answered
// session_expired (an expired token, or one signed with a session secret
// that has since been rotated) renews the session, and so does a transient
// failure once the session's lifetime has run out. Every failure it returns
// is reported.
func (c *Client) onlineCheck(generation uint64) (*Error, bool) {
	failure := tickError(c.serverHeartbeat(generation))
	if failure == nil {
		return nil, false
	}
	if c.autoRenew && (failure.Code == "session_expired" || (failure.IsTransient() && c.sessionExpired())) {
		return c.renewSession(generation, true)
	}
	return c.expireIfLapsed(failure), true
}

// gracePeriodCheck is the default mode's check. It re-verifies the stored
// signed session locally. Without autoRenew it then only ends the session
// once its lifetime has run out (session_expired), with no network call.
// With autoRenew it renews a lapsed session, and refreshes a live one with
// one check-in once at most max(lifetime/5, 2*HeartbeatInterval) is left: a
// check-in answered session_expired renews, another definitive answer ends
// the session, and a transient failure is not reported (the default mode
// never reported check-in failures) and the next tick tries again.
func (c *Client) gracePeriodCheck(generation uint64) (*Error, bool) {
	c.mu.Lock()
	payload := c.rawPayloadB64
	signature := c.signature
	left := c.sessionLeftLocked()
	lifetime := c.sessionLifetime
	c.mu.Unlock()

	if payload == "" || signature == "" {
		return c.expireIfLapsed(newError("missing_session_state", "authforge: missing local verification state")), true
	}
	if !verifySignature(payload, signature, c.publicKeys) {
		return &Error{Code: "signature_mismatch", message: ErrSignatureMismatch.Error(), sentinel: ErrSignatureMismatch}, true
	}

	if !c.autoRenew {
		if left <= 0 {
			return sessionExpiredError(nil), true
		}
		return nil, false
	}
	if left <= 0 {
		return c.renewSession(generation, false)
	}
	if left > math.Max(lifetime/5, 2*c.heartbeatInterval.Seconds()) {
		return nil, false
	}

	failure := tickError(c.serverHeartbeat(generation))
	switch {
	case failure == nil:
		return nil, false
	case failure.Code == "session_expired":
		return c.renewSession(generation, false)
	case failure.IsFatal():
		return failure, true
	default:
		return nil, false
	}
}

// renewSession renews a lapsed session with POST /auth/renew. Success
// replaces the session and both variable maps and is not reported. A
// definitive answer ends the session with that code. A transient failure
// keeps the session while its lifetime lasts (reported only for online
// check-ins, as any check-in failure is) and the next tick tries again; once
// the lifetime has run out the session ends with session_expired.
func (c *Client) renewSession(generation uint64, online bool) (*Error, bool) {
	failure := tickError(c.renew(generation))
	if failure == nil {
		return nil, false
	}
	if failure.IsFatal() {
		return failure, true
	}
	if !c.sessionExpired() {
		return failure, online
	}
	return sessionExpiredError(failure), true
}

// expireIfLapsed turns a transient failure into session_expired once the
// session's lifetime has run out: a transient failure cannot extend a
// session past its signed lifetime.
func (c *Client) expireIfLapsed(failure *Error) *Error {
	if failure.IsTransient() && c.sessionExpired() {
		return sessionExpiredError(failure)
	}
	return failure
}

// sessionExpiredError is the definitive session_expired failure, keeping the
// transient failure that preceded it (if any) as its cause.
func sessionExpiredError(cause *Error) *Error {
	failure := &Error{Code: "session_expired", message: ErrSessionExpired.Error(), sentinel: ErrSessionExpired}
	if cause != nil {
		failure.cause = cause
	}
	return failure
}

// tickError normalizes the error of one background request. A result for a
// session that was replaced while the request was in flight is dropped
// (nil), as is success.
func tickError(err error) *Error {
	if err == nil || errors.Is(err, errSessionReplaced) {
		return nil
	}
	var failure *Error
	if errors.As(err, &failure) {
		return failure
	}
	switch {
	case errors.Is(err, ErrSessionExpired):
		return &Error{Code: "session_expired", message: err.Error(), sentinel: ErrSessionExpired}
	case errors.Is(err, ErrSignatureMismatch):
		return &Error{Code: "signature_mismatch", message: err.Error(), sentinel: ErrSignatureMismatch}
	default:
		return &Error{Code: "unknown_error", message: err.Error(), cause: err}
	}
}

func (c *Client) serverHeartbeat(generation uint64) error {
	c.mu.Lock()
	if c.sessionGeneration != generation {
		c.mu.Unlock()
		return errSessionReplaced
	}
	sessionToken := c.sessionToken
	licenseKey := c.licenseKey
	c.mu.Unlock()

	if strings.TrimSpace(sessionToken) == "" {
		return newError("missing_session_token", "authforge: missing session token")
	}

	nonce, err := generateNonce()
	if err != nil {
		return err
	}

	body := map[string]interface{}{
		"appId":        c.appID,
		"sessionToken": sessionToken,
		"nonce":        nonce,
		"hwid":         c.deviceID(),
	}

	// Network failures surface once, through the heartbeat failure callback.
	response, err := c.postJSON("/auth/heartbeat", body, false)
	if err != nil {
		return err
	}
	if err := checkHeartbeatVerdict(response); err != nil {
		return err
	}

	_, err = c.applySignedResponse(response, sentNonce(body, nonce), licenseKey, true, responseCheckIn, generation)
	return err
}

// renew asks POST /auth/renew for a new session for the license and device
// of the current one. The request carries what Login sends (the license key
// and, when the client has one, the app secret) and the token of the session
// being renewed, expired or not, exactly as held: after "sign out
// everywhere" the server renews only for a device that shows a session
// issued since then, and without the token every later renewal would be
// refused. The response is checked as a Login response is.
func (c *Client) renew(generation uint64) error {
	c.mu.Lock()
	if c.sessionGeneration != generation {
		// Logged out or replaced since the tick began: renew nothing.
		c.mu.Unlock()
		return errSessionReplaced
	}
	licenseKey := c.licenseKey
	sessionToken := c.sessionToken
	c.mu.Unlock()

	nonce, err := generateNonce()
	if err != nil {
		return err
	}
	body := c.withAppSecret(map[string]interface{}{
		"appId":      c.appID,
		"licenseKey": licenseKey,
		"hwid":       c.deviceID(),
		"nonce":      nonce,
	})
	if sessionToken != "" {
		body["sessionToken"] = sessionToken
	}
	if c.sessionTTLSeconds > 0 {
		body["ttlSeconds"] = c.sessionTTLSeconds
	}
	c.addAppVersion(body)
	c.addHwidReport(body)

	response, err := c.postJSON(renewPath, body, false)
	if err != nil {
		return err
	}
	// A background request: only {"status":"failed","error":"<code>"} is a
	// verdict, as for check-ins. A server without the route answers 404 with
	// another body, which is transient.
	if err := checkHeartbeatVerdict(response); err != nil {
		return err
	}
	_, err = c.applySignedResponse(response, sentNonce(body, nonce), licenseKey, true, responseRenewal, generation)
	return err
}

// checkHeartbeatVerdict accepts a non-success check-in response as an
// AuthForge verdict only when it is {"status":"failed","error":"<code>"};
// anything else (proxy pages, partial bodies) is unexpected_response, which
// is transient.
func checkHeartbeatVerdict(response map[string]interface{}) error {
	if isSuccessStatus(response["status"]) {
		return nil
	}
	status, statusIsString := response["status"].(string)
	code, codeIsString := response["error"].(string)
	if statusIsString && strings.EqualFold(strings.TrimSpace(status), "failed") && codeIsString && strings.TrimSpace(code) != "" {
		return nil
	}
	return newError("unexpected_response", fmt.Sprintf(
		"authforge: unexpected_response: status=%s error=%s",
		rawJSONField(response, "status"),
		rawJSONField(response, "error"),
	))
}

func rawJSONField(response map[string]interface{}, key string) string {
	value, ok := response[key]
	if !ok {
		return "<missing>"
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprintf("%v", value)
	}
	return string(encoded)
}

// responseKind says which request a signed response answers.
type responseKind int

const (
	// responseValidate answers /auth/validate (Login, ValidateLicense).
	responseValidate responseKind = iota
	// responseCheckIn answers /auth/heartbeat.
	responseCheckIn
	// responseRenewal answers /auth/renew.
	responseRenewal
)

// applySignedResponse verifies a signed response (status, nonce, signature,
// the signed hwid and licenseKey, a positive lifetime) and, when
// persistSession is set, stores it. A login starts a new session
// generation; a check-in or renewal stores its result only while the
// session is still the one at generation. A login or renewal replaces both
// variable maps (absent means none); a check-in keeps them unless the
// response carries them.
func (c *Client) applySignedResponse(
	response map[string]interface{},
	expectedNonce string,
	licenseKey string,
	persistSession bool,
	kind responseKind,
	generation uint64,
) (*LoginResult, error) {
	receivedWall := c.wallClock()
	receivedMono := c.monoClock()
	status := response["status"]
	if !isSuccessStatus(status) {
		return nil, c.failureFrom(response, refusedRequest{licenseKey: licenseKey, hwid: c.deviceID(), nonce: expectedNonce})
	}

	payloadB64 := valueAsString(response["payload"])
	if payloadB64 == "" {
		return nil, newError("missing_payload", "authforge: missing payload")
	}

	signature := valueAsString(response["signature"])
	if signature == "" {
		return nil, newError("missing_signature", "authforge: missing signature")
	}

	payload, err := decodePayload(payloadB64)
	if err != nil {
		return nil, &Error{Code: "invalid_payload", message: fmt.Sprintf("authforge: invalid payload: %v", err), cause: err}
	}

	nonce := valueAsString(payload["nonce"])
	if nonce != expectedNonce {
		return nil, newError("nonce_mismatch", "authforge: nonce mismatch")
	}

	if !verifySignature(payloadB64, signature, c.publicKeys) {
		return nil, ErrSignatureMismatch
	}

	// A validly signed response for another machine or license must not be
	// accepted, or one license could be relayed to any number of devices.
	// Check-ins compare with the session's license key.
	if !payloadMatchesRequest(payload, c.deviceID(), licenseKey) {
		return nil, &Error{
			Code:     "signature_mismatch",
			message:  "authforge: signed response is for a different device or license",
			sentinel: ErrSignatureMismatch,
		}
	}

	// A refusal the server signed (the kill switch, a sign-out) says
	// "status":"failed" inside the payload. It is never a session, whatever
	// the unsigned status beside the payload says: that one can be changed on
	// the way. It is no verdict on the license either, so the code is a
	// transient one.
	if signedStatus, isString := payload["status"].(string); isString && strings.EqualFold(strings.TrimSpace(signedStatus), "failed") {
		return nil, newError("unexpected_response", "authforge: unexpected_response: the signed payload is a refusal, the answer says success")
	}

	sessionToken := valueAsString(payload["sessionToken"])
	if sessionToken == "" {
		return nil, newError("missing_session_token", "authforge: missing session token")
	}

	expiresIn, hasTokenExpiry := extractExpiresFromSessionToken(sessionToken)
	if !hasTokenExpiry {
		value, ok := numberToInt64(payload["expiresIn"])
		if !ok {
			return nil, newError("missing_expires_in", "authforge: missing expiresIn")
		}
		expiresIn = value
	}

	lifetime := signedLifetime(payload, expiresIn, receivedWall)
	if lifetime <= 0 {
		return nil, &Error{
			Code:     "session_expired",
			message:  ErrSessionExpired.Error() + ": the signed session has no time left",
			sentinel: ErrSessionExpired,
		}
	}

	appVars := extractVariables(payload["appVariables"])
	licenseVars := extractVariables(payload["licenseVariables"])
	requestID := valueAsString(payload["requestId"])
	sessionExpiresAt := valueAsString(payload["sessionExpiresAt"])
	var licenseExpiresAt *string
	if raw, has := payload["licenseExpiresAt"]; has {
		switch typed := raw.(type) {
		case nil:
			empty := ""
			licenseExpiresAt = &empty
		case string:
			licenseExpiresAt = &typed
		}
	}
	updatesUntil := updatesUntilFrom(payload)
	maxHwidSlots := extractIntPtr(payload["maxHwidSlots"])
	hwidCount := extractIntPtr(payload["hwidCount"])
	licenseLabel := extractStringPtr(payload["licenseLabel"])

	if !persistSession {
		return &LoginResult{
			SessionToken:     sessionToken,
			ExpiresIn:        expiresIn,
			SessionExpiresAt: sessionExpiresAt,
			LicenseExpiresAt: licenseExpiresAt,
			UpdatesUntil:     updatesUntil,
			MaxHwidSlots:     maxHwidSlots,
			HwidCount:        hwidCount,
			LicenseLabel:     licenseLabel,
			AppVariables:     cloneMap(appVars),
			LicenseVariables: cloneMap(licenseVars),
			RequestID:        requestID,
		}, nil
	}

	c.mu.Lock()
	if kind == responseValidate {
		c.sessionGeneration++
	} else if c.sessionGeneration != generation {
		c.mu.Unlock()
		return nil, errSessionReplaced
	}
	if licenseKey != "" {
		c.licenseKey = licenseKey
	}
	c.sessionToken = sessionToken
	c.sessionKind = SessionKindOnline
	c.sessionExpiresIn = expiresIn
	c.sessionLifetime = lifetime
	c.receivedWall = receivedWall
	c.receivedMono = receivedMono
	c.offlineExpiry = 0
	c.offlineLicense = nil
	c.lastNonce = expectedNonce
	c.rawPayloadB64 = payloadB64
	// Base64 is case-sensitive: the grace period check re-verifies with this
	// exact string.
	c.signature = strings.TrimSpace(signature)
	c.sessionData = cloneMap(payload)
	replaceVariables := kind != responseCheckIn
	if appVars != nil || replaceVariables {
		c.appVariables = cloneMap(appVars)
	}
	if licenseVars != nil || replaceVariables {
		c.licenseVariables = cloneMap(licenseVars)
	}
	c.authenticated = true
	appVarsCopy := cloneMap(c.appVariables)
	licenseVarsCopy := cloneMap(c.licenseVariables)
	c.mu.Unlock()

	return &LoginResult{
		SessionToken:     sessionToken,
		ExpiresIn:        expiresIn,
		SessionExpiresAt: sessionExpiresAt,
		LicenseExpiresAt: licenseExpiresAt,
		UpdatesUntil:     updatesUntil,
		MaxHwidSlots:     maxHwidSlots,
		HwidCount:        hwidCount,
		LicenseLabel:     licenseLabel,
		AppVariables:     appVarsCopy,
		LicenseVariables: licenseVarsCopy,
		RequestID:        requestID,
	}, nil
}

// signedLifetime is how long a signed session lasts, from the server's own
// clock: from its signed timestamp to its end, which is expiresIn or the
// license's expiry (licenseExpiresAt) when that comes first. A response
// without a usable timestamp is measured from the local wall clock
// (wallNow).
func signedLifetime(payload map[string]interface{}, expiresIn int64, wallNow float64) float64 {
	end := float64(expiresIn)
	if raw, ok := payload["licenseExpiresAt"].(string); ok {
		if licenseEnd, ok := parseISOSeconds(raw); ok && licenseEnd < end {
			end = licenseEnd
		}
	}
	issued, ok := timestampSeconds(payload["timestamp"])
	if !ok {
		issued = wallNow
	}
	return end - issued
}

// timestampSeconds reads a signed timestamp: an ISO 8601 time, or a number
// of Unix seconds.
func timestampSeconds(value interface{}) (float64, bool) {
	switch typed := value.(type) {
	case string:
		return parseISOSeconds(typed)
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) {
			return 0, false
		}
		return typed, true
	case json.Number:
		parsed, err := typed.Float64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

func parseISOSeconds(text string) (float64, bool) {
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(text))
	if err != nil {
		return 0, false
	}
	return unixSeconds(parsed), true
}

// sentNonce returns the nonce of the request that was actually answered.
// postJSON puts a fresh nonce in body for every HTTP attempt after the first,
// and the response echoes that one, not the nonce the caller first generated.
func sentNonce(body map[string]interface{}, first string) string {
	if nonce, ok := body["nonce"].(string); ok && nonce != "" {
		return nonce
	}
	return first
}

// postJSON sends body to path and returns the parsed JSON answer. Every HTTP
// attempt carries a fresh nonce (see newAttempt). A request that got no HTTP
// response at all (refused, reset, closed before answering, timed out) is
// sent once more after 2s; any HTTP response is the answer, except a rate
// limit (rate_limited, or a 429 without a code), retried after 2s and 5s.
func (c *Client) postJSON(path string, body map[string]interface{}, invokeOnNetworkFailure bool) (map[string]interface{}, error) {
	rateRetryDelays := []time.Duration{0, 2 * time.Second, 5 * time.Second}
	var lastRateErr error
	attempts := 0

	for attempt := 0; attempt < len(rateRetryDelays); attempt++ {
		if rateRetryDelays[attempt] > 0 {
			c.sleep(rateRetryDelays[attempt])
		}

		var response *http.Response
		for networkRetried := false; ; networkRetried = true {
			request, err := c.newAttempt(path, body, attempts)
			if err != nil {
				return nil, err
			}
			attempts++
			response, err = c.httpClient.Do(request)
			if err == nil {
				break
			}
			if !networkRetried {
				c.sleep(2 * time.Second)
				continue
			}
			if invokeOnNetworkFailure && c.onFailure != nil {
				c.onFailure("network_error")
			}
			return nil, &Error{
				Code:    transportErrorCode(err),
				message: fmt.Sprintf("authforge: request failed: %v", err),
				cause:   err,
			}
		}

		rawBody, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			return nil, &Error{
				Code:    transportErrorCode(err),
				message: fmt.Sprintf("authforge: read response failed: %v", err),
				cause:   err,
			}
		}

		var parsed map[string]interface{}
		if err := json.Unmarshal(rawBody, &parsed); err != nil {
			if response.StatusCode < 200 || response.StatusCode >= 300 {
				return nil, &Error{
					Code:    fmt.Sprintf("http_error_%d", response.StatusCode),
					message: fmt.Sprintf("authforge: http error %d", response.StatusCode),
					cause:   err,
				}
			}
			return nil, &Error{
				Code:    "invalid_json_response",
				message: fmt.Sprintf("authforge: invalid json response: %v", err),
				cause:   err,
			}
		}

		// no_credits / app_burn_cap_reached / demo_quota_exceeded also use
		// HTTP 429 but are not worth retrying; only retry a genuine rate limit.
		serverError := extractServerError(parsed)
		if serverError == "rate_limited" {
			// The failure reported after the last attempt explains that
			// attempt's answer. Nothing here waits on retryAfter.
			lastRateErr = rateLimitedError(parsed)
			continue
		}
		if response.StatusCode == http.StatusTooManyRequests && serverError == "" {
			lastRateErr = mapServerError("rate_limited")
			continue
		}

		return parsed, nil
	}

	if lastRateErr != nil {
		return nil, lastRateErr
	}
	return nil, mapServerError("rate_limited")
}

// newAttempt builds the request for one HTTP attempt. Every attempt after
// the first gets a fresh nonce, written into body so the response is checked
// against the nonce of the attempt that produced it (sentNonce): a request
// that may have reached the server is never sent again as it was.
func (c *Client) newAttempt(path string, body map[string]interface{}, previousAttempts int) (*http.Request, error) {
	if _, hasNonce := body["nonce"]; hasNonce && previousAttempts > 0 {
		nonce, err := generateNonce()
		if err != nil {
			return nil, err
		}
		body["nonce"] = nonce
	}
	requestBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("authforge: encode request failed: %w", err)
	}
	return c.newPostRequest(path, requestBody)
}

func (c *Client) newPostRequest(path string, requestBody []byte) (*http.Request, error) {
	request, err := http.NewRequest(http.MethodPost, c.apiBaseURL+path, bytes.NewReader(requestBody))
	if err != nil {
		return nil, fmt.Errorf("authforge: create request failed: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(sdkHeaderName, sdkHeaderValue)
	return request, nil
}

func transportErrorCode(err error) string {
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "timeout"
	}
	return "network_error"
}

// mapServerError is the failure for the unsigned error code of an answer:
// the code, its sentinel and a message made of the sentinel's text and the
// code. For app_secret_required the message goes on to say what to change
// (appSecretRequiredMessage); the code stays bare.
//
// The two codes that only a signed refusal may carry (signedOnlyErrorCodes)
// are unexpected_response here, a transient code, so no unsigned answer can
// report the kill switch or a sign-out, whichever call it answers.
func mapServerError(serverError string) error {
	if _, signedOnly := signedOnlyErrorCodes[serverError]; signedOnly {
		return newError("unexpected_response", "authforge: unexpected_response: "+serverError+" without a signed refusal")
	}
	failure := serverCodeError(serverError)
	if serverError == "app_secret_required" {
		failure.message = ErrAppSecretRequired.Error() + ": " + appSecretRequiredMessage
	}
	return failure
}

// serverCodeError is the plain failure for a server code: the code, its
// sentinel when it has one, and the message every server code has in this
// SDK, the sentinel's text followed by the code ("authforge: license
// revoked: revoked"), or "authforge: <code>" for a code without a sentinel
// and for the two whose sentinel's text is just that (kill_switch,
// signed_out). It does not ask where the code came from: mapServerError does
// that for an unsigned answer, and failureFrom for a signed refusal.
func serverCodeError(code string) *Error {
	sentinel := serverErrorSentinels[code]
	message := "authforge: " + code
	if sentinel != nil && sentinel.Error() != message {
		message = sentinel.Error() + ": " + code
	}
	return &Error{Code: code, message: message, sentinel: sentinel}
}

// refusedRequest is what a signed refusal has to be bound to: the license
// key, the HWID and the nonce this client sent in the request that was
// answered (after a retry, the nonce of the attempt that was answered). For
// a check-in the license key is the one of the client's session.
type refusedRequest struct {
	licenseKey string
	hwid       string
	nonce      string
	// withoutNonce says the request carried no nonce at all; such a request
	// accepts only a refusal that has none either. This SDK sends a nonce
	// with every request, so only tests set it.
	withoutNonce bool
}

// signedFailureKind is what readSignedFailure found in a failed answer.
type signedFailureKind int

const (
	// signedFailureRejected: the answer has a signed part that is not this
	// request's refusal. It is the zero value, so that a result nobody
	// filled in ends no session.
	signedFailureRejected signedFailureKind = iota
	// signedFailureUnsigned: the answer has no signed part.
	signedFailureUnsigned
	// signedFailureAccepted: it has one, and it verifies and is bound to
	// this request.
	signedFailureAccepted
)

// signedFailure is the result of readSignedFailure: for an accepted refusal
// its signed code and message ("" for none), for a rejected one the reason.
type signedFailure struct {
	kind    signedFailureKind
	code    string
	message string
	reason  string
}

// The reasons a signed part is rejected, as they follow unexpected_response.
const (
	refusalIncomplete      = "the refusal's signed part is incomplete"
	refusalBadSignature    = "the refusal's signature does not verify"
	refusalNotARefusal     = "the signed payload is not a refusal"
	refusalForOtherRequest = "the signed refusal is not for this request"
)

// readSignedFailure reads the signed part of a refusal (the server's
// public-auth/signed-failure.ts; the shared cases are in
// signed_failure_vectors.json). It returns signedFailureUnsigned when the
// answer has neither a payload nor a signature (absent or null),
// signedFailureAccepted when the signed part verifies and is this request's,
// and signedFailureRejected otherwise.
//
// Accepted means all of: payload and signature are non-empty strings; the
// signature over the payload text as sent verifies with one of this client's
// public keys; the payload is a JSON object whose own status is exactly
// "failed" and whose error is a code; its appId, licenseKey and hwid are
// strings equal to this client's app ID and to the request's values; its
// nonce is the request's (a request that sent none accepts only a payload
// that has none). The comparisons are exact: no trimming and no folding of
// case. Nothing is taken from a payload before its signature has verified.
func (c *Client) readSignedFailure(response map[string]interface{}, request refusedRequest) signedFailure {
	rawPayload, rawSignature := response["payload"], response["signature"]
	if rawPayload == nil && rawSignature == nil {
		return signedFailure{kind: signedFailureUnsigned}
	}
	rejected := func(reason string) signedFailure {
		return signedFailure{kind: signedFailureRejected, reason: reason}
	}
	payloadB64, payloadIsString := rawPayload.(string)
	signature, signatureIsString := rawSignature.(string)
	if !payloadIsString || payloadB64 == "" || !signatureIsString || signature == "" {
		return rejected(refusalIncomplete)
	}
	if !verifySignature(payloadB64, signature, c.publicKeys) {
		return rejected(refusalBadSignature)
	}
	payload, err := decodePayload(payloadB64)
	if err != nil || payload == nil {
		return rejected(refusalNotARefusal)
	}
	if status, isString := payload["status"].(string); !isString || status != "failed" {
		return rejected(refusalNotARefusal)
	}
	code, codeIsString := payload["error"].(string)
	if !codeIsString || !serverErrorCodeRE.MatchString(code) {
		return rejected(refusalNotARefusal)
	}
	// The values as the server read them from the request body (see
	// asSentInJSON), compared with what it signed.
	same := func(signed interface{}, sent string) bool {
		text, isString := signed.(string)
		return isString && text == asSentInJSON(sent)
	}
	signedNonce, hasNonce := payload["nonce"]
	var nonceMatches bool
	if request.withoutNonce {
		nonceMatches = !hasNonce
	} else {
		nonceMatches = hasNonce && same(signedNonce, request.nonce)
	}
	if !same(payload["appId"], c.appID) ||
		!same(payload["licenseKey"], request.licenseKey) ||
		!same(payload["hwid"], request.hwid) ||
		!nonceMatches {
		return rejected(refusalForOtherRequest)
	}
	message, _ := payload["message"].(string)
	return signedFailure{kind: signedFailureAccepted, code: code, message: message}
}

// failureFrom is the failure of an answer whose unsigned status is not a
// success, for Login, ValidateLicense, a renewal, a check-in and
// ActivateOffline. request is what the answer has to be bound to.
//
//   - No signed part: the unsigned error, as in every release before 3.2.0
//     (mapServerError, where the two codes that only a signed refusal may
//     carry become unexpected_response).
//   - A signed part that verifies and is bound to this request: the code
//     inside it (kill_switch, signed_out) and, for the kill switch, the
//     owner's message. The unsigned error beside it is ignored, and so is a
//     message beside any other code.
//   - A signed part that does not verify, or that was signed for another
//     request, device, license or app, or that is no refusal:
//     unexpected_response, a transient code. It is treated as an answer that
//     got damaged on the way, so it ends no session, and it is never the
//     unsigned code beside it.
func (c *Client) failureFrom(response map[string]interface{}, request refusedRequest) error {
	signed := c.readSignedFailure(response, request)
	switch signed.kind {
	case signedFailureAccepted:
		failure := serverCodeError(signed.code)
		if signed.code == "kill_switch" && signed.message != "" {
			failure.message = ErrKillSwitch.Error() + ": " + signed.message
			failure.KillSwitchMessage = signed.message
		}
		return failure
	case signedFailureUnsigned:
		serverError := extractServerError(response)
		if serverError == "" {
			serverError = "unknown_error"
		}
		return mapServerError(serverError)
	default:
		return newError("unexpected_response", "authforge: unexpected_response: "+signed.reason)
	}
}

// rateLimitParts is the SDK's own text for each limit the server can name;
// %d is the number of requests a minute that limit allows.
var rateLimitParts = map[string]string{
	"license":        "this license was checked more than %d times in the last minute",
	"seat":           "this device checked this license more than %d times in the last minute",
	"device":         "this device checked this license more than %d times in the last minute",
	"shared_license": "this license was checked more than %d times in the last minute across all its devices",
	"ip":             "this IP address sent more than %d requests in the last minute",
}

// rateLimitedError is the failure for a rate_limited answer: the code,
// sentinel and classification of mapServerError("rate_limited"), with the
// message from rateLimitMessage.
func rateLimitedError(response map[string]interface{}) error {
	return &Error{
		Code:     "rate_limited",
		message:  ErrRateLimited.Error() + ": " + rateLimitMessage(response),
		sentinel: ErrRateLimited,
	}
}

// rateLimitMessage says which limit a rate_limited answer hit and when the
// current minute ends, from the answer's limit, limitPerMinute and
// retryAfter fields. The answer is not signed, so the text is for display
// only: limit selects one of the SDK's own sentences, the two numbers are
// used only when they are whole and in range, and no text from the answer is
// copied. An answer without usable fields (an older server) gives the bare
// "rate_limited".
func rateLimitMessage(response map[string]interface{}) string {
	message := "rate_limited"
	separator := ": "
	if name, ok := response["limit"].(string); ok {
		if part, known := rateLimitParts[name]; known {
			if perMinute, ok := wholeNumberBetween(response["limitPerMinute"], 1, 100000); ok {
				message += separator + fmt.Sprintf(part, perMinute)
				separator = "; "
			}
		}
	}
	if seconds, ok := wholeNumberBetween(response["retryAfter"], 1, 60); ok {
		unit := "seconds"
		if seconds == 1 {
			unit = "second"
		}
		message += separator + fmt.Sprintf("retry in %d %s", seconds, unit)
	}
	return message
}

// wholeNumberBetween returns value when it is a JSON number without a
// fraction from lowest to highest. A string, a bool and null are not numbers.
func wholeNumberBetween(value interface{}, lowest int, highest int) (int, bool) {
	number, ok := value.(float64)
	if !ok || number != math.Trunc(number) || number < float64(lowest) || number > float64(highest) {
		return 0, false
	}
	return int(number), true
}

// extractServerError returns the response's error code. Codes this SDK
// version doesn't know yet pass through instead of being dropped.
func extractServerError(response map[string]interface{}) string {
	errorCode := strings.ToLower(valueAsString(response["error"]))
	if _, known := serverErrorSentinels[errorCode]; known || serverErrorCodeRE.MatchString(errorCode) {
		return errorCode
	}

	statusCode := strings.ToLower(valueAsString(response["status"]))
	if _, known := serverErrorSentinels[statusCode]; known {
		return statusCode
	}
	return ""
}

func isSuccessStatus(status interface{}) bool {
	switch typed := status.(type) {
	case bool:
		return typed
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "ok", "success", "valid", "true", "1":
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func valueAsString(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case nil:
		return ""
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", value))
	}
}

// updatesUntilFrom reads updatesUntil from a signed payload (a login, renewal
// or check-in answer, or an offline license file): the end of the license's
// update window as the server signed it, an ISO 8601 string. It returns ""
// when the license has no window, which is also what a value that is not a
// non-empty string counts as. The SDK reports the date and decides nothing
// from it.
func updatesUntilFrom(payload map[string]interface{}) string {
	value, _ := payload["updatesUntil"].(string)
	return value
}

func extractVariables(value interface{}) map[string]interface{} {
	raw, ok := value.(map[string]interface{})
	if !ok {
		return nil
	}
	return cloneMap(raw)
}

func cloneMap(value map[string]interface{}) map[string]interface{} {
	if value == nil {
		return map[string]interface{}{}
	}

	cloned := make(map[string]interface{}, len(value))
	for key, item := range value {
		cloned[key] = item
	}
	return cloned
}

// payloadMatchesRequest reports whether a signed payload names the HWID and
// license key of this client's request (for a check-in, of its session). The
// server echoes both unchanged. A field that is absent or not a string is
// not checked: older servers and check-in payloads may carry neither.
func payloadMatchesRequest(payload map[string]interface{}, hwid string, licenseKey string) bool {
	if echoed, ok := payload["hwid"].(string); ok && echoed != asSentInJSON(hwid) {
		return false
	}
	if echoed, ok := payload["licenseKey"].(string); ok && echoed != asSentInJSON(licenseKey) {
		return false
	}
	return true
}

// asSentInJSON returns value as the server reads it from a request body.
// encoding/json replaces invalid UTF-8 with U+FFFD, so the echo of such a
// value differs from the local string.
func asSentInJSON(value string) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var decoded string
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return value
	}
	return decoded
}

// nonceOverrideForTest pins the nonce in this package's own tests. Only
// _test.go files assign it, so no application build can fix the nonce.
var nonceOverrideForTest func() string

func generateNonce() (string, error) {
	if nonceOverrideForTest != nil {
		return nonceOverrideForTest(), nil
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("authforge: nonce generation failed: %w", err)
	}
	return hex.EncodeToString(nonce), nil
}
