# AuthForge SDK: AI Agent Reference

> This file is optimized for AI coding agents (Cursor, Copilot, Claude Code, etc.).
> It contains everything needed to correctly integrate AuthForge licensing into a project.

## What AuthForge does

AuthForge is a license key validation service. Your app activates (validates) a license key online: it sends the key + hardware ID to `POST /auth/validate`, and the server checks revocation, expiry, HWID slots, and credits, then returns an Ed25519-signed session with a TTL.

After activation there are two policies:

- **Grace period (the default).** The app keeps running on the signed session. The SDK re-verifies it locally in the background and, with session renewal on (the default; `DisableAutoRenew: true` turns it off), refreshes it with one check-in when about a fifth of it is left and renews a lapsed one with `POST /auth/renew` (1 credit). The session TTL is 24h by default; the server clamps requested values to 1h to 7d (set with `SessionTTL`). With `DisableAutoRenew` there is no network traffic after activation and the session ends when its TTL runs out.
- **Online check-ins (opt-in, `OnlineHeartbeat: true`).** The SDK calls `POST /auth/heartbeat` every interval, so a revocation, an expiry or a device reset (HWID reset) takes effect at the next check-in, and each successful check-in refreshes the session. Check-ins do not detect two copies of the app running under one device ID.

When a background check fails (revocation on a check-in, or a session that is over and could not be renewed), `OnHeartbeatFailure` (or `OnFailure`) is invoked and you handle it (typically exit the app on a fatal failure).

There is also a **separate** mode for machines that can never reach the internet: **offline license files (`.authforge`)**. The operator mints a signed file in the AuthForge cloud; `LoginFromFile` verifies it locally with the app public key and the machine HWID, with zero network calls. Those builds never need the App Secret (leave `AppSecret` empty). Only use it when the user explicitly asks for air-gapped / offline-file licensing. The default integration is always online `Login` + grace period. To collect the HWID for a bound file, write an **activation request** (`.authforge-request`) with `CreateActivationRequest`. It is not a license, is not signed, and does not mint anything. Prefer it over printing the raw HWID.

There is a **third, separate** mode for apps sold as a one-time purchase: **self-serve offline activation**. The end user enters their license key once; `ActivateOffline(licenseKey, path)` makes one online call (`POST /auth/offline/activate`), gets back a lifetime `.authforge` file bound to this machine's HWID, verifies it locally, writes it to `path` and starts an offline session exactly like `LoginFromFile`. Every later launch calls `LoginFromFile(path)` with no network. Unlike air-gapped files it is an online call: it sends the App Secret when the client has one, and an app that requires its app secret refuses it without (`app_secret_required`). The app owner must enable it per app, and the license must be perpetual and seat-limited. Use it only when the user asks for one-time-purchase / activate-once-then-offline licensing.

## Billing model (so you can pick sensible settings)

- **1 activation = 1 credit** (`Login` or `ValidateLicense` call).
- **10 online check-ins = 1 credit** (billed on every 10th successful check-in, per license). In the default mode, the refresh near the end of each session is one check-in, and renewing a lapsed session (`POST /auth/renew`) is 1 credit; with `DisableAutoRenew`, nothing after activation.
- **1 offline file mint = 1 credit** (charged to the operator when the file is minted). `LoginFromFile` / `VerifyLicenseFile` cost nothing.
- **1 new offline activation = 2 credits; re-activating the same machine is free** (`ActivateOffline`, charged to the app owner; a refused activation costs nothing).
- Keep `HeartbeatInterval` at `>= 10s` (`15m` is the common desktop default). `/auth/heartbeat` is limited to 6 requests/minute per license key; billing still scales with check-in count.
- With online check-ins, revocation takes effect on the **very next check-in** regardless of interval. In the default mode, a revocation takes effect at the next refresh or renewal (with `DisableAutoRenew`, at the next online activation).

## Installation

Use **`go get github.com/AuthForgeCC/authforge-go/v3@<tag>`** with a published semver tag (for example `@v3.0.0`; from v3 the module path ends in `/v3`). For a local checkout or vendored sources, use a `replace` directive or copy the `.go` files as described in the repository README.

## Minimal working integration

This activates online once, then keeps running on the signed session, which the SDK refreshes or renews near its end. Add `OnlineHeartbeat: true` to enable online check-ins.

```go
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/AuthForgeCC/authforge-go/v3"
)

func main() {
	// Receives the failure that ended the license; main saves work, then exits.
	licenseLost := make(chan *authforge.Error, 1)
	client, err := authforge.New(authforge.Config{
		AppID:     "YOUR_APP_ID",
		PublicKey: "YOUR_PUBLIC_KEY", // required: base64 Ed25519 key from the dashboard
		OnHeartbeatFailure: func(err *authforge.Error) {
			if err.IsTransient() {
				return // network blip / rate_limited: the SDK checks in again next interval
			}
			fmt.Fprintf(os.Stderr, "AuthForge: %s\n", err.Code)
			select {
			case licenseLost <- err: // runs on the background goroutine: signal, do not os.Exit here
			default:
			}
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}

	fmt.Print("Enter license key: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "input: %v\n", err)
		os.Exit(1)
	}
	licenseKey := strings.TrimSpace(line)

	result, err := client.Login(licenseKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Login failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Authenticated; expiresIn=%d\n", result.ExpiresIn)

	// --- Your application code starts here ---
	fmt.Println("Running with a valid license.")
	appDone := make(chan struct{}) // close this when your app's work finishes
	// --- Your application code ends here ---

	select {
	case <-licenseLost:
		// Save the user's work here, then stop.
		client.Logout()
		os.Exit(1)
	case <-appDone:
		client.Logout()
	}
}
```

If the app requires its app secret, add `AppSecret: "YOUR_APP_SECRET"`. A new app does not require it; ask the user if unsure.

## Constructor parameters (`Config`)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `AppID` | `string` | yes | (none) | Application ID |
| `AppSecret` | `string` | no | (none) | Application secret. Needed only while the app requires it (dashboard: the app's Settings, General, "App secret requirement"); such an app answers a request without it `app_secret_required`. Leave it empty for an app that does not require it: the client then sends no secret on `Login` / `ValidateLicense` / renewal / `SelfBan` / `ActivateOffline`, and the build contains nothing secret. Also leave it empty for `LoginFromFile`-only builds. |
| `PublicKey` | `string` | yes* | (none) | Base64 Ed25519 public key from the dashboard. Accepts a comma-separated trust list. *Required unless `PublicKeys` is set |
| `PublicKeys` | `[]string` | no | `nil` | Rotation set; when non-empty it takes precedence over `PublicKey`. The SDK trusts a signature matching **any** entry |
| `OnlineHeartbeat` | `bool` | no | `false` | `true` enables online check-ins (`POST /auth/heartbeat` every interval). `false` means grace period only |
| `DisableAutoRenew` | `bool` | no | `false` (renewal on) | Turns session renewal off: the default mode then makes no request after `Login` and the session ends when its TTL runs out (2.0.1 behaviour) |
| `HeartbeatMode` | `string` | no | `""` | Deprecated (see migration section). Empty is valid and means the default grace period behavior; `"server"` maps to `OnlineHeartbeat: true`; `"local"` maps to the default. Case-insensitive |
| `HeartbeatInterval` | `time.Duration` | no | `15m` | Interval between background checks (minimum `10s`). `New` warns on stderr when it is at least half the session TTL |
| `APIBaseURL` | `string` | no | `https://auth.authforge.cc` | API base URL. `New` refuses `http://` unless the host is `127.0.0.1`, `::1` or `localhost` |
| `OnFailure` | `func(error string)` | no | `nil` | Background check failures (unless `OnHeartbeatFailure` is set); `Login` network failures after retry. Not invoked by `ValidateLicense` |
| `OnHeartbeatFailure` | `func(err *authforge.Error)` | no | `nil` | Background check failures as a typed error: `err.Code`, `err.IsTransient()`, `err.IsFatal()`. Takes precedence over `OnFailure` for background checks. Prefer it in new code |
| `RequestTimeout` | `time.Duration` | no | `15s` | Per-request HTTP timeout |
| `SessionTTL` | `time.Duration` | no | `0` (server default: 24h) | Session lifetime requested on `Login` and on renewal. Server clamps to `[1h, 7d]`; out-of-range values are silently clamped. Online check-ins refresh the token while preserving this lifetime. |
| `HWIDOverride` | `string` | no | `""` | Optional custom HWID/subject string. When non-empty (for example `tg:123456789`), the SDK sends it instead of deriving the HWID from the OS machine id. Use it in containers without a unique `/etc/machine-id`, and on machines cloned from one image unless each clone gets its own machine id. `HwidSource()` reports `machine-id`, `legacy` or `override`. |
| `AppVersion` | `string` | no | `""` | The version of your own app, for example `2.4.1`. Sent with `Login`, `ValidateLicense`, a renewal and `ActivateOffline`, and recorded in your app's auth log; AuthForge decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Empty, nothing is sent. |
| `OnMessage` | `func(AppMessage)` | no | `nil` | Receives each new message you wrote to your users in the dashboard. Also called from the background goroutine |
| `MessageStatePath` | `string` | no | `""` | The file in which the SDK remembers which show-once messages were delivered. By default one file per app in the user's own data folder; `DisableMessageState: true` writes no file, and such a message then comes once per start |
| `DisableMessageState` | `bool` | no | `false` | Writes no such file |

For Telegram/Discord bot flows, prefer immutable IDs (`tg:<user_id>`, `discord:<user_id>`) instead of usernames.

## Migrating from HeartbeatMode

`HeartbeatMode` is deprecated but still works; no wire-protocol change is involved.

- `HeartbeatMode: "local"` maps to the default grace period behavior: remove the field.
- `HeartbeatMode: "server"` maps to online check-ins: replace it with `OnlineHeartbeat: true`.
- Empty `HeartbeatMode` is valid and means the default grace period behavior.
- Any other value makes `New` return an error.

## Methods

| Method | Returns | Description |
|--------|---------|-------------|
| `New(Config)` | `(*Client, error)` | Validates config, constructs client |
| `Login(licenseKey string)` | `(*LoginResult, error)` | Activates the license online and starts the background check loop |
| `ValidateLicense(licenseKey string)` | `(*LoginResult, error)` | Same validate + signatures as `Login`; no session persistence or background checks; does not call `OnFailure` |
| `LoginFromFile(pathOrText string)` | `(*OfflineLicense, error)` | Offline mode: verifies a `.authforge` file locally (no network), authenticates the client, never starts background checks. Errors are `ErrOffline*` sentinels (`errors.Is`), echoed to `OnFailure` as `offline_login_failed: <code>` |
| `VerifyLicenseFile(pathOrText string)` | `(*OfflineLicense, error)` | Same offline checks without changing client state |
| `ActivateOffline(licenseKey, path string)` | `error` | Self-serve offline activation: one online call returns a lifetime HWID-bound `.authforge` file; verified locally before it is written atomically to `path` (skipped when `""`); then an offline session as with `LoginFromFile`, no background checks. Never calls `OnFailure`; on failure nothing is written and the client stays unauthenticated |
| `OfflineLicense()` | `*OfflineLicense` | `JTI`, `ExpiresAt`, `HwidPolicy`, … of the offline file in use, or `nil` |
| `GetSessionKind()` | `SessionKind` | `SessionKindOnline`, `SessionKindOffline`, or `SessionKindNone` when logged out |
| `HWID()` | `string` | HWID this client sends; the customer reports it so the operator can mint a bound file |
| `CreateActivationRequest(opts ActivationRequestOptions)` | `string` | Unsigned `.authforge-request` for this machine. No network, no secret, callable before `Login`. Hostname omitted unless `IncludeMachineName` |
| `Logout()` | (none) | Stops background checks and clears state |
| `IsAuthenticated()` | `bool` | Whether the session is live: an online session's signed lifetime not over, or an offline file not expired. Never ends the session |
| `HwidSource()` | `string` | `machine-id`, `legacy` (no OS machine id readable in `New` and again at the first use of the HWID; a warning then goes to stderr) or `override` |
| `GetSessionData()` / `SessionData()` | `map[string]interface{}` | Payload map |
| `GetUpdatesUntil()` / `UpdatesUntil()` | `string` | End of the license's update window (ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file; `""` when the license has none. The SDK decides nothing from it |
| `GetAppMessages()` / `AppMessages()` | `[]AppMessage` | The current messages of the app's owner, in the dashboard's order, delivered ones included |
| `GetMinAppVersion()` / `MinAppVersion()`, `GetLatestAppVersion()` / `LatestAppVersion()` | `string` | The oldest version of the app still supported and the newest one, as its owner set them |
| `UpdateRequired()`, `UpdateAvailable()` | `(bool, known bool)` | Whether `AppVersion` is older than the minimum and than the newest version; `false, false` when the SDK cannot tell. Only reported |
| `GetAppVariables()` / `AppVariables()` | `map[string]interface{}` | App variables |
| `GetLicenseVariables()` / `LicenseVariables()` | `map[string]interface{}` | License variables |

## Error codes the server can return

Full set: invalid_app, app_secret_required, invalid_key, expired, revoked, hwid_mismatch, no_credits, app_burn_cap_reached, blocked, rate_limited, replay_detected, app_disabled, session_expired, revoke_requires_session, bad_request, malformed_request, demo_quota_exceeded, system_error, kill_switch and signed_out (only from a signed refusal, see the notes), offline_activation_disabled, offline_activation_requires_perpetual, offline_activation_requires_seats, offline_activation_limit_reached. Unrecognized codes are passed through verbatim.

Errors are `*authforge.Error` values: `authforge.ErrorCode(err)` gives the code and `authforge.IsTransient(err)` the classification. They also match the exported sentinel errors (`ErrInvalidApp`, `ErrAppSecretRequired`, `ErrInvalidKey`, `ErrAppBurnCapReached`, `ErrRevokeRequiresSession`, `ErrServerError`, and so on) with `errors.Is`. `bad_request`/`malformed_request` both map to `ErrBadRequest`, and `system_error`/`server_error` both map to `ErrServerError`.

Notes:
- `app_secret_required` (`ErrAppSecretRequired`, fatal) means the app requires its app secret and the request sent none: the client has no `AppSecret`. It can answer `Login`, `ValidateLicense`, a renewal, `SelfBan` before a session and `ActivateOffline`, and it is never retried. `err.Error()` says what to change (`authforge: app secret required: app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`); the code stays `app_secret_required`, and `OnFailure` receives `authforge: app secret required: app_secret_required`.
- `Login` / `ValidateLicense` also fail with the SDK-local `signature_mismatch` (`ErrSignatureMismatch`, fatal) when the response signature is invalid, or when the signed payload names a different HWID or license key than the client sent.
- `replay_detected` comes from `/auth/validate` and `/auth/renew` (a renewal runs validate's checks), never from `/auth/heartbeat`. `rate_limited` can be returned by `/auth/validate`, `/auth/renew` (validate's limits) and `/auth/heartbeat` (heartbeat is license-limited at 6/min and has no app-layer IP limit).
- `/auth/heartbeat` returns `hwid_mismatch` when the HWID is no longer bound to the license (for example after an HWID reset) and `blocked` when the HWID/IP is blacklisted or not whitelisted.
- When a session's lifetime is over and it cannot be renewed (or `DisableAutoRenew` is set), the background check reports `session_expired` (`ErrSessionExpired`).
- `kill_switch` (`ErrKillSwitch`; the app's owner switched the app off for its users) and `signed_out` (`ErrSignedOut`; "sign out everywhere" on the license; a new `Login` works) are reported only from a refusal the server signed for this very request. Both are fatal. `err.KillSwitchMessage` is the owner's text for the app's users, or `""`. An answer that carries either code without a valid signature is `unexpected_response` (transient) and ends no session.
- `offline_activation_*` are returned only by `ActivateOffline` (sentinels `ErrOfflineActivationDisabled`, `ErrOfflineActivationRequiresPerpetual`, `ErrOfflineActivationRequiresSeats`, `ErrOfflineActivationLimitReached`). On that endpoint `hwid_mismatch` means "no free seat for this machine". The SDK-local `offline_file_rejected` (`ErrOfflineFileRejected`) means the returned file failed local verification; the verifier's reason is in the message and `authforge.OfflineErrorCode(err)`. All five are fatal. A local write failure is `file_write_failed` (transient).

Heartbeat failure classification (`err.IsTransient()` / `authforge.IsTransient(err)`):
- **Fatal** (definitive allowlist): `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required`, the SDK-local `signature_mismatch`, `kill_switch`, `signed_out`, and (from `ActivateOffline` only) the four `offline_activation_*` codes and `offline_file_rejected`. The SDK clears the stored session and stops background checks before the callback runs; `IsAuthenticated()` is `false`.
- **Transient**: everything else, including `network_error`, `timeout`, `rate_limited`, `system_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, every `http_error_<status>`, `invalid_json_response`, `unexpected_response` and unknown codes. The session is kept and the SDK checks in again next interval; after the session TTL passes, the next transient failure becomes a fatal `session_expired`.
- A failed check-in is an AuthForge verdict only when the body is a JSON object with `"status": "failed"` and a non-empty string `error`; any other failure body is `unexpected_response` (transient), with the raw `status` / `error` in the message.
- `rate_limited` (or a 429 without an error code) is retried inside the request after 2s and 5s. When it persists, `err.Error()` says which limit was hit and when the current minute ends, if the server said so (`authforge: rate limited: rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`); the code stays `rate_limited`, so branch on `ErrorCode(err)` or `errors.Is(err, authforge.ErrRateLimited)`, never on the message. That text is unsigned and for display only: the SDK decides nothing from it and does not wait on it. `OnFailure` receives the plain `authforge: rate limited: rate_limited`. `no_credits`, `demo_quota_exceeded` and `app_burn_cap_reached` are not retried immediately; the next check-in happens at the next interval.
- Callbacks run on the background check goroutine with no SDK lock held: calling `Logout()` or `IsAuthenticated()` from them is safe. A check-in or renewal in flight across `Logout()` / `Login` never writes its result back.

## Common patterns

### Reading license variables (feature gating)

```go
vars := client.GetLicenseVariables()
if tier, ok := vars["tier"]; ok {
	_ = tier
}
```

### Update window (paid upgrades, a year of updates; only when asked)

A license can carry `updatesUntil`, the date up to which the customer gets new versions. It is signed and reported; the SDK never refuses a license because of it. Gate on it only when the user asks for paid upgrades or an update window, and compare it with a build date the build writes into the app, never with the current time:

```go
// After Login(), LoginFromFile() or ActivateOffline(). buildDate is a time.Time.
if updatesUntil := client.UpdatesUntil(); updatesUntil != "" {
	windowEnd, err := time.Parse(time.RFC3339Nano, updatesUntil)
	if err == nil && buildDate.After(windowEnd) {
		// this build is outside the customer's update window
	}
}
```

`""` means the license has no window (do not treat it as ended). `ValidateLicense()` returns the same value as `UpdatesUntil` on its result.

### Remote messages and the minimum version (only when asked)

The app's owner writes messages and sets a minimum version in the dashboard (the app's Settings, Messages). Both are signed and only reported; the app decides what to show or block:

```go
notices := make(chan authforge.AppMessage, 16) // the UI reads from it
cfg.AppVersion = appVersion
cfg.OnMessage = func(message authforge.AppMessage) { // also called from a background goroutine
	notices <- message // buffered: Login waits for this callback. Title and Body are plain text
}
// after New(cfg) and Login():
if required, _ := client.UpdateRequired(); required {
	showNotice("Update needed", "Version "+client.MinAppVersion()+" or newer is supported.")
}
```

`OnMessage` gets each message once per client, before the login call returns or from a background check. The SDK remembers delivered show-once messages in a file of its own in the user's data folder; `MessageStatePath` names another one, and `DisableMessageState: true` writes none. `AppMessages()` lists all current ones. `UpdateRequired()` is `false, false` when the SDK cannot tell (no session, or `AppVersion` missing or not one to four whole numbers joined by dots); do not treat that as outdated.

### Kill switch (only when asked)

The app's owner can switch the app off for everyone in the dashboard, with a short message. The SDK reports it; the app decides what to do:

```go
OnHeartbeatFailure: func(err *authforge.Error) {
	if err.Code == "kill_switch" {
		notice := err.KillSwitchMessage // plain text; "" when the owner wrote none
		if notice == "" {
			notice = "This app is not available at the moment."
		}
		showNotice(notice)
		requestShutdown() // the SDK never ends the process for this
	}
},
```

It arrives at the next `Login`, refresh or renewal in the default mode (at most one session lifetime later), and within one `HeartbeatInterval` with `OnlineHeartbeat: true`. An offline file never learns of it. `Login`, `ValidateLicense` and `ActivateOffline` return it as an `*authforge.Error` with the same field (`errors.As`, or `errors.Is(err, authforge.ErrKillSwitch)`). A refused `Login` starts no session and does not end one the client still holds: that one ends at its own next check-in or renewal, when that is refused too, or with `Logout()`.

### Graceful shutdown

```go
client.Logout()
```

### Offline license file (air-gapped machine, only when asked)

```go
// Step 1 (customer machine): print the HWID so the operator can bind the file to it.
fmt.Println(client.HWID())

// Step 2 (operator): mint the .authforge file in the dashboard or via
// POST /v1/licenses/{licenseKey}/offline-files and deliver it out-of-band.

// Step 3 (customer machine): authorize with the file. No network, no check-ins.
lic, err := client.LoginFromFile("license.authforge")
if err != nil {
	// errors.Is against authforge.ErrOfflineBadArmor | ErrOfflineBadSignature |
	// ErrOfflineUnsupportedVersion | ErrOfflineMalformedPayload | ErrOfflineWrongApp |
	// ErrOfflineExpired | ErrOfflineHwidMismatch; authforge.OfflineErrorCode(err) gives the code string.
	log.Fatal(err)
}
_ = lic.ExpiresAt // nil = lifetime file
```

Offline file error sentinels (in check order): `ErrOfflineBadArmor`, `ErrOfflineBadSignature`, `ErrOfflineUnsupportedVersion`, `ErrOfflineMalformedPayload`, `ErrOfflineWrongApp`, `ErrOfflineExpired`, `ErrOfflineHwidMismatch`.

### Self-serve offline activation (one-time purchase, only when asked)

```go
const licensePath = "license.authforge" // for example under os.UserConfigDir()

// An online call, unlike air-gapped LoginFromFile-only builds: it sends AppSecret
// when the client has one (set it only if the app requires its app secret).
if _, err := client.LoginFromFile(licensePath); err != nil {
	// No file yet, or it fails (new or changed hardware).
	key := promptForLicenseKey() // app UI
	if err := client.ActivateOffline(key, licensePath); err != nil {
		switch {
		case errors.Is(err, authforge.ErrOfflineActivationLimitReached):
			// every machine slot on the license is used: tell the user to contact the vendor
		case errors.Is(err, authforge.ErrHwidMismatch):
			// no free seat for this machine
		case errors.Is(err, authforge.ErrInvalidKey), errors.Is(err, authforge.ErrRevoked), errors.Is(err, authforge.ErrExpired):
			// bad key
		case authforge.IsTransient(err):
			// network / rate_limited / no_credits / system_error: let the user retry later
		default:
			// offline_activation_disabled / _requires_perpetual / _requires_seats,
			// offline_file_rejected (check PublicKey / AppID): authforge.ErrorCode(err)
		}
		return
	}
}
// Offline session: GetSessionKind() == SessionKindOffline, no background checks.
```

Billing: 1 new offline activation = 2 credits (charged to the app owner); re-activating the same machine is free and returns the identical file. A refund, chargeback or revoke disables the license online but cannot reach files already issued. HWID resets do not free machine slots; the vendor can release a machine.

### Custom error handling

Use `errors.Is` with `authforge.ErrInvalidKey`, `authforge.ErrExpired`, etc. (or `authforge.ErrorCode(err)`) on `Login` errors. For background checks, use `OnHeartbeatFailure` to tolerate outages but stop on a definitive answer. `OnFailure` receives the error message string instead (and `network_error` on `Login` transport failures).

```go
OnHeartbeatFailure: func(err *authforge.Error) {
	if err.IsTransient() {
		return // network / rate_limited / system_error / no_credits / unknown: SDK retries next interval
	}
	log.Printf("license check failed: %s", err.Code) // session already cleared
	select {
	case licenseLost <- err: // buffered chan the main goroutine selects on before saving and exiting
	default:
	}
},
```

`os.Exit(1)` inside the callback is a last resort: deferred functions do not run, so save the user's work first.

## Do NOT

- Do not render `err.KillSwitchMessage` as HTML or Markdown, and do not exit before the user has seen it: it is plain text the app's owner wrote for them
- Do not treat `unexpected_response` as the kill switch: an answer that claims `kill_switch` without a valid signature is a transient failure, and the SDK keeps the session
- Do not render a message's `Title` or `Body` as HTML or Markdown: they are plain text
- Do not end the app because of `UpdateRequired()` unless the user asks for that; the usual reading is a notice with a way to update
- Do not add the app secret to a build whose app does not require it: leave `AppSecret` empty; the app ID and the public key are not secrets, and the build then contains nothing secret. Ask the user whether their app requires the app secret (a new app does not; dashboard: the app's Settings, General, "App secret requirement") instead of guessing
- Do not hardcode the app secret as a plain string literal in source when the app does require it: use environment variables or encrypted config
- Do not treat `app_secret_required` as a network blip or retry it: it is definitive: the app requires its app secret and the client has none; set `AppSecret`, or the app owner stops requiring it in the dashboard
- Do not embed the App Secret in air-gapped / `LoginFromFile` builds: leave `AppSecret` empty; verification only needs app id + public key
- Do not skip `OnFailure` / `OnHeartbeatFailure`: one of them is invoked when a background check fails (revocation on an online check-in, or a session that could not be renewed). Without either, transient failures only print a stderr warning and fatal ones clear the session silently; the SDK never exits the process for you
- Do not call `os.Exit` from the callback as the normal shutdown path: send on a buffered channel (or cancel a context) so the main goroutine can save work and exit
- Do not treat every background failure as a network blip or every one as fatal: check `err.IsTransient()`. Fatal failures have already cleared the session, so do not keep the app running on it
- Do not call `Login` on every app action: call once at startup; the grace period or online check-ins handle the rest
- Do not set the deprecated `HeartbeatMode` in new code: leave it empty for the default grace period, or set `OnlineHeartbeat: true` for online check-ins
- Do not treat the grace period as persistent offline licensing: it is session continuation after one successful online activation, and revocations are only picked up at the next online validate or check-in
- Do not reach for `LoginFromFile` unless the user explicitly needs air-gapped / offline-file licensing: the default is online `Login` + grace period
- Do not confuse self-serve offline activation with air-gapped files: `ActivateOffline` needs one online call; air-gapped `LoginFromFile`-only builds use operator-minted files and make none
- Do not call `ActivateOffline` on every launch: call `LoginFromFile(path)` first and activate only when there is no valid file (each new machine costs 2 credits; the same machine is free but still a network call)
- Do not treat `hwid_mismatch` from `ActivateOffline` as a file problem: it is the server saying the license has no free seat for this machine. A bad file is always `offline_file_rejected`
- Do not expect an online revoke to disable an offline file that is already on a customer machine: the file stays valid until its own `ExpiresAt`; prefer short expiries and HWID-bound files
- Do not mint or accept `hwid.mode: "any"` files casually: anyone who copies an unbound file has a working license
- Do not call `LoginFromFile` with another app's public key or app id: the file is rejected with `ErrOfflineBadSignature` / `ErrOfflineWrongApp` by design
- Do not try to build `.authforge` files client-side: only the AuthForge cloud holds the signing key; there is no BYO issuer
- Do not call `SelfBan` or any other online method after `LoginFromFile`: an offline session has no server session (`GetSessionKind()` is `SessionKindOffline`), so `SelfBan` returns `ErrOfflineSession` without contacting the server and online check-ins never start; machines that can reach AuthForge should use online `Login`
- Do not bind an offline file to an HWID collected before the 2.0 upgrade: HWID v2 changed every HWID once. Since 2.0, HWIDs are identical across all AuthForge SDKs for the same app id and machine, so any SDK can collect it

## Activation request vectors

`activation_request_vectors.json` is generated by `authforge-node/generate_activation_request_vectors.mjs`. Regenerating it means copying the file unmodified into all six SDK repos and `platform/frontend/src/test/fixtures/activation_request_vectors.json` in the same change. The vector `sdk` value is a frozen encoding fixture, not the live SDK tag.

## HWID vectors

`hwid_vectors.json` is generated by `authforge-node/generate_hwid_vectors.mjs` and copied unmodified into all six SDK repos. HWID v2 is `sha256("authforge-hwid-v2|" + appId + "|" + machineId)` where `machineId` is the normalized OS machine id (macOS `IOPlatformUUID`, Linux `/etc/machine-id` then `/var/lib/dbus/machine-id`, Windows `MachineGuid` from the 64-bit registry view), or `"legacy:" + legacyFingerprint()` when none is readable. A client that could not read the OS id in `New` decides nothing then: the first call that needs the HWID (`Login`, `ValidateLicense`, `HWID`, `HwidSource`, `CreateActivationRequest`, a file check, `ActivateOffline`, `SelfBan`) reads it once more (macOS: one `ioreg` run of up to 5 s) and uses it when that works; only when that fails too does the SDK fall back, and the stderr warning is written then, after the HWID is decided. That first call can block for up to 5 s on macOS and does not wait on Linux or Windows; the fingerprint itself runs no command. The HWID never changes during the life of a client. Upgrading from 3.2.0: a computer whose read failed in `New` but works at the first use was on its fallback HWID and now has its machine-id HWID, so it changes HWID once (one more seat, or `hwid_mismatch` on a full license until its HWIDs are reset); a machine whose read fails at the first use too keeps its HWID. `HWID()` and `HwidSource()` on a `Client` that `New` did not build return `""`. `Login`, `ValidateLicense`, a renewal and `ActivateOffline` also send `hwidSource` and, with it, `hwidRead` (`first`, `retry`, `late`) or `hwidFallbackReason` and `hwidFallbackAddress`: fixed words that AuthForge records in the auth log and decides nothing from. Do not branch on them and do not send your own. `hwid_test.go` checks the four vector arrays of version 3 and `hwid_source_test.go` its `report` section (the words, and what each state sends); do not change the derivation or the words without regenerating the vectors for every SDK.
