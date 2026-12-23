# Changelog

## Unreleased

### Changed: check this when upgrading

- **A computer that was on its fallback HWID only because of a failed first read changes HWID once.** A computer on which 3.2.0 could not read the machine id when the client was created, but on which the read at the first use works, was on its fallback HWID with 3.2.0 and has its machine-id HWID from 3.3.0. On a license with a free seat it takes one more seat. On a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset: by you in the dashboard or through the Developer API, or by the customer in the self-service portal, where your reset policy allows it. After that it stays on the machine id. This should be rare: it needs a machine id read that failed at every start of the app and works a moment later. A machine on which the machine id cannot be read at the first use either keeps its HWID: the legacy fingerprint and how its inputs are read are unchanged.
- **The first call that needs the HWID can block where `New` could not read the machine id.** On macOS that call runs `ioreg` once more and waits up to 5 seconds for it (in `New`, as before, up to 2 seconds and then up to 5). On Linux and Windows the second read is a file read or a registry read and does not wait. When the second read fails too, the fallback fingerprint is built from the host name and the network interfaces, with no command and no wait.
- **The fallback warning is written at the first use, not by `New`**, and after the HWID is decided: something that receives the SDK's stderr and asks the client for its HWID gets the decided value.
- `HWID()` and `HwidSource()` on a `Client` that `New` did not build (a zero value) return `""`, as before.

### Fixes

- **A slow start no longer gives a computer a second HWID.** When the OS machine id could not be read in `New` (on macOS `ioreg` did not answer in time, for example at logon; on Linux the machine id file was not there yet), the SDK fell back to the legacy fingerprint at once, and the license server saw a second device: a license with one seat answered `hwid_mismatch`, and one with free seats lost a seat. The client now decides nothing in `New` in that case. The first call that needs the HWID (`Login`, `ValidateLicense`, `HWID`, `HwidSource`, `CreateActivationRequest`, a license file check, `ActivateOffline`, `SelfBan`) reads the machine id once more (on macOS one `ioreg` run of up to 5 seconds) and uses it when that read works. Only when it fails too does the SDK fall back, and the warning on stderr is written then, not by `New`. A client whose first read works behaves as before, and a HWID never changes during the life of a client. Several goroutines may make that first call at once: the read happens once.

### Added

- **The SDK reports where the HWID came from.** `Login`, `ValidateLicense`, a renewal and `ActivateOffline` send `hwidSource` (`machine-id`, `legacy`, `override`) and, with it, `hwidRead` (`first`, `retry`, `late`: which read gave the machine id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list, and whether the fingerprint has a network address). The values are fixed words: no text, path or address. AuthForge records them in the app's auth log, the dashboard marks a device that is on a fallback ID, and nothing is decided from them. A check-in and `SelfBan` do not send them. Nothing changes in the SDK's API, and an older AuthForge backend ignores the fields.
- The shared vectors cover it: `hwid_vectors.json` is version 3 with a `report` section, a check-in in `session_scenario_vectors.json` must not carry the report, and the request of `self_serve_activation_vectors.json` carries `hwidSource`. `hwid_vectors.json` also has two sections for the Python, C# and C++ SDKs, whose fallback fingerprint has a disk input: `macosDiskInput` (what is hashed for the disk on macOS) and `unusable` (the fingerprints for which those SDKs fail with `hwid_override_required`). This SDK's fingerprint has neither, so it does not read them.

## 3.2.0

### Added

- **`Config.AppVersion`**: the version of your own app, for example `2.4.1`. It is sent as `appVersion` with `Login`, `ValidateLicense`, a renewal and `ActivateOffline`, and AuthForge records it in the app's auth log and decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. An app that does not use it sends exactly what it sent before.
- **Remote messages**: `OnMessage` receives each message you write to your users in the dashboard, and `AppMessages()` lists the current ones. They come with a login, a renewal, a check-in or an offline file, as plain text that your app shows as it likes. A show-once message is delivered once on each computer: the SDK remembers its id in a file in the user's own data folder. `MessageStatePath` names another file, and `DisableMessageState: true` writes none.
- **The minimum version**: `MinAppVersion()` and `LatestAppVersion()` return the versions you set in the dashboard, and `UpdateRequired()` and `UpdateAvailable()` compare them with `AppVersion`. The SDK only reports them; the session goes on.
- **The kill switch and "sign out everywhere"**: when you switch your app off in the dashboard (Settings, Danger zone), `Login`, `ValidateLicense`, a renewal, a check-in and `ActivateOffline` fail with the new code `kill_switch` (the new sentinel `ErrKillSwitch`), and the new field `Error.KillSwitchMessage` holds the text you wrote for your users (`""` when you wrote none; `err.Error()` is `authforge: kill_switch: <your text>`, which is also what `OnFailure` receives). "Sign out everywhere" on a license ends its older sessions at their next check-in or renewal with the new code `signed_out` (the new sentinel `ErrSignedOut`); a new `Login` works. Both codes are definitive (`err.IsFatal()`). The SDK still never ends your process for a failure. Before 3.2.0 these two refusals were reported as `app_disabled` and `session_expired`.
- The SDK reports the two codes only from a refusal whose signature verifies with your public key and that was signed for this app, license, device and request. An answer that claims either without passing that check is `unexpected_response`, a transient failure, and ends no session. Refusals the server does not sign (`revoked`, `app_disabled` for a paused app, and the rest) are read as before. One thing is new for them too: a failed answer that carries a signed part (a `payload` or a `signature`) which does not pass that check is `unexpected_response`, whatever the unsigned code beside it, also when that code is one the server does not sign, such as `revoked`. The server sends a signed part only with the two signed refusals, so your app sees this only when an answer was changed on the way or the client cannot verify it (for example a build that does not hold the key the server signs with).
- A renewal (`POST /auth/renew`) now sends the session token it renews. After "sign out everywhere" the server renews only for a session issued since then; without the token, every later renewal of that license was refused.
- An app that uses none of this behaves as before: no callback, no file and the same requests, except for the renewal's session token.

### Fixes

- **`ErrorCode(err)` is `signature_mismatch` when `Login` or `ValidateLicense` got an answer with an invalid signature**, as documented. It was `""`, although the same code was reported for a signed answer that names another device or license and for a check-in. The error itself is unchanged: it is still `ErrSignatureMismatch`.
- **`Logout` no longer waits for itself** when a background callback (`OnHeartbeatFailure`, `OnFailure`) logs out, logs in again, and calls `Logout` once more while the new session's background check is or was in a callback.
- **A refusal that the server signed is never a session.** A refusal such as the kill switch's says `"status":"failed"` inside its signed payload. `Login`, `ValidateLicense`, a renewal and a check-in now refuse such a payload with `unexpected_response` when the unsigned `status` beside it says success: that one can be changed on the way. An answer whose unsigned `status` is `failed` is read as a refusal: the SDK reports the code inside a signed part that it has verified (see the kill switch above), and the unsigned code as before when the answer has none. Such an answer was already refused, with `missing_session_token`, because it holds no session token; the refusal no longer rests on that. `unexpected_response` is a transient code, so a check-in or a renewal that gets such an answer keeps the session it has.

## 3.1.0

### Added

- `UpdatesUntil()` (also `GetUpdatesUntil()`): the end of the license's update window (`updatesUntil`, ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file, or `""` when the license has none. `ValidateLicense()` and `Login()` return it as `LoginResult.UpdatesUntil`, and `VerifyLicenseFile()`, `LoginFromFile()` and `OfflineLicense()` report it as `OfflineLicense.UpdatesUntil`. The SDK decides nothing from the date: a license whose window has ended logs in like any other. Needs no change in an app that does not use it.
- The shared vectors cover it: four cases in `offline_license_vectors.json` and the `update_window` scenario in `session_scenario_vectors.json`.
- **The app secret is optional.** A client created without `Config.AppSecret` (left out, empty or only spaces) now makes its online calls and sends no `appSecret` field: `Login`, `ValidateLicense`, a renewal, `SelfBan` before a session and `ActivateOffline`. Use it for an app that does not require its app secret, which the app's owner sets in the dashboard under the app's Settings, General, "App secret requirement"; such a build contains nothing secret. Until now these calls returned `authforge: app secret is required for online APIs; omit it only for LoginFromFile` before any request; code that relied on that error for a missing secret now gets the server's answer instead. A client that has an app secret sends it exactly as before, so code written for 3.0 needs no change. Needs an AuthForge backend with the setting; an older one answers a request without the secret `bad_request`.
- **`app_secret_required`**, a new definitive code with the new sentinel `ErrAppSecretRequired`: the app requires its app secret and the client sent none. It is not retried and ends a session when a renewal gets it. Its message says what to change: `authforge: app secret required: app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The code itself (`authforge.ErrorCode(err)`, `err.Code` in `OnHeartbeatFailure`) is exactly `app_secret_required`, and `errors.Is(err, authforge.ErrAppSecretRequired)` matches. `OnFailure` receives `authforge: app secret required: app_secret_required` for a background check that got it, because that string is all it has to tell failures apart. No signature changes and nothing is removed; the sentinel is the only new exported name.
- The shared vectors cover it: the `no_app_secret` scenario in `session_scenario_vectors.json`.

### Changed

- **A `rate_limited` failure says which limit was hit and when the minute ends.** The server now explains a rate limit, and the error's message shows it, for example `authforge: rate limited: rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`. This holds wherever a request can be rate-limited: `Login`, `ValidateLicense`, check-ins and renewals (as reported to `OnHeartbeatFailure`), `ActivateOffline` and `SelfBan`. The code is unchanged: `authforge.ErrorCode(err)` is still `rate_limited`, `errors.Is(err, authforge.ErrRateLimited)` still matches and the failure is still transient, so match on the code or the sentinel, not on the message. The text comes from the server's unsigned answer and is for display only: the SDK builds it from its own fixed sentences and two checked numbers, copies no text from the answer, decides nothing from it and does not wait on it. The retries are as before (after 2s, then 5s, then the failure is returned). `OnFailure` still receives `authforge: rate limited: rate_limited` for a rate-limited background check, because that string is all it has to tell failures apart, and the stderr warning still prints the code. An older server, or a 429 from the gateway without an error code, gives the old message `authforge: rate limited: rate_limited`.

## 3.0.1

### Package

- The package has a doc comment, so pkg.go.dev and `go doc` show a synopsis: the official Go SDK for AuthForge software licensing with license keys, HWID locking and Ed25519-verified responses.
- No code changes: the SDK behaves exactly as 3.0.0 and only reports version 3.0.1 (`authforge-go/3.0.1` in the `X-AuthForge-SDK` header).

## 3.0.0

### Changed

- **The module path is now `github.com/AuthForgeCC/authforge-go/v3`.** Go requires the major version in the module path. Update imports to `"github.com/AuthForgeCC/authforge-go/v3"` and run `go get github.com/AuthForgeCC/authforge-go/v3@v3.0.0`. 2.x stays available at the `/v2` path.
- **Session renewal is on by default.** In the default (grace period) mode the SDK now keeps a session alive: when at most a fifth of it is left (or two `HeartbeatInterval`s, whichever is longer) it refreshes it with one `POST /auth/heartbeat`, priced as a check-in (10 = 1 credit), and when a session has lapsed (for example after the machine slept past its end) the next background check renews it with the new `POST /auth/renew`, which costs 1 credit like a `Login`. With online check-ins, a check-in answered `session_expired` renews the session, and so does a transient failure once its lifetime is over. Renewal never takes a free seat: a device whose seat was reset gets `hwid_mismatch` and loses its session. Set `Config.DisableAutoRenew: true` to keep 2.0.1's behaviour (no request after `Login` in the default mode). Renewal needs the backend that serves `POST /auth/renew`; an older server answers 404, which is transient.
- **`New` refuses an `http://` `APIBaseURL`** unless its host is `127.0.0.1`, `::1` or `localhost`: over plain HTTP the app secret and license keys travel unencrypted. Use `https://`.
- **A session's lifetime is measured with two clocks.** It lasts the lifetime the server signed (from its signed timestamp to `expiresIn`, or to `licenseExpiresAt` when that comes first), counted from its receipt on whichever of the wall clock and the monotonic clock moved further: setting the clock back no longer stretches a session, a sleep counts, and a local clock that is off by a constant amount no longer shortens or lengthens it. A response with no time left fails `Login` with `session_expired`.
- **`IsAuthenticated()` is false once the session's lifetime is over** (or an offline file's `expiresAt` has passed), judged when called instead of at the last background check. It still never ends the session or calls a callback.
- **Every HTTP attempt carries a fresh nonce**, including the resend after a request got no response, and only a request that got no HTTP response at all (refused, reset, closed before answering, timed out) is sent again; any HTTP response is the answer, except a rate limit.
- **A check-in response signed for another device or license ends the session** with `signature_mismatch`, as a `Login` response already did.
- **Windows reads `MachineGuid` through the registry API** (64-bit view, also from 32-bit builds) instead of starting `reg.exe`. The HWID is unchanged.
- **macOS asks `ioreg` once more, waiting up to 5 seconds,** before falling back to the legacy fingerprint, so a busy machine is less likely to get a different HWID.

### Added

- **`Config.DisableAutoRenew`** (see above).
- **`Client.HwidSource()`** returns where the HWID came from: `"machine-id"`, `"legacy"` or `"override"` (constants `HwidSourceMachineID`, `HwidSourceLegacy`, `HwidSourceOverride`). Falling back to the legacy fingerprint now prints one line to stderr: `AuthForge: could not read the OS machine id (<reason>); using the legacy fingerprint as the HWID`.
- **A warning when `HeartbeatInterval` is at least half the session TTL**, printed by `New`: `AuthForge: heartbeatInterval <n>s is at least half the session TTL <ttl>s; sessions may lapse between background checks`.
- The shared session scenarios (`session_scenario_vectors.json`) run in the test suite against a local fake server.

### Documentation

- Check-ins pick up a revocation, an expiry or a device reset at the next check-in; they do not detect two copies of the app running under one device ID (earlier docs said "concurrent-use detection").
- `SelfBan`: pass `false` for `blacklistIP` unless you mean to block everyone behind that IP address. The signature is unchanged (see `NEXT_MAJOR.md`).
- Machines cloned from one image share one machine id and so one HWID: give each clone its own machine id or a per-instance `HWIDOverride`.

## 2.0.1

### Fixes

- **The default (grace period) mode no longer ends every session at the first background check.** `Login` stored the response signature in lowercase, but a base64 signature is case-sensitive, so the local re-verification that runs every `HeartbeatInterval` (15 minutes by default) failed with a fatal `signature_mismatch` and cleared the session. This affected every app that uses the default mode: `OnHeartbeatFailure` / `OnFailure` reported a lost license one interval after each successful `Login`, and without a callback `IsAuthenticated()` silently turned `false`. Apps with `OnlineHeartbeat: true` were not affected.
- **A request that is rate-limited and then succeeds on retry no longer fails with `nonce_mismatch`.** The SDK retries a `rate_limited` answer with a fresh nonce, but checked the response against the nonce of the first attempt, so the retry could never be accepted: `Login`, `ValidateLicense` and online check-ins failed with `nonce_mismatch` whenever the first attempt hit a rate limit. The response is now checked against the nonce that was actually sent.
- **The request nonce can no longer be fixed from outside the app.** A hook meant for the SDK's own tests was compiled into every build: when a certain environment variable was set, the SDK sent its value instead of a random nonce. Anyone able to set environment variables for the app could therefore make it accept a previously recorded response. The environment is no longer read; every request uses a fresh random nonce. Nothing changes for apps that never set the variable.
- **A signed response issued for another device or license is now rejected.** `Login` and `ValidateLicense` checked the signature and the nonce of the `/auth/validate` response but not who it was issued for, so a proxy between the app and AuthForge could serve many machines from one purchased license. The HWID and license key in the signed payload must now be exactly the ones the client sent (including `HWIDOverride`); otherwise the call fails with `ErrSignatureMismatch`, code `signature_mismatch` (fatal), message `authforge: signed response is for a different device or license`. Responses that do not carry these fields are accepted as before. Apps talking directly to AuthForge see no change.

### Added

- **Every API request carries `X-AuthForge-SDK: authforge-go/<version>`** (`/auth/validate`, `/auth/heartbeat`, `/auth/selfban`, `/auth/offline/activate`), so AuthForge can tell which SDK build made a request.

## 2.0.0

### Breaking

- **The module path is now `github.com/AuthForgeCC/authforge-go/v2`.** Go requires the major version in the module path from v2 on. Update imports to `"github.com/AuthForgeCC/authforge-go/v2"` (the package name is still `authforge`) and install with `go get github.com/AuthForgeCC/authforge-go/v2@v2.0.0`. 1.x stays available at the old path.
- **HWID v2: the HWID is now derived from the OS machine id.** `hwid = lowercase_hex(sha256("authforge-hwid-v2|" + appId + "|" + machineId))`. Sources, first valid wins: macOS `IOPlatformUUID` (`/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice`), Linux `/etc/machine-id` then `/var/lib/dbus/machine-id`, Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit registry view via `reg.exe /reg:64`). The id is trimmed, lowercased and must be 8-128 chars of `[0-9a-f-]` and not all zeros. When no valid OS id is readable the SDK falls back to `"legacy:" + <the pre-2.0 fingerprint>` (hostname + OS + arch + MAC). `HWIDOverride` is unchanged and still sent verbatim.
- **Every bound HWID changes once on upgrade.** Online: devices rebind into a free slot on the next `Login`, or need an HWID reset when the license has none. Offline `.authforge` files bound to the old HWID fail with `hwid_mismatch` and must be re-issued.
- HWIDs are now identical across all AuthForge SDKs (C++, C#, Go, Node, Python, Rust) for the same app and machine, and differ between apps on the same machine.
- Containers without a unique `/etc/machine-id` (all replicas share one baked into the image) should set `HWIDOverride`.
- Conformance tests against the shared `hwid_vectors.json`.

## 1.5.0

### Added

- **Self-serve offline activation: `client.ActivateOffline(licenseKey, path string) error`.** One online call to `POST /auth/offline/activate` (same HWID, nonce generator, retry policy and timeouts as `Login`) returns a lifetime, HWID-bound `.authforge` file. The SDK verifies it with the configured public key(s), app id and local HWID before writing it to `path` atomically (temp file in the same directory + rename, parent directories created; skipped when `path` is `""`), then authenticates exactly as `LoginFromFile` (`SessionKindOffline`, variables, `OfflineLicense()`, no background checks). Requires `AppSecret`. On failure nothing is written, an existing file is untouched, the client stays unauthenticated and `OnFailure` is not called.
- **New fatal codes and sentinels:** `offline_activation_disabled` (`ErrOfflineActivationDisabled`), `offline_activation_requires_perpetual` (`ErrOfflineActivationRequiresPerpetual`), `offline_activation_requires_seats` (`ErrOfflineActivationRequiresSeats`), `offline_activation_limit_reached` (`ErrOfflineActivationLimitReached`), and the SDK-local `offline_file_rejected` (`ErrOfflineFileRejected`) for a returned file that fails local verification; the verifier's reason is in the message and `errors.Is` also matches the `ErrOffline*` verifier sentinel. A success response without a file is `unexpected_response` (transient); a local write failure is `file_write_failed` (transient).
- Billing: 1 new offline activation = 2 credits, charged to the app owner; re-activating the same machine is free.
- Conformance tests against the shared `self_serve_activation_vectors.json`.

## 1.4.1

### Fixes

- **Transient failures are no longer silent without a callback.** With neither `OnHeartbeatFailure` nor `OnFailure` set, a transient background check failure now writes one line to stderr, `AuthForge: background check failed (<code>); retrying next interval`, and checks in again on the next interval as before. Definitive failures still clear the session and stop background checks without output; the Go SDK still never calls `os.Exit`.

### Docs

- The README and `AGENTS.md` examples no longer call `os.Exit(1)` from the failure callback. The callback sends on a channel that the main goroutine selects on, so it can save work and exit; `os.Exit` from the callback is kept as a last resort after saving.

## 1.4.0

### Behavior changes for callers

- **Typed errors.** Server and transport failures are now `*authforge.Error` values with `Code`, `IsTransient()` and `IsFatal()`; `authforge.ErrorCode(err)` and `authforge.IsTransient(err)` work on wrapped errors. `errors.Is` against the existing sentinels (`ErrRevoked`, `ErrHwidMismatch`, ...) still works, and messages are unchanged.
- **`Config.OnHeartbeatFailure func(*authforge.Error)`.** Receives background check failures as a typed error. When it is set, `OnFailure` is not called for them; without it, `OnFailure` keeps receiving `err.Error()`.
- **Classification.** Only `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app` and the SDK-local `signature_mismatch` are definitive. Everything else is transient, including `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, every `http_error_<status>` and unknown codes. Grace period expiry, and a transient failure after the session TTL has passed, report `session_expired`.
- **Transient check-in failures keep checking in.** Previously the background loop stopped on any failure. Now the session is kept and the next check happens at the next interval.
- **Definitive failures clear the session before the callback runs**, as `Logout()` does, and stop background checks; `IsAuthenticated()` is `false` inside the callback.
- **New `unexpected_response` code (transient).** A failed check-in counts as a verdict only when the body is a JSON object with `"status": "failed"` and a non-empty string `error`.
- **Rate-limit retry.** Only `rate_limited`, or HTTP 429 without an error code, is retried (after 2s, then 5s). HTTP 429 `no_credits`, `app_burn_cap_reached` and `demo_quota_exceeded` are no longer retried.
- **One callback per heartbeat network failure.** A check-in network failure no longer also fires `OnFailure("network_error")` before the heartbeat failure callback.
- **Unknown server codes are passed through** as `Code` instead of being dropped.
- **Callbacks run with no SDK lock held**, so calling `Logout()` or `IsAuthenticated()` from them is safe, and a check-in in flight across `Logout()` / `Login` no longer writes its result back.
