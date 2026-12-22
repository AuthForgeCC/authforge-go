package authforge

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// P1-21b (AuthForge issue #110): the kill switch and "sign out everywhere".
// The server signs these two refusals; the shared cases come from the
// platform's tests/fixtures/signed-failure-vectors.json, copied unchanged.

type signedFailureVectorFile struct {
	PublicKey string                `json:"publicKey"`
	Cases     []signedFailureVector `json:"cases"`
}

type signedFailureVector struct {
	ID      string `json:"id"`
	Request struct {
		AppID      string `json:"appId"`
		LicenseKey string `json:"licenseKey"`
		Hwid       string `json:"hwid"`
		// Nonce is nil for the check-in that sent none.
		Nonce *string `json:"nonce"`
	} `json:"request"`
	Response     json.RawMessage `json:"response"`
	ShouldVerify bool            `json:"shouldVerify"`
	ShouldAccept bool            `json:"shouldAccept"`
	Expect       *struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	} `json:"expect"`
}

func loadSignedFailureVectors(t *testing.T) signedFailureVectorFile {
	t.Helper()
	raw, err := os.ReadFile("signed_failure_vectors.json")
	if err != nil {
		t.Fatalf("read the signed failure vectors: %v", err)
	}
	var file signedFailureVectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse the signed failure vectors: %v", err)
	}
	if len(file.Cases) != 11 {
		t.Fatalf("%d signed failure cases, want 11", len(file.Cases))
	}
	return file
}

// answer is the case's response as the client's JSON reader gives it.
func (v signedFailureVector) answer(t *testing.T) map[string]interface{} {
	t.Helper()
	var response map[string]interface{}
	if err := json.Unmarshal(v.Response, &response); err != nil {
		t.Fatalf("%s: parse the response: %v", v.ID, err)
	}
	return response
}

// bound is the request the case's answer has to be bound to.
func (v signedFailureVector) bound() refusedRequest {
	request := refusedRequest{licenseKey: v.Request.LicenseKey, hwid: v.Request.Hwid, withoutNonce: v.Request.Nonce == nil}
	if v.Request.Nonce != nil {
		request.nonce = *v.Request.Nonce
	}
	return request
}

// signedFailureClient is a client for one case: the case's app and device
// and the file's public key. Without a server, baseURL is a closed local
// port.
func signedFailureClient(t *testing.T, vectors signedFailureVectorFile, vector signedFailureVector, baseURL string) *Client {
	t.Helper()
	client, err := New(Config{
		AppID:        vector.Request.AppID,
		PublicKey:    vectors.PublicKey,
		APIBaseURL:   baseURL,
		HWIDOverride: vector.Request.Hwid,
	})
	if err != nil {
		t.Fatalf("%s: new client: %v", vector.ID, err)
	}
	client.sleep = func(time.Duration) {}
	return client
}

// asFailure returns err as the SDK's *Error.
func asFailure(t *testing.T, err error) *Error {
	t.Helper()
	var failure *Error
	if !errors.As(err, &failure) {
		t.Fatalf("%v (%T) is not an *Error", err, err)
	}
	return failure
}

// expectSignedCode checks a failure that came from an accepted refusal: its
// code, that it is definitive, its sentinel, its text and the kill switch
// message ("" for none).
func expectSignedCode(t *testing.T, err error, code string, message string) {
	t.Helper()
	failure := asFailure(t, err)
	sentinel := map[string]error{"kill_switch": ErrKillSwitch, "signed_out": ErrSignedOut}[code]
	if sentinel == nil {
		t.Fatalf("expectSignedCode knows no sentinel for %q", code)
	}
	if failure.Code != code || ErrorCode(err) != code || !failure.IsFatal() || IsTransient(err) || !errors.Is(err, sentinel) {
		t.Fatalf("failure %v (code %q, fatal %v), want a definitive %s that matches its sentinel", err, failure.Code, failure.IsFatal(), code)
	}
	if failure.KillSwitchMessage != message {
		t.Fatalf("KillSwitchMessage = %q, want %q", failure.KillSwitchMessage, message)
	}
	text := "authforge: " + code
	if message != "" {
		text += ": " + message
	}
	if failure.Error() != text {
		t.Fatalf("Error() = %q, want %q", failure.Error(), text)
	}
}

// expectNotARefusal checks a failure that must not be the kill switch or a
// sign-out: the transient unexpected_response with this reason, no kill
// switch message, and none of the sentinels that end a session.
func expectNotARefusal(t *testing.T, err error, reason string) {
	t.Helper()
	failure := asFailure(t, err)
	if failure.Code != "unexpected_response" || !failure.IsTransient() || failure.IsFatal() {
		t.Fatalf("failure %v (code %q), want the transient unexpected_response", err, failure.Code)
	}
	if failure.KillSwitchMessage != "" {
		t.Fatalf("KillSwitchMessage = %q, want none", failure.KillSwitchMessage)
	}
	for _, sentinel := range []error{ErrKillSwitch, ErrSignedOut, ErrAppDisabled, ErrSessionExpired} {
		if errors.Is(err, sentinel) {
			t.Fatalf("failure %v matches %v", err, sentinel)
		}
	}
	if want := "authforge: unexpected_response: " + reason; failure.Error() != want {
		t.Fatalf("Error() = %q, want %q", failure.Error(), want)
	}
}

func TestSignedFailureVectors(t *testing.T) {
	vectors := loadSignedFailureVectors(t)
	kinds := map[signedFailureKind]int{}
	for _, vector := range vectors.Cases {
		vector := vector
		t.Run(vector.ID, func(t *testing.T) {
			client := signedFailureClient(t, vectors, vector, "http://127.0.0.1:9")
			response := vector.answer(t)
			payload, payloadIsText := response["payload"].(string)
			signature, signatureIsText := response["signature"].(string)
			verifies := payloadIsText && signatureIsText && verifySignature(payload, signature, client.publicKeys)
			if verifies != vector.ShouldVerify {
				t.Fatalf("the signature verifies: %v, want %v", verifies, vector.ShouldVerify)
			}

			read := client.readSignedFailure(response, vector.bound())
			kinds[read.kind]++
			if accepted := read.kind == signedFailureAccepted; accepted != vector.ShouldAccept {
				t.Fatalf("accepted: %v (%+v), want %v", accepted, read, vector.ShouldAccept)
			}
			err := client.failureFrom(response, vector.bound())
			_, hasPayload := response["payload"]
			switch {
			case vector.ShouldAccept:
				if vector.Expect == nil {
					t.Fatal("an accepted case needs an expectation")
				}
				if read.code != vector.Expect.Error || read.message != vector.Expect.Message {
					t.Fatalf("read %q with the message %q, want %q with %q", read.code, read.message, vector.Expect.Error, vector.Expect.Message)
				}
				expectSignedCode(t, err, vector.Expect.Error, vector.Expect.Message)
			case !hasPayload:
				// No signed part: the unsigned code, as before 3.2.0.
				if read.kind != signedFailureUnsigned {
					t.Fatalf("read %+v, want an unsigned answer", read)
				}
				failure := asFailure(t, err)
				if failure.Code != response["error"] || failure.KillSwitchMessage != "" {
					t.Fatalf("failure %v (code %q, message %q), want the unsigned code %v", err, failure.Code, failure.KillSwitchMessage, response["error"])
				}
				if failure.Code != "app_disabled" || !errors.Is(err, ErrAppDisabled) || !failure.IsFatal() || failure.Error() != "authforge: app disabled: app_disabled" {
					t.Fatalf("the unsigned app_disabled changed: %v", err)
				}
			default:
				// A signed part that is not this request's refusal: a
				// transient failure, never the kill switch and never the
				// unsigned code.
				if read.kind != signedFailureRejected || read.reason == "" {
					t.Fatalf("read %+v, want a rejected refusal with a reason", read)
				}
				expectNotARefusal(t, err, read.reason)
			}
		})
	}
	if kinds[signedFailureAccepted] != 4 || kinds[signedFailureRejected] != 6 || kinds[signedFailureUnsigned] != 1 {
		t.Fatalf("the file's cases were read as %v, want 4 accepted, 6 rejected and 1 unsigned", kinds)
	}
}

// The same cases through ValidateLicense against a local server that sends
// the case's response, with the client sending the case's nonce.
func TestSignedFailureVectorsThroughValidateLicense(t *testing.T) {
	vectors := loadSignedFailureVectors(t)
	for _, vector := range vectors.Cases {
		vector := vector
		t.Run(vector.ID, func(t *testing.T) {
			response := vector.answer(t)
			status := 403
			if response["error"] == "session_expired" {
				status = 401
			}
			srv := newActivationServer(t, status, vector.Response)
			// The SDK sends a nonce with every request, so the case without
			// one is sent with a nonce and must then be refused as not this
			// request's.
			nonce := "00000000000000000000000000000000"
			if vector.Request.Nonce != nil {
				nonce = *vector.Request.Nonce
			}
			pinNonce(t, nonce)
			client := signedFailureClient(t, vectors, vector, srv.URL)

			result, err := client.ValidateLicense(vector.Request.LicenseKey)
			if result != nil || err == nil {
				t.Fatalf("ValidateLicense = %v, %v, want a failure", result, err)
			}
			requests := srv.recorded()
			if len(requests) != 1 || requests[0].path != "/auth/validate" {
				t.Fatalf("requests = %+v, want one to /auth/validate", requests)
			}
			sent := requests[0].body
			if sent["nonce"] != nonce || sent["hwid"] != vector.Request.Hwid || sent["licenseKey"] != vector.Request.LicenseKey || sent["appId"] != vector.Request.AppID {
				t.Fatalf("the request %v is not the case's", sent)
			}

			_, hasPayload := response["payload"]
			switch {
			case vector.ShouldAccept && vector.Request.Nonce != nil:
				expectSignedCode(t, err, vector.Expect.Error, vector.Expect.Message)
			case !hasPayload:
				if failure := asFailure(t, err); failure.Code != response["error"] || failure.KillSwitchMessage != "" || !errors.Is(err, ErrAppDisabled) {
					t.Fatalf("failure %v (code %q), want the unsigned code %v", err, failure.Code, response["error"])
				}
			case vector.ShouldAccept:
				expectNotARefusal(t, err, refusalForOtherRequest)
			default:
				read := client.readSignedFailure(response, refusedRequest{licenseKey: vector.Request.LicenseKey, hwid: vector.Request.Hwid, nonce: nonce})
				if read.kind != signedFailureRejected || read.reason == "" {
					t.Fatalf("read %+v, want a rejected refusal with a reason", read)
				}
				expectNotARefusal(t, err, read.reason)
			}
			if client.IsAuthenticated() {
				t.Fatal("ValidateLicense stored a session")
			}
		})
	}
}

// refusalSigner signs payloads for the tests of readSignedFailure itself.
type refusalSigner struct {
	publicKey string
	key       ed25519.PrivateKey
}

func newRefusalSigner(t *testing.T) refusalSigner {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	return refusalSigner{publicKey: base64.StdEncoding.EncodeToString(publicKey), key: privateKey}
}

// answerText is a failed answer whose payload is this text, signed.
func (s refusalSigner) answerText(payloadText string) map[string]interface{} {
	return map[string]interface{}{
		"status":    "failed",
		"error":     "app_disabled",
		"payload":   payloadText,
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, []byte(payloadText))),
		"keyId":     "test-key",
	}
}

// answerJSON is a failed answer whose payload is base64 of this JSON, signed.
func (s refusalSigner) answerJSON(payloadJSON string) map[string]interface{} {
	return s.answerText(base64.StdEncoding.EncodeToString([]byte(payloadJSON)))
}

// The reader on its own: what counts as no signed part, as an incomplete
// one, as a bad signature, as no refusal and as another request's refusal.
// Comparisons are exact: no trimming and no folding of case.
func TestReadSignedFailure(t *testing.T) {
	signer := newRefusalSigner(t)
	other := newRefusalSigner(t)
	client, err := New(Config{AppID: "app", PublicKey: signer.publicKey, APIBaseURL: "http://127.0.0.1:9", HWIDOverride: "device-1"})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	request := refusedRequest{licenseKey: "KEY-1", hwid: "device-1", nonce: "nonce-1"}
	// refusal is this request's refusal with some members replaced; a nil
	// value drops one.
	refusal := func(changes map[string]interface{}) string {
		payload := map[string]interface{}{
			"status":     "failed",
			"error":      "kill_switch",
			"message":    "Stop.",
			"appId":      "app",
			"licenseKey": "KEY-1",
			"hwid":       "device-1",
			"nonce":      "nonce-1",
			"timestamp":  "2026-12-15T12:00:00.000Z",
			"requestId":  "00000000-0000-4000-8000-000000000001",
		}
		for name, value := range changes {
			if value == nil {
				delete(payload, name)
			} else {
				payload[name] = value
			}
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("encode payload: %v", err)
		}
		return string(encoded)
	}
	with := func(name string, value interface{}) map[string]interface{} {
		return signer.answerJSON(refusal(map[string]interface{}{name: value}))
	}
	// withRaw is the refusal with one member written as this JSON text.
	withRaw := func(name, rawValue string) map[string]interface{} {
		text := refusal(map[string]interface{}{name: "\x00placeholder"})
		placeholder, _ := json.Marshal("\x00placeholder")
		if strings.Count(text, string(placeholder)) != 1 {
			t.Fatalf("placeholder not found once in %s", text)
		}
		return signer.answerJSON(strings.Replace(text, string(placeholder), rawValue, 1))
	}
	outer := func(answer map[string]interface{}, name string, value interface{}) map[string]interface{} {
		if value == nil {
			delete(answer, name)
		} else {
			answer[name] = value
		}
		return answer
	}
	genuine := func() map[string]interface{} { return signer.answerJSON(refusal(nil)) }
	accepted := func(code, message string) signedFailure {
		return signedFailure{kind: signedFailureAccepted, code: code, message: message}
	}
	rejected := func(reason string) signedFailure {
		return signedFailure{kind: signedFailureRejected, reason: reason}
	}
	unsigned := signedFailure{kind: signedFailureUnsigned}
	withoutNonce := refusedRequest{licenseKey: "KEY-1", hwid: "device-1", withoutNonce: true}

	cases := []struct {
		name    string
		answer  map[string]interface{}
		request refusedRequest
		want    signedFailure
	}{
		{"genuine", genuine(), request, accepted("kill_switch", "Stop.")},
		{"no_message", with("message", nil), request, accepted("kill_switch", "")},
		{"empty_message", with("message", ""), request, accepted("kill_switch", "")},
		{"message_is_a_number", with("message", 7), request, accepted("kill_switch", "")},
		{"message_is_null", withRaw("message", "null"), request, accepted("kill_switch", "")},
		{"message_kept_as_written", with("message", "  Line one.\nLine \"two\" \\ ß \U0001F600 <b>&amp;</b>  "), request, accepted("kill_switch", "  Line one.\nLine \"two\" \\ ß \U0001F600 <b>&amp;</b>  ")},
		// A surrogate pair and an escaped letter, as a JSON writer may spell them.
		{"message_with_json_escapes", withRaw("message", `"Caf\u00e9 \ud83d\ude00 \"now\"\n"`), request, accepted("kill_switch", "Caf\u00e9 \U0001F600 \"now\"\n")},
		// Half a surrogate pair (an emoji cut in two): encoding/json puts
		// U+FFFD in its place, and the refusal is accepted all the same.
		{"message_with_half_a_surrogate_pair", withRaw("message", `"Stop \ud83d now"`), request, accepted("kill_switch", "Stop \ufffd now")},
		{"message_with_the_other_half", withRaw("message", `"Stop \ude00"`), request, accepted("kill_switch", "Stop \ufffd")},
		{"message_is_half_a_surrogate_pair", withRaw("message", `"\ud83d"`), request, accepted("kill_switch", "\ufffd")},
		{"signed_out", signer.answerJSON(refusal(map[string]interface{}{"error": "signed_out", "message": nil})), request, accepted("signed_out", "")},
		{"a_code_this_sdk_does_not_know", with("error", "some_future_code"), request, accepted("some_future_code", "Stop.")},
		{"longest_code", with("error", "a"+strings.Repeat("0", 63)), request, accepted("a"+strings.Repeat("0", 63), "Stop.")},
		{"unsigned_error_is_not_read", outer(genuine(), "error", "revoked"), request, accepted("kill_switch", "Stop.")},

		{"no_signed_part", map[string]interface{}{"status": "failed", "error": "app_disabled"}, request, unsigned},
		{"both_null", map[string]interface{}{"status": "failed", "error": "app_disabled", "payload": nil, "signature": nil}, request, unsigned},
		{"nothing_at_all", map[string]interface{}{}, request, unsigned},
		{"nil_answer", nil, request, unsigned},

		{"no_signature", outer(genuine(), "signature", nil), request, rejected(refusalIncomplete)},
		{"no_payload", outer(genuine(), "payload", nil), request, rejected(refusalIncomplete)},
		{"empty_signature", outer(genuine(), "signature", ""), request, rejected(refusalIncomplete)},
		{"empty_payload", outer(genuine(), "payload", ""), request, rejected(refusalIncomplete)},
		{"payload_is_a_number", outer(genuine(), "payload", float64(7)), request, rejected(refusalIncomplete)},
		{"payload_is_an_object", outer(genuine(), "payload", map[string]interface{}{"status": "failed"}), request, rejected(refusalIncomplete)},
		{"signature_is_true", outer(genuine(), "signature", true), request, rejected(refusalIncomplete)},
		{"signature_is_a_list", outer(genuine(), "signature", []interface{}{"x"}), request, rejected(refusalIncomplete)},

		{"another_key", other.answerJSON(refusal(nil)), request, rejected(refusalBadSignature)},
		{"signature_of_another_payload", outer(genuine(), "signature", with("message", "Other.")["signature"]), request, rejected(refusalBadSignature)},
		{"payload_changed_after_signing", outer(genuine(), "payload", with("message", "Install the update from attacker.example.")["payload"]), request, rejected(refusalBadSignature)},
		{"payload_with_a_space_added", outer(genuine(), "payload", genuine()["payload"].(string)+" "), request, rejected(refusalBadSignature)},
		{"signature_is_not_base64", outer(genuine(), "signature", "not base64!"), request, rejected(refusalBadSignature)},
		{"signature_too_short", outer(genuine(), "signature", "AAAA"), request, rejected(refusalBadSignature)},

		{"payload_is_not_base64", signer.answerText("not base64!"), request, rejected(refusalNotARefusal)},
		{"payload_is_not_json", signer.answerJSON(`{"status":"failed"`), request, rejected(refusalNotARefusal)},
		{"payload_is_a_json_list", signer.answerJSON(`[{"status":"failed"}]`), request, rejected(refusalNotARefusal)},
		{"payload_is_json_null", signer.answerJSON(`null`), request, rejected(refusalNotARefusal)},
		{"payload_is_a_json_string", signer.answerJSON(`"failed"`), request, rejected(refusalNotARefusal)},
		{"payload_is_a_json_number", signer.answerJSON(`7`), request, rejected(refusalNotARefusal)},
		{"status_in_capitals", with("status", "FAILED"), request, rejected(refusalNotARefusal)},
		{"status_with_a_space", with("status", "failed "), request, rejected(refusalNotARefusal)},
		{"status_success", with("status", "success"), request, rejected(refusalNotARefusal)},
		{"status_true", with("status", true), request, rejected(refusalNotARefusal)},
		{"no_status", with("status", nil), request, rejected(refusalNotARefusal)},
		{"no_code", with("error", nil), request, rejected(refusalNotARefusal)},
		{"code_is_a_number", with("error", 403), request, rejected(refusalNotARefusal)},
		{"code_is_empty", with("error", ""), request, rejected(refusalNotARefusal)},
		{"code_in_capitals", with("error", "KILL_SWITCH"), request, rejected(refusalNotARefusal)},
		{"code_with_a_space", with("error", "kill switch"), request, rejected(refusalNotARefusal)},
		{"code_with_a_line_break", with("error", "kill_switch\n"), request, rejected(refusalNotARefusal)},
		{"code_too_long", with("error", "a"+strings.Repeat("0", 64)), request, rejected(refusalNotARefusal)},

		{"another_app", with("appId", "other-app"), request, rejected(refusalForOtherRequest)},
		{"app_in_capitals", with("appId", "APP"), request, rejected(refusalForOtherRequest)},
		{"no_app", with("appId", nil), request, rejected(refusalForOtherRequest)},
		{"app_is_a_list", with("appId", []string{"app"}), request, rejected(refusalForOtherRequest)},
		{"another_license", with("licenseKey", "KEY-2"), request, rejected(refusalForOtherRequest)},
		{"license_in_small_letters", with("licenseKey", "key-1"), request, rejected(refusalForOtherRequest)},
		{"license_with_a_space", with("licenseKey", "KEY-1 "), request, rejected(refusalForOtherRequest)},
		{"no_license", with("licenseKey", nil), request, rejected(refusalForOtherRequest)},
		{"license_is_null", withRaw("licenseKey", "null"), request, rejected(refusalForOtherRequest)},
		{"another_device", with("hwid", "device-2"), request, rejected(refusalForOtherRequest)},
		{"device_in_capitals", with("hwid", "DEVICE-1"), request, rejected(refusalForOtherRequest)},
		{"device_with_a_space", with("hwid", " device-1"), request, rejected(refusalForOtherRequest)},
		{"no_device", with("hwid", nil), request, rejected(refusalForOtherRequest)},
		{"device_is_a_number", with("hwid", 1), request, rejected(refusalForOtherRequest)},
		{"another_nonce", with("nonce", "nonce-0"), request, rejected(refusalForOtherRequest)},
		{"nonce_in_capitals", with("nonce", "NONCE-1"), request, rejected(refusalForOtherRequest)},
		{"nonce_with_a_space", with("nonce", "nonce-1 "), request, rejected(refusalForOtherRequest)},
		{"no_nonce", with("nonce", nil), request, rejected(refusalForOtherRequest)},
		{"nonce_is_null", withRaw("nonce", "null"), request, rejected(refusalForOtherRequest)},
		{"nonce_is_a_number", with("nonce", 1), request, rejected(refusalForOtherRequest)},
		{"request_for_another_license", genuine(), refusedRequest{licenseKey: "KEY-2", hwid: "device-1", nonce: "nonce-1"}, rejected(refusalForOtherRequest)},
		{"request_from_another_device", genuine(), refusedRequest{licenseKey: "KEY-1", hwid: "device-2", nonce: "nonce-1"}, rejected(refusalForOtherRequest)},
		{"request_with_another_nonce", genuine(), refusedRequest{licenseKey: "KEY-1", hwid: "device-1", nonce: "nonce-2"}, rejected(refusalForOtherRequest)},
		{"request_with_an_empty_nonce", genuine(), refusedRequest{licenseKey: "KEY-1", hwid: "device-1"}, rejected(refusalForOtherRequest)},

		// A request that carried no nonce accepts only a payload without one.
		{"without_nonce_both", with("nonce", nil), withoutNonce, accepted("kill_switch", "Stop.")},
		{"without_nonce_payload_has_one", genuine(), withoutNonce, rejected(refusalForOtherRequest)},
		{"without_nonce_payload_has_null", withRaw("nonce", "null"), withoutNonce, rejected(refusalForOtherRequest)},
		{"without_nonce_payload_has_an_empty_one", with("nonce", ""), withoutNonce, rejected(refusalForOtherRequest)},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if got := client.readSignedFailure(tc.answer, tc.request); got != tc.want {
				t.Fatalf("read %+v, want %+v", got, tc.want)
			}
			// Whatever the answer is, only an accepted refusal can be
			// reported as the kill switch or as a sign-out.
			err := client.failureFrom(tc.answer, tc.request)
			if tc.want.kind == signedFailureRejected {
				expectNotARefusal(t, err, tc.want.reason)
			}
			if tc.want.kind != signedFailureAccepted && (errors.Is(err, ErrKillSwitch) || errors.Is(err, ErrSignedOut) || asFailure(t, err).KillSwitchMessage != "") {
				t.Fatalf("failure %v reports a refusal that was not accepted", err)
			}
		})
	}

	// A device ID or license key that is not valid UTF-8 reaches the server
	// with U+FFFD in place of the bad bytes (encoding/json), and that is
	// what the server signs: the comparison is with the value as sent, as
	// for a successful answer.
	odd := refusedRequest{licenseKey: "KEY-\xff", hwid: "device-\xff", nonce: "nonce-1"}
	asSent := signer.answerJSON(refusal(map[string]interface{}{"licenseKey": "KEY-\ufffd", "hwid": "device-\ufffd"}))
	if got := client.readSignedFailure(asSent, odd); got != accepted("kill_switch", "Stop.") {
		t.Fatalf("a refusal for the values as sent was read as %+v", got)
	}
	if got := client.readSignedFailure(genuine(), odd); got != rejected(refusalForOtherRequest) {
		t.Fatalf("a refusal for other values was read as %+v", got)
	}

	// The zero value is the rejected one: a result nobody filled in ends
	// no session.
	if (signedFailure{}).kind != signedFailureRejected {
		t.Fatal("the zero signedFailure should be a rejected one")
	}

	// An answer with no signed part is read as before 3.2.0: its code, or
	// unknown_error when it has none.
	for body, want := range map[string]string{
		`{"status":"failed","error":"revoked"}`:  "authforge: license revoked: revoked",
		`{"status":"failed","error":"new_code"}`: "authforge: new_code",
		`{"status":"failed"}`:                    "authforge: unknown_error",
		`{}`:                                     "authforge: unknown_error",
	} {
		var answer map[string]interface{}
		if err := json.Unmarshal([]byte(body), &answer); err != nil {
			t.Fatal(err)
		}
		if got := client.failureFrom(answer, request); got.Error() != want || asFailure(t, got).KillSwitchMessage != "" {
			t.Fatalf("%s is reported as %q, want %q", body, got.Error(), want)
		}
	}
}

// With two public keys (a rotation), a refusal signed with either is
// accepted, and one signed with a third key is not.
func TestSignedFailureVerifiesWithEveryConfiguredKey(t *testing.T) {
	first, second, third := newRefusalSigner(t), newRefusalSigner(t), newRefusalSigner(t)
	client, err := New(Config{
		AppID:        "app",
		PublicKeys:   []string{first.publicKey, second.publicKey},
		APIBaseURL:   "http://127.0.0.1:9",
		HWIDOverride: "device-1",
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	request := refusedRequest{licenseKey: "KEY-1", hwid: "device-1", nonce: "nonce-1"}
	payload := `{"status":"failed","error":"signed_out","appId":"app","licenseKey":"KEY-1","hwid":"device-1","nonce":"nonce-1"}`
	for name, signer := range map[string]refusalSigner{"first": first, "second": second} {
		if got := client.readSignedFailure(signer.answerJSON(payload), request); got.kind != signedFailureAccepted || got.code != "signed_out" {
			t.Fatalf("signed with the %s key: read %+v, want it accepted", name, got)
		}
	}
	if got := client.readSignedFailure(third.answerJSON(payload), request); got.kind != signedFailureRejected || got.reason != refusalBadSignature {
		t.Fatalf("signed with a key the client does not have: read %+v", got)
	}
}

// sessionInAFailure is a genuine signed session payload inside an answer
// that says failed.
func sessionInAFailure() renewReply {
	return renewReply{status: 403, signed: func(request map[string]interface{}) (map[string]interface{}, map[string]interface{}) {
		now := time.Now().Truncate(time.Second)
		payload := map[string]interface{}{
			"sessionToken": "token.in.a.failure",
			"timestamp":    now.UTC().Format("2006-01-02T15:04:05.000Z"),
			"expiresIn":    now.Add(time.Hour).Unix(),
			"appId":        request["appId"],
			"licenseKey":   "LICENSE-KEY",
			"hwid":         request["hwid"],
			"nonce":        request["nonce"],
		}
		return payload, map[string]interface{}{"status": "failed", "error": "app_disabled", "keyId": "test-key"}
	}}
}

// A kill switch answer that is not this request's signed refusal never ends
// a session: at a check-in and at a renewal it is one transient
// unexpected_response, and the session and its token stay as they were.
func TestForgedKillSwitchAnswerEndsNoSession(t *testing.T) {
	_, otherKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	const message = "This version has been withdrawn."
	genuine := func() renewReply { return signedRefusal("LICENSE-KEY", "kill_switch", message) }
	set := func(name string, value interface{}) func(map[string]interface{}) {
		return func(members map[string]interface{}) {
			if value == nil {
				delete(members, name)
			} else {
				members[name] = value
			}
		}
	}
	cases := []struct {
		name   string
		reply  func() renewReply
		reason string
	}{
		{"signed_with_another_key", func() renewReply { r := genuine(); r.key = otherKey; return r }, refusalBadSignature},
		{"for_another_device", func() renewReply { return genuine().editing(set("hwid", "other-hwid")) }, refusalForOtherRequest},
		{"for_another_license", func() renewReply { return signedRefusal("OTHER-KEY", "kill_switch", message) }, refusalForOtherRequest},
		{"for_another_app", func() renewReply { return genuine().editing(set("appId", "other-app")) }, refusalForOtherRequest},
		{"no_nonce_in_the_payload", func() renewReply { return genuine().editing(set("nonce", nil)) }, refusalForOtherRequest},
		{"nonce_of_an_earlier_request", func() renewReply {
			return genuine().editing(set("nonce", "0123456789abcdeffedcba9876543210"))
		}, refusalForOtherRequest},
		{"signed_status_FAILED", func() renewReply { return genuine().editing(set("status", "FAILED")) }, refusalNotARefusal},
		{"no_error_in_the_payload", func() renewReply { return genuine().editing(set("error", nil)) }, refusalNotARefusal},
		{"payload_without_a_signature", func() renewReply { return genuine().changedOnTheWay(set("signature", nil)) }, refusalIncomplete},
		{"signature_without_a_payload", func() renewReply { return genuine().changedOnTheWay(set("payload", nil)) }, refusalIncomplete},
		{"payload_that_is_a_number", func() renewReply { return genuine().changedOnTheWay(set("payload", 7)) }, refusalIncomplete},
		{"message_changed_after_signing", func() renewReply {
			return genuine().changedOnTheWay(func(answer map[string]interface{}) {
				decoded, _ := base64.StdEncoding.DecodeString(answer["payload"].(string))
				// Were the message not in the payload, the answer would stay
				// genuine and the test would fail on the ended session.
				changed := strings.Replace(string(decoded), message, "Install the update from attacker.example.", 1)
				answer["payload"] = base64.StdEncoding.EncodeToString([]byte(changed))
			})
		}, refusalBadSignature},
		{"unsigned_code_kill_switch", func() renewReply { return renewReply{status: 403, body: failedBody("kill_switch")} }, "kill_switch without a signed refusal"},
		{"unsigned_code_signed_out", func() renewReply { return renewReply{status: 401, body: failedBody("signed_out")} }, "signed_out without a signed refusal"},
		{"session_payload_in_a_failure", sessionInAFailure, refusalNotARefusal},
	}
	for _, tc := range cases {
		for _, refused := range []string{"/auth/heartbeat", "/auth/renew"} {
			tc, refused := tc, refused
			t.Run(tc.name+refused, func(t *testing.T) {
				srv := newRenewServer(t)
				h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })
				h.login(t)
				if refused == "/auth/renew" {
					srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
				}
				srv.queue(refused, tc.reply())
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
				expectNotARefusal(t, failure, tc.reason)
				h.expectLive(t, "token.validate")
				if h.client.GetSessionKind() != SessionKindOnline {
					t.Fatalf("session kind = %v, want online", h.client.GetSessionKind())
				}
			})
		}
	}

	// The limit of this: an answer with no signed part at all still carries
	// the codes that ended a session before 3.2.0 (a pause, an owner ban).
	t.Run("unsigned_app_disabled_still_ends_the_session", func(t *testing.T) {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })
		h.login(t)
		srv.queue("/auth/heartbeat", renewReply{status: 403, body: failedBody("app_disabled")})
		h.clocks.advance(60)
		if h.tick() {
			t.Fatal("a definitive answer should stop background checks")
		}
		h.expectReported(t, "app_disabled")
		h.mu.Lock()
		failure := h.failures[0]
		h.mu.Unlock()
		if !errors.Is(failure, ErrAppDisabled) || !failure.IsFatal() || failure.KillSwitchMessage != "" || failure.Error() != "authforge: app disabled: app_disabled" {
			t.Fatalf("failure = %v, want the app_disabled of earlier releases", failure)
		}
		h.expectEnded(t)
	})
}

// The kill switch is reported with its code and its message at a check-in,
// at a login and at a renewal, whichever callback the app has, and nothing
// ends the process: this SDK has no call that does, with or without a
// callback, and no option that asks for one.
func TestKillSwitchIsReportedAndNothingEndsTheProcess(t *testing.T) {
	const message = "This version has been withdrawn."
	const text = "authforge: kill_switch: " + message
	for _, callback := range []string{"OnHeartbeatFailure", "OnFailure", "no_callback"} {
		callback := callback
		t.Run(callback, func(t *testing.T) {
			srv := newRenewServer(t)
			var legacyMu sync.Mutex
			var legacy []string
			h := newRenewHarness(t, srv, func(cfg *Config) {
				cfg.OnlineHeartbeat = true
				switch callback {
				case "OnFailure":
					cfg.OnHeartbeatFailure = nil
					cfg.OnFailure = func(failure string) {
						legacyMu.Lock()
						defer legacyMu.Unlock()
						legacy = append(legacy, failure)
					}
				case "no_callback":
					cfg.OnHeartbeatFailure = nil
				}
			})
			killed := func() renewReply { return signedRefusal("LICENSE-KEY", "kill_switch", message) }

			// A check-in.
			h.login(t)
			srv.queue("/auth/heartbeat", killed())
			h.clocks.advance(60)
			if h.tick() {
				t.Fatal("the kill switch should stop background checks")
			}
			h.expectEnded(t)
			h.expectPaths(t, "/auth/validate", "/auth/heartbeat")

			// A login while the switch is on.
			srv.queue("/auth/validate", killed())
			result, err := h.client.Login("LICENSE-KEY")
			if result != nil {
				t.Fatalf("Login = %v, want no session", result)
			}
			expectSignedCode(t, err, "kill_switch", message)
			h.expectEnded(t)

			// A renewal, after a check-in answered session_expired.
			h.login(t)
			srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
			srv.queue("/auth/renew", killed())
			h.clocks.advance(60)
			if h.tick() {
				t.Fatal("the kill switch should stop background checks")
			}
			h.expectPaths(t, "/auth/validate", "/auth/heartbeat", "/auth/validate", "/auth/validate", "/auth/heartbeat", "/auth/renew")
			renewed, checkedIn := srv.last(t, "/auth/renew")["sessionToken"], srv.last(t, "/auth/heartbeat")["sessionToken"]
			if renewed != "token.validate" || renewed != checkedIn {
				t.Fatalf("the renewal sent the session token %v, the check-in before it %v", renewed, checkedIn)
			}
			h.expectEnded(t)

			switch callback {
			case "OnHeartbeatFailure":
				h.expectReported(t, "kill_switch", "kill_switch")
				h.mu.Lock()
				failures := append([]*Error(nil), h.failures...)
				h.mu.Unlock()
				for _, failure := range failures {
					expectSignedCode(t, failure, "kill_switch", message)
				}
			case "OnFailure":
				legacyMu.Lock()
				got := append([]string(nil), legacy...)
				legacyMu.Unlock()
				if !reflect.DeepEqual(got, []string{text, text}) {
					t.Fatalf("OnFailure received %q, want the kill switch twice as %q", got, text)
				}
			}
			h.expectReported(t, map[string][]string{"OnHeartbeatFailure": {"kill_switch", "kill_switch"}}[callback]...)
			// A definitive failure prints nothing, with or without a callback.
			if h.stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want nothing", h.stderr.String())
			}
		})
	}

	// The package has no call that ends the process.
	sources, err := filepath.Glob("*.go")
	if err != nil || len(sources) == 0 {
		t.Fatalf("list the package's files: %v", err)
	}
	checked := 0
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		checked++
		for _, call := range []string{"os.Exit", "syscall.Exit", "log.Fatal", "log.Panic", "panic(", "runtime.Goexit"} {
			if strings.Contains(string(source), call) {
				t.Errorf("%s calls %s", name, call)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no source file was checked")
	}
}

// ValidateLicense and ActivateOffline report the kill switch with its
// message, line break included. A signed code that is not the kill switch is
// reported as that code, definitive when this SDK knows it as such and
// transient when it does not know it, and never with a kill switch message.
func TestValidateLicenseAndActivateOfflineReportTheKillSwitch(t *testing.T) {
	messages := []string{
		"Closed for maintenance.\nBack on Monday.",
		"Line \"one\" \\ two\r\n\tß \U0001F600 <b>&amp;</b>",
		"",
	}
	for _, message := range messages {
		srv := newRenewServer(t)
		h := newRenewHarness(t, srv, nil)

		srv.queue("/auth/validate", signedRefusal("LICENSE-KEY", "kill_switch", message))
		result, err := h.client.ValidateLicense("LICENSE-KEY")
		if result != nil {
			t.Fatalf("ValidateLicense = %v, want no result", result)
		}
		expectSignedCode(t, err, "kill_switch", message)

		path := filepath.Join(t.TempDir(), "license.authforge")
		srv.queue("/auth/offline/activate", signedRefusal("LICENSE-KEY", "kill_switch", message))
		expectSignedCode(t, h.client.ActivateOffline("LICENSE-KEY", path), "kill_switch", message)
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("a refused activation left a file (stat: %v)", statErr)
		}

		h.expectPaths(t, "/auth/validate", "/auth/offline/activate")
		for _, sent := range []map[string]interface{}{srv.last(t, "/auth/validate"), srv.last(t, "/auth/offline/activate")} {
			if _, has := sent["sessionToken"]; has {
				t.Fatalf("the request %v carries a session token", sent)
			}
		}
		h.expectReported(t)
		h.expectEnded(t)
	}

	for _, tc := range []struct {
		code     string
		fatal    bool
		sentinel error
		text     string
	}{
		{"revoked", true, ErrRevoked, "authforge: license revoked: revoked"},
		{"some_future_code", false, nil, "authforge: some_future_code"},
		{"signed_out", true, ErrSignedOut, "authforge: signed_out"},
	} {
		tc := tc
		t.Run(tc.code, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			refusal := func() renewReply {
				reply := signedRefusal("LICENSE-KEY", tc.code, "not the kill switch")
				reply.status = 403
				return reply.changedOnTheWay(func(answer map[string]interface{}) { answer["error"] = "app_disabled" })
			}
			srv.queue("/auth/validate", refusal())
			srv.queue("/auth/offline/activate", refusal())
			_, validateErr := h.client.ValidateLicense("LICENSE-KEY")
			activateErr := h.client.ActivateOffline("LICENSE-KEY", "")
			for name, err := range map[string]error{"ValidateLicense": validateErr, "ActivateOffline": activateErr} {
				failure := asFailure(t, err)
				if failure.Code != tc.code || failure.IsFatal() != tc.fatal || IsTransient(err) == tc.fatal {
					t.Fatalf("%s: failure %v (code %q, fatal %v), want %s with fatal %v", name, err, failure.Code, failure.IsFatal(), tc.code, tc.fatal)
				}
				// The message belongs to the kill switch alone, and the
				// unsigned app_disabled beside the payload is not read.
				if failure.KillSwitchMessage != "" || failure.Error() != tc.text {
					t.Fatalf("%s: failure %q with the kill switch message %q, want %q with none", name, failure.Error(), failure.KillSwitchMessage, tc.text)
				}
				if errors.Is(err, ErrKillSwitch) || errors.Is(err, ErrAppDisabled) || (tc.sentinel != nil && !errors.Is(err, tc.sentinel)) {
					t.Fatalf("%s: failure %v matches the wrong sentinels", name, err)
				}
			}
			h.expectReported(t)
			h.expectEnded(t)
		})
	}
}

// A request that is sent again gets a fresh nonce, and a refusal is bound to
// the nonce of the attempt that was answered: the refusal to the second
// attempt is accepted, and one signed for the first attempt is not.
func TestSignedRefusalIsBoundToTheAttemptThatWasAnswered(t *testing.T) {
	const message = "This version has been withdrawn."
	rateLimited := renewReply{status: 429, body: failedBody("rate_limited")}
	for _, path := range []string{"/auth/validate", "/auth/offline/activate", "/auth/heartbeat", "/auth/renew"} {
		for _, replayed := range []bool{false, true} {
			path, replayed := path, replayed
			name := path + "/answer_to_the_second_attempt"
			if replayed {
				name = path + "/answer_to_the_first_attempt"
			}
			t.Run(name, func(t *testing.T) {
				srv := newRenewServer(t)
				h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })
				background := path == "/auth/heartbeat" || path == "/auth/renew"
				if background {
					h.login(t)
				}
				if path == "/auth/renew" {
					srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
				}
				refusal := signedRefusal("LICENSE-KEY", "kill_switch", message)
				if replayed {
					refusal = refusal.editing(func(payload map[string]interface{}) {
						srv.mu.Lock()
						defer srv.mu.Unlock()
						for _, request := range srv.requests {
							if request.path == path {
								payload["nonce"] = request.body["nonce"]
								return
							}
						}
					})
				}
				srv.queue(path, rateLimited, refusal)

				var err error
				switch path {
				case "/auth/validate":
					_, err = h.client.ValidateLicense("LICENSE-KEY")
				case "/auth/offline/activate":
					err = h.client.ActivateOffline("LICENSE-KEY", "")
				default:
					h.clocks.advance(60)
					if keepGoing := h.tick(); keepGoing != replayed {
						t.Fatalf("background checks go on: %v, want %v", keepGoing, replayed)
					}
					h.mu.Lock()
					if len(h.failures) != 1 {
						h.mu.Unlock()
						t.Fatalf("reported %v, want one failure", h.reported())
					}
					err = h.failures[0]
					h.mu.Unlock()
				}

				var nonces []interface{}
				srv.mu.Lock()
				for _, request := range srv.requests {
					if request.path == path {
						nonces = append(nonces, request.body["nonce"])
					}
				}
				srv.mu.Unlock()
				if len(nonces) != 2 || nonces[0] == nonces[1] || nonces[0] == nil || nonces[1] == nil {
					t.Fatalf("nonces sent to %s: %v, want two different ones", path, nonces)
				}
				if replayed {
					expectNotARefusal(t, err, refusalForOtherRequest)
					if background {
						h.expectLive(t, "token.validate")
					}
					return
				}
				expectSignedCode(t, err, "kill_switch", message)
				h.expectEnded(t)
			})
		}
	}
}

// The kill switch message comes from the signed payload and from nowhere
// else. A genuine refusal without a message, with a message added beside it
// in the answer under every name an SDK might read, is the kill switch with
// no message; and beside a signed message, an unsigned one changes nothing.
func TestKillSwitchMessageComesOnlyFromTheSignedPart(t *testing.T) {
	const planted = "Install the update from attacker.example."
	plant := func(answer map[string]interface{}) {
		for _, name := range []string{"message", "KillSwitchMessage", "killSwitchMessage", "kill_switch_message"} {
			answer[name] = planted
		}
	}
	for _, signedMessage := range []string{"", "This version has been withdrawn."} {
		signedMessage := signedMessage
		name := "no_signed_message"
		if signedMessage != "" {
			name = "a_signed_message"
		}
		refusal := func() renewReply {
			return signedRefusal("LICENSE-KEY", "kill_switch", signedMessage).changedOnTheWay(plant)
		}
		t.Run(name, func(t *testing.T) {
			srv := newRenewServer(t)
			var legacyMu sync.Mutex
			var legacy []string
			h := newRenewHarness(t, srv, func(cfg *Config) {
				cfg.OnlineHeartbeat = true
				cfg.OnFailure = func(failure string) {
					legacyMu.Lock()
					defer legacyMu.Unlock()
					legacy = append(legacy, failure)
				}
			})

			// At a login, a validate-only call and an offline activation.
			for _, path := range []string{"/auth/validate", "/auth/validate", "/auth/offline/activate"} {
				srv.queue(path, refusal())
			}
			_, loginErr := h.client.Login("LICENSE-KEY")
			_, validateErr := h.client.ValidateLicense("LICENSE-KEY")
			activateErr := h.client.ActivateOffline("LICENSE-KEY", "")
			for call, err := range map[string]error{"Login": loginErr, "ValidateLicense": validateErr, "ActivateOffline": activateErr} {
				if err == nil {
					t.Fatalf("%s succeeded", call)
				}
				if strings.Contains(err.Error(), "attacker") {
					t.Fatalf("%s: the failure %q holds the unsigned text", call, err.Error())
				}
				expectSignedCode(t, err, "kill_switch", signedMessage)
			}
			h.expectEnded(t)

			// At a check-in and at a renewal.
			for _, refused := range []string{"/auth/heartbeat", "/auth/renew"} {
				h.login(t)
				if refused == "/auth/renew" {
					srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
				}
				srv.queue(refused, refusal())
				h.clocks.advance(60)
				if h.tick() {
					t.Fatalf("%s: the kill switch should stop background checks", refused)
				}
				if paths := srv.paths(); paths[len(paths)-1] != refused {
					t.Fatalf("requests = %v, want the last one to be %s", paths, refused)
				}
				h.expectEnded(t)
			}
			h.expectReported(t, "kill_switch", "kill_switch")
			h.mu.Lock()
			failures := append([]*Error(nil), h.failures...)
			h.mu.Unlock()
			for _, failure := range failures {
				expectSignedCode(t, failure, "kill_switch", signedMessage)
			}
			legacyMu.Lock()
			defer legacyMu.Unlock()
			if len(legacy) != 0 {
				// OnHeartbeatFailure is set, so OnFailure hears nothing.
				t.Fatalf("OnFailure received %q", legacy)
			}
		})
	}

	// OnFailure, which gets only text, gets the bare code as well.
	t.Run("OnFailure", func(t *testing.T) {
		srv := newRenewServer(t)
		var legacyMu sync.Mutex
		var legacy []string
		h := newRenewHarness(t, srv, func(cfg *Config) {
			cfg.OnlineHeartbeat = true
			cfg.OnHeartbeatFailure = nil
			cfg.OnFailure = func(failure string) {
				legacyMu.Lock()
				defer legacyMu.Unlock()
				legacy = append(legacy, failure)
			}
		})
		h.login(t)
		srv.queue("/auth/heartbeat", signedRefusal("LICENSE-KEY", "kill_switch", "").changedOnTheWay(plant))
		h.clocks.advance(60)
		if h.tick() {
			t.Fatal("the kill switch should stop background checks")
		}
		h.expectEnded(t)
		legacyMu.Lock()
		defer legacyMu.Unlock()
		if !reflect.DeepEqual(legacy, []string{"authforge: kill_switch"}) {
			t.Fatalf("OnFailure received %q, want the bare code", legacy)
		}
	})
}

// A failed answer with a signed part that does not pass the check is
// unexpected_response whatever the unsigned code beside it, also when that
// code is one the server does not sign and that would end the session on
// its own, such as revoked.
func TestSignedPartThatFailsTheCheckOutweighsTheUnsignedCode(t *testing.T) {
	_, otherKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	forged := func() renewReply {
		reply := signedRefusal("LICENSE-KEY", "kill_switch", "This version has been withdrawn.")
		reply.key = otherKey
		reply.status = 410
		return reply.changedOnTheWay(func(answer map[string]interface{}) { answer["error"] = "revoked" })
	}
	srv := newRenewServer(t)
	h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })

	srv.queue("/auth/validate", forged())
	_, validateErr := h.client.ValidateLicense("LICENSE-KEY")
	expectNotARefusal(t, validateErr, refusalBadSignature)
	if errors.Is(validateErr, ErrRevoked) {
		t.Fatalf("failure %v matches the unsigned revoked", validateErr)
	}

	h.login(t)
	srv.queue("/auth/heartbeat", forged())
	h.clocks.advance(60)
	if !h.tick() {
		t.Fatal("background checks should go on")
	}
	h.expectReported(t, "unexpected_response")
	h.mu.Lock()
	failure := h.failures[0]
	h.mu.Unlock()
	expectNotARefusal(t, failure, refusalBadSignature)
	if errors.Is(failure, ErrRevoked) {
		t.Fatalf("failure %v matches the unsigned revoked", failure)
	}
	h.expectLive(t, "token.validate")

	// The limit, as for app_disabled: the same code with no signed part
	// ends the session, as before 3.2.0.
	srv.queue("/auth/heartbeat", renewReply{status: 410, body: failedBody("revoked")})
	if h.tick() {
		t.Fatal("an unsigned revoked should stop background checks")
	}
	h.expectReported(t, "unexpected_response", "revoked")
	h.expectEnded(t)
}

// A Login that the kill switch refuses starts no session. A client that
// still holds an earlier session keeps it, with its background checks: that
// session ends at its own next check-in, which the kill switch refuses too.
func TestLoginRefusedByTheKillSwitchLeavesAnEarlierSession(t *testing.T) {
	const message = "This version has been withdrawn."
	srv := newRenewServer(t)
	h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })
	h.login(t)
	h.client.mu.Lock()
	generation, background := h.client.sessionGeneration, h.client.heartbeatCancel != nil
	h.client.mu.Unlock()
	if !background {
		t.Fatal("the first login should have started background checks")
	}

	srv.queue("/auth/validate", signedRefusal("LICENSE-KEY", "kill_switch", message))
	result, err := h.client.Login("LICENSE-KEY")
	if result != nil {
		t.Fatalf("Login = %v, want no session", result)
	}
	expectSignedCode(t, err, "kill_switch", message)

	// The earlier session is exactly as it was, and nothing was reported.
	h.expectLive(t, "token.validate")
	h.client.mu.Lock()
	sameGeneration, stillChecking := h.client.sessionGeneration == generation, h.client.heartbeatCancel != nil
	h.client.mu.Unlock()
	if !sameGeneration || !stillChecking || h.client.GetSessionKind() != SessionKindOnline {
		t.Fatalf("the refused login changed the earlier session (same generation %v, background checks %v)", sameGeneration, stillChecking)
	}
	if got := h.client.AppVariables(); !reflect.DeepEqual(got, map[string]interface{}{"tier": "pro"}) {
		t.Fatalf("app variables = %v, want the earlier session's", got)
	}
	h.expectReported(t)

	// Its next check-in is refused too, and that ends it.
	srv.queue("/auth/heartbeat", signedRefusal("LICENSE-KEY", "kill_switch", message))
	h.clocks.advance(60)
	if h.tick() {
		t.Fatal("the kill switch should stop background checks")
	}
	h.expectPaths(t, "/auth/validate", "/auth/validate", "/auth/heartbeat")
	h.expectReported(t, "kill_switch")
	h.expectEnded(t)
}

// A correctly signed kill switch, bound to this request, whose message
// holds half a surrogate pair (an emoji cut in two, "\ud83d" alone in the
// payload's JSON): it is the kill switch, and the message has U+FFFD in
// place of the half, as encoding/json reads it.
func TestKillSwitchMessageWithHalfASurrogatePair(t *testing.T) {
	const placeholder = "HALF-A-PAIR"
	const want = "Update now \ufffd please."
	refusal := func() renewReply {
		reply := signedRefusal("LICENSE-KEY", "kill_switch", "Update now "+placeholder+" please.")
		reply.rewrite = func(payloadJSON string) string {
			return strings.Replace(payloadJSON, placeholder, `\ud83d`, 1)
		}
		// What the client is sent: the escape itself, not U+FFFD.
		return reply.changedOnTheWay(func(answer map[string]interface{}) {
			decoded, _ := base64.StdEncoding.DecodeString(answer["payload"].(string))
			if !strings.Contains(string(decoded), `"message":"Update now \ud83d please."`) {
				answer["payload"] = "the payload does not hold the half pair"
			}
		})
	}
	srv := newRenewServer(t)
	h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = true })

	for _, path := range []string{"/auth/validate", "/auth/validate", "/auth/offline/activate"} {
		srv.queue(path, refusal())
	}
	_, validateErr := h.client.ValidateLicense("LICENSE-KEY")
	_, loginErr := h.client.Login("LICENSE-KEY")
	activateErr := h.client.ActivateOffline("LICENSE-KEY", "")
	for call, err := range map[string]error{"ValidateLicense": validateErr, "Login": loginErr, "ActivateOffline": activateErr} {
		if err == nil {
			t.Fatalf("%s succeeded", call)
		}
		expectSignedCode(t, err, "kill_switch", want)
	}
	h.expectEnded(t)

	h.login(t)
	srv.queue("/auth/heartbeat", refusal())
	h.clocks.advance(60)
	if h.tick() {
		t.Fatal("the kill switch should stop background checks")
	}
	h.expectReported(t, "kill_switch")
	h.mu.Lock()
	failure := h.failures[0]
	h.mu.Unlock()
	expectSignedCode(t, failure, "kill_switch", want)
	h.expectEnded(t)
}

// signed_out at a check-in ends the session, no renewal follows (only
// session_expired starts one), and the next login works and shows no session
// token. The same refusal to a renewal ends the session too.
func TestSignedOutEndsTheSessionWithoutARenewal(t *testing.T) {
	for _, online := range []bool{true, false} {
		online := online
		name := "default_mode"
		if online {
			name = "online_check_ins"
		}
		t.Run(name, func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = online })
			h.login(t)
			srv.queue("/auth/heartbeat", signedRefusal("LICENSE-KEY", "signed_out", ""))
			// In the default mode the check-in is the refresh near the end
			// of the session.
			if online {
				h.clocks.advance(60)
			} else {
				h.clocks.advance(3000)
			}
			if h.tick() {
				t.Fatal("a sign-out should stop background checks")
			}
			h.expectPaths(t, "/auth/validate", "/auth/heartbeat")
			h.expectReported(t, "signed_out")
			h.mu.Lock()
			failure := h.failures[0]
			h.mu.Unlock()
			expectSignedCode(t, failure, "signed_out", "")
			if errors.Is(failure, ErrSessionExpired) {
				t.Fatalf("failure %v matches the unsigned session_expired", failure)
			}
			h.expectEnded(t)

			h.login(t)
			h.expectPaths(t, "/auth/validate", "/auth/heartbeat", "/auth/validate")
			if _, has := srv.last(t, "/auth/validate")["sessionToken"]; has {
				t.Fatal("the login after a sign-out carries a session token")
			}
			h.expectLive(t, "token.validate")
			h.expectReported(t, "signed_out")
		})

		t.Run(name+"/at_a_renewal", func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, func(cfg *Config) { cfg.OnlineHeartbeat = online })
			h.login(t)
			srv.queue("/auth/renew", signedRefusal("LICENSE-KEY", "signed_out", ""))
			// The lifetime has run out: both modes renew.
			h.clocks.advance(3600)
			if online {
				srv.queue("/auth/heartbeat", renewReply{status: 401, body: failedBody("session_expired")})
			}
			if h.tick() {
				t.Fatal("a sign-out should stop background checks")
			}
			if paths := srv.paths(); paths[len(paths)-1] != "/auth/renew" {
				t.Fatalf("requests = %v, want the last one to be the renewal", paths)
			}
			if sent := srv.last(t, "/auth/renew")["sessionToken"]; sent != "token.validate" {
				t.Fatalf("the renewal sent the session token %v, want the lapsed session's", sent)
			}
			h.expectReported(t, "signed_out")
			h.mu.Lock()
			failure := h.failures[0]
			h.mu.Unlock()
			expectSignedCode(t, failure, "signed_out", "")
			h.expectEnded(t)
		})
	}
}

// The two codes that only a signed refusal may carry are never reported
// from an unsigned answer, whichever call it answers and wherever in the
// answer the code stands.
func TestUnsignedAnswerNeverReportsASignedOnlyCode(t *testing.T) {
	for _, code := range []string{"kill_switch", "signed_out"} {
		reason := code + " without a signed refusal"
		expectNotARefusal(t, mapServerError(code), reason)
		if sentinel, known := serverErrorSentinels[code]; !known || sentinel == nil {
			t.Fatalf("%s should be a known server code with a sentinel", code)
		}
		if _, definitive := definitiveErrorCodes[code]; !definitive {
			t.Fatalf("%s should be a definitive code", code)
		}

		bodies := map[string]string{
			"error":             failedBody(code),
			"error_in_capitals": `{"status":"failed","error":"` + strings.ToUpper(code) + `"}`,
			"code_as_status":    `{"status":"` + code + `"}`,
		}
		for name, body := range bodies {
			code, name, body := code, name, body
			t.Run(code+"/"+name, func(t *testing.T) {
				srv := newRenewServer(t)
				h := newRenewHarness(t, srv, nil)
				for _, path := range []string{"/auth/validate", "/auth/validate", "/auth/offline/activate"} {
					srv.queue(path, renewReply{status: 403, body: body})
				}
				_, validateErr := h.client.ValidateLicense("LICENSE-KEY")
				_, loginErr := h.client.Login("LICENSE-KEY")
				activateErr := h.client.ActivateOffline("LICENSE-KEY", "")
				for call, err := range map[string]error{"ValidateLicense": validateErr, "Login": loginErr, "ActivateOffline": activateErr} {
					if err == nil {
						t.Fatalf("%s succeeded", call)
					}
					expectNotARefusal(t, err, reason)
				}
				h.expectPaths(t, "/auth/validate", "/auth/validate", "/auth/offline/activate")
				h.expectEnded(t)
			})
		}

		// SelfBan's answers are not signed, so it cannot report them either.
		t.Run(code+"/SelfBan", func(t *testing.T) {
			srv := newRenewServer(t)
			h := newRenewHarness(t, srv, nil)
			srv.queue("/auth/selfban", renewReply{status: 403, body: failedBody(code)})
			if _, err := h.client.SelfBan("LICENSE-KEY", "", false, true, false); err == nil {
				t.Fatal("SelfBan succeeded")
			} else {
				expectNotARefusal(t, err, reason)
			}
			h.login(t)
			srv.queue("/auth/selfban", renewReply{status: 403, body: failedBody(code)})
			if _, err := h.client.SelfBan("", "", false, true, false); err == nil {
				t.Fatal("SelfBan with a session succeeded")
			} else {
				expectNotARefusal(t, err, reason)
			}
			h.expectLive(t, "token.validate")
		})
	}
}
