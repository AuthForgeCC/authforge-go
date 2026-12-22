package authforge

// Self-serve offline activation.
//
// One online call (POST /auth/offline/activate) turns a license key into a
// lifetime, HWID-bound `.authforge` file for this machine. The server checks
// the key like /auth/validate, binds a seat, charges the app owner 2 credits
// for a new machine (a machine that already had a file gets the identical
// bytes back for free) and returns the signed file. The SDK verifies the file
// locally before writing it, then authenticates exactly as LoginFromFile does.
//
// This is distinct from air-gapped offline files: it is an online call. It
// sends the App Secret when the client has one, and an app that requires its
// app secret refuses it without (app_secret_required). Air-gapped builds
// never need the secret.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const offlineActivatePath = "/auth/offline/activate"

// offlineActivation is the parsed success response of /auth/offline/activate.
type offlineActivation struct {
	license  *OfflineLicense
	file     string
	fileName string
	jti      string
	// replay is true when the server returned this machine's existing file
	// (HTTP 200, no credits charged).
	replay bool
}

// ActivateOffline exchanges licenseKey for a lifetime `.authforge` file bound
// to this machine's HWID (the same HWID Login sends), with one online call.
//
// The returned file is verified with the configured public key(s), app id and
// local HWID before anything is written. When path is non-empty the file is
// then written there byte-for-byte, atomically (temp file in the same
// directory + rename), creating parent directories. On success the client is
// authenticated exactly as after LoginFromFile: SessionKindOffline, variables
// and OfflineLicense() populated, no background checks.
//
// Sends Config.AppSecret when it is set; an app that requires its app secret
// refuses a call without it (app_secret_required). Re-activating a machine
// that already has a file is free; a new machine costs the app owner 2
// credits.
//
// Failures are *Error values (ErrorCode / errors.Is). Server refusals keep
// their code: offline_activation_disabled, offline_activation_requires_perpetual,
// offline_activation_requires_seats, offline_activation_limit_reached (tell the
// user to contact the vendor), hwid_mismatch (no free seat), invalid_key, ...
// While the app's kill switch is on the code is kill_switch (ErrKillSwitch),
// with the owner's text in Error.KillSwitchMessage.
// A file that fails local verification is offline_file_rejected with the
// verifier's reason in the message. On failure nothing is written, an existing
// file at path is left untouched, the client is not authenticated and
// OnFailure is not called.
func (c *Client) ActivateOffline(licenseKey, path string) error {
	if _, err := c.activateOffline(licenseKey, path); err != nil {
		return err
	}
	c.deliverMessages(false)
	return nil
}

func (c *Client) activateOffline(licenseKey, path string) (*offlineActivation, error) {
	trimmedLicense := strings.TrimSpace(licenseKey)
	if trimmedLicense == "" {
		return nil, fmt.Errorf("authforge: license key is required")
	}
	nonce, err := generateNonce()
	if err != nil {
		return nil, err
	}

	body := c.withAppSecret(map[string]interface{}{
		"appId":      c.appID,
		"licenseKey": trimmedLicense,
		"hwid":       c.deviceID(),
		"nonce":      nonce,
	})
	c.addAppVersion(body)
	c.addHwidReport(body)

	// Same retry policy as Login; failures are returned, never sent to
	// OnFailure, so a refused activation can't trigger an app's exit path.
	response, err := c.postJSON(offlineActivatePath, body, false)
	if err != nil {
		return nil, err
	}
	if !isSuccessStatus(response["status"]) {
		// A refusal the server signed (the kill switch) is read as for Login.
		return nil, c.failureFrom(response, refusedRequest{
			licenseKey: trimmedLicense,
			hwid:       c.deviceID(),
			nonce:      sentNonce(body, nonce),
		})
	}

	// The file is written byte-for-byte, so take the raw string (no trimming).
	file, _ := response["file"].(string)
	if strings.TrimSpace(file) == "" {
		return nil, newError("unexpected_response", fmt.Sprintf(
			"authforge: unexpected_response: success without a file (file=%s)",
			rawJSONField(response, "file"),
		))
	}

	// Never reuse the verifier's code as the error code: the server's own
	// hwid_mismatch means "no free seat", which is a different failure.
	lic, err := c.verifyLicenseFileText(file, c.wallTime())
	if err != nil {
		reason := OfflineErrorCode(err)
		if reason == "" {
			reason = "unknown"
		}
		return nil, &Error{
			Code:     "offline_file_rejected",
			message:  ErrOfflineFileRejected.Error() + ": " + reason,
			sentinel: ErrOfflineFileRejected,
			cause:    err,
		}
	}

	if path != "" {
		if err := writeFileAtomic(path, []byte(file)); err != nil {
			return nil, &Error{
				Code:    "file_write_failed",
				message: fmt.Sprintf("authforge: write offline license file: %v", err),
				cause:   err,
			}
		}
	}

	c.applyOfflineLicense(lic)

	replay, _ := response["replay"].(bool)
	return &offlineActivation{
		license:  lic,
		file:     file,
		fileName: valueAsString(response["fileName"]),
		jti:      valueAsString(response["jti"]),
		replay:   replay,
	}, nil
}

// writeFileAtomic writes data to a temp file next to path and renames it into
// place, so a crash or failure never leaves a partial file at path.
func writeFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		return err
	}
	return nil
}
