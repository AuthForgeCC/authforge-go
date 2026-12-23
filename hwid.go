package authforge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Where a client's HWID came from, as Client.HwidSource reports it.
const (
	// HwidSourceMachineID: derived from the OS machine id (HWID v2).
	HwidSourceMachineID = "machine-id"
	// HwidSourceLegacy: no OS machine id was readable, neither in New nor
	// at the first use of the HWID, so the HWID is derived from the pre-2.0
	// fingerprint (hostname, OS, CPU architecture and the first MAC
	// address). A warning on stderr at that first use says why.
	HwidSourceLegacy = "legacy"
	// HwidSourceOverride: Config.HWIDOverride.
	HwidSourceOverride = "override"
)

// HWID v2: sha256("authforge-hwid-v2|" + appID + "|" + machineID), where machineID is
// the OS machine id (macOS IOPlatformUUID, Linux /etc/machine-id, Windows MachineGuid).
// Every AuthForge SDK derives the same value; conformance is pinned by hwid_vectors.json.
const (
	hwidV2Prefix            = "authforge-hwid-v2|"
	machineIDCommandTimeout = 2 * time.Second
	// A busy Mac can be slow to answer ioreg: the second try waits longer.
	macOSIoregRetryTimeout = 5 * time.Second
	legacyMachineIDPrefix  = "legacy:"
	linuxMachineIDPath     = "/etc/machine-id"
	linuxDbusMachineIDPath = "/var/lib/dbus/machine-id"
	macOSIoregPath         = "/usr/sbin/ioreg"
	// Read from the 64-bit registry view, also by 32-bit builds.
	windowsCryptographyRegKey = `SOFTWARE\Microsoft\Cryptography`
)

// What a validation, a renewal and an offline activation say about the HWID
// they carry (hwid_vectors.json, "report"): fixed words only. The server
// records them in the auth log and decides nothing from them.
const (
	// Which read gave the OS machine id: the first one in New, the second
	// attempt of a command in New, or the one at the first use of the HWID.
	hwidReadFirst = "first"
	hwidReadRetry = "retry"
	hwidReadLate  = "late"

	// Why the machine id could not be read.
	hwidReasonNoSource   = "no-source"   // this OS has no machine id source in the SDK
	hwidReasonNoFile     = "no-file"     // Linux: neither file could be read
	hwidReasonBadFile    = "bad-file"    // Linux: a file was read and held no valid id
	hwidReasonNotStarted = "not-started" // the command could not be started
	hwidReasonTimeout    = "timeout"     // the command did not finish in time
	hwidReasonFailed     = "failed"      // the command ran and failed
	hwidReasonNoID       = "no-id"       // the output or the registry value held no valid id
	hwidReasonRegistry   = "registry"    // the registry key or value could not be read
	hwidReasonError      = "error"       // anything unexpected

	// Whether the legacy fingerprint has a network address.
	hwidAddressFound = "found"
	hwidAddressNone  = "none"
)

var (
	hwidReportSources   = []string{HwidSourceMachineID, HwidSourceLegacy, HwidSourceOverride}
	hwidReportReads     = []string{hwidReadFirst, hwidReadRetry, hwidReadLate}
	hwidReportReasons   = []string{hwidReasonNoSource, hwidReasonNoFile, hwidReasonBadFile, hwidReasonNotStarted, hwidReasonTimeout, hwidReasonFailed, hwidReasonNoID, hwidReasonRegistry, hwidReasonError}
	hwidReportAddresses = []string{hwidAddressFound, hwidAddressNone}
)

func isReportWord(words []string, value string) bool {
	for _, word := range words {
		if word == value {
			return true
		}
	}
	return false
}

// hwidReportFields returns the request fields that say where an HWID came
// from: hwidSource, and with it hwidRead (which read gave the machine id) or
// hwidFallbackReason and hwidFallbackAddress (why the SDK fell back to the
// legacy fingerprint, and whether that has a network address). A value
// outside the fixed lists is never sent: the result is then nil.
func hwidReportFields(source, read, reason, address string) map[string]string {
	if !isReportWord(hwidReportSources, source) {
		return nil
	}
	switch source {
	case HwidSourceMachineID:
		if !isReportWord(hwidReportReads, read) {
			return nil
		}
		return map[string]string{"hwidSource": source, "hwidRead": read}
	case HwidSourceLegacy:
		if !isReportWord(hwidReportReasons, reason) || !isReportWord(hwidReportAddresses, address) {
			return nil
		}
		return map[string]string{"hwidSource": source, "hwidFallbackReason": reason, "hwidFallbackAddress": address}
	default:
		return map[string]string{"hwidSource": source}
	}
}

var ioregPlatformUUIDPattern = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)

// machineIDRead is one read of the OS machine id. Without an id, reason
// says why in words (for the warning) and code is its hwidFallbackReason
// word. attempt is 2 when the second run of a command gave the id.
type machineIDRead struct {
	id      string
	reason  string
	code    string
	attempt int
}

// machineIDReader reads the OS machine id; only tests replace it. late is
// the read at the first use of the HWID, after the one in New failed.
var machineIDReader = readOSMachineID

// hwidState is a client's HWID with its source. New settles it for an
// override and for a machine id it could read. When the machine id could
// not be read there, nothing is decided: the first use of the HWID reads it
// once more (a slow start at logon may be over by then) and falls back to
// the legacy fingerprint, with one warning line on stderr, only when that
// read fails too. Once settled it never changes: one client never reports
// two HWIDs.
type hwidState struct {
	once   sync.Once
	appID  string
	stderr io.Writer

	// Written before once is done, read only after it.
	hwid    string
	source  string
	read    string // with HwidSourceMachineID
	reason  string // with HwidSourceLegacy: the hwidFallbackReason word
	address string // with HwidSourceLegacy: the hwidFallbackAddress word
}

// newHWIDState is the HWID as New leaves it: settled for an override or a
// machine id that was read, pending otherwise. Never panics.
func newHWIDState(appID, override string, stderr io.Writer) *hwidState {
	state := &hwidState{appID: appID, stderr: stderr}
	if override != "" {
		state.hwid, state.source = override, HwidSourceOverride
		state.once.Do(func() {})
		return state
	}
	if first := machineIDReader(false); first.id != "" {
		state.hwid, state.source = hwidFromMachineID(appID, first.id), HwidSourceMachineID
		state.read = hwidReadFirst
		if first.attempt == 2 {
			state.read = hwidReadRetry
		}
		state.once.Do(func() {})
	}
	return state
}

// noHWIDState is what a Client that New did not build has: no HWID and no
// source, as in 3.2.0, where both were the zero value of their fields.
var noHWIDState = func() *hwidState {
	state := &hwidState{}
	state.once.Do(func() {})
	return state
}()

// settle fixes a pending HWID: one more read of the machine id, then the
// legacy fingerprint and its warning. Safe for concurrent use; the read
// happens once. On the nil state of a zero-value Client it is the empty,
// settled state.
//
// The warning is written after the once is released, by the call that
// settled, so it is written once per client and nothing that receives it can
// wait for this client's HWID while the HWID waits for it.
func (s *hwidState) settle() *hwidState {
	if s == nil {
		return noHWIDState
	}
	warning := ""
	s.once.Do(func() {
		late := machineIDReader(true)
		if late.id != "" {
			s.hwid, s.source, s.read = hwidFromMachineID(s.appID, late.id), HwidSourceMachineID, hwidReadLate
			return
		}
		fingerprint, address := legacyFingerprintWithAddress()
		s.hwid, s.source = hwidFromMachineID(s.appID, legacyMachineIDPrefix+fingerprint), HwidSourceLegacy
		s.reason, s.address = late.code, address
		if !isReportWord(hwidReportReasons, s.reason) {
			s.reason = hwidReasonError
		}
		warning = fmt.Sprintf("AuthForge: could not read the OS machine id (%s); using the legacy fingerprint as the HWID\n", late.reason)
	})
	if warning != "" && s.stderr != nil {
		fmt.Fprint(s.stderr, warning)
	}
	return s
}

// reportFields are the fields of hwidReportFields for the settled HWID.
func (s *hwidState) reportFields() map[string]string {
	settled := s.settle()
	return hwidReportFields(settled.source, settled.read, settled.reason, settled.address)
}

// hwidFromMachineID hashes an already-normalized machine id (or a "legacy:" id).
func hwidFromMachineID(appID, machineID string) string {
	sum := sha256.Sum256([]byte(hwidV2Prefix + appID + "|" + machineID))
	return hex.EncodeToString(sum[:])
}

// normalizeMachineID trims ASCII whitespace and lowercases raw; ok is false when
// the result is not a usable machine id.
func normalizeMachineID(raw string) (string, bool) {
	value := strings.ToLower(strings.Trim(raw, " \t\r\n"))
	if len(value) < 8 || len(value) > 128 {
		return "", false
	}
	significant := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c == '-':
		default:
			return "", false
		}
		if c != '0' && c != '-' {
			significant = true
		}
	}
	if !significant {
		return "", false
	}
	return value, true
}

// parseIoregPlatformUUID extracts IOPlatformUUID from
// `ioreg -rd1 -c IOPlatformExpertDevice` output.
func parseIoregPlatformUUID(output string) (string, bool) {
	match := ioregPlatformUUIDPattern.FindStringSubmatch(output)
	if match == nil {
		return "", false
	}
	return match[1], true
}

// parseRegQueryMachineGUID extracts MachineGuid from
// `reg.exe query ... /v MachineGuid` output. The SDK reads the registry
// directly now; the parser stays pinned by the shared hwid_vectors.json.
func parseRegQueryMachineGUID(output string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		tokens := strings.FieldsFunc(line, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\r' || r == '\n'
		})
		if len(tokens) >= 3 && strings.EqualFold(tokens[0], "MachineGuid") && tokens[1] == "REG_SZ" {
			return tokens[2], true
		}
	}
	return "", false
}

// machineIDCommand runs a command that prints the machine id; only tests
// replace it.
var machineIDCommand = runMachineIDCommand

// machineIDCommandTimeoutError: the command did not finish within timeout.
type machineIDCommandTimeoutError struct {
	timeout time.Duration
}

func (e *machineIDCommandTimeoutError) Error() string {
	return fmt.Sprintf("no answer within %s", e.timeout)
}

func runMachineIDCommand(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", &machineIDCommandTimeoutError{timeout: timeout}
		}
		return "", err
	}
	return string(output), nil
}

// machineIDCommandFailureCode is the hwidFallbackReason word for a machine
// id command that returned err: it timed out, it ran and failed (a non-zero
// exit or a signal), or it could not be started.
func machineIDCommandFailureCode(err error) string {
	var timedOut *machineIDCommandTimeoutError
	if errors.As(err, &timedOut) {
		return hwidReasonTimeout
	}
	var exited *exec.ExitError
	if errors.As(err, &exited) {
		return hwidReasonFailed
	}
	return hwidReasonNotStarted
}

// readOSMachineID reads the normalized OS machine id of this machine.
func readOSMachineID(late bool) machineIDRead {
	return readOSMachineIDFor(runtime.GOOS, late)
}

// readOSMachineIDFor reads the machine id as goos keeps it. In New (late
// false) macOS asks ioreg with a 2s deadline and, when that gives no id,
// once more with 5s. The late read, at the first use of the HWID, is one
// run with 5s. Linux reads its files and Windows the registry, once per
// read. Never panics.
func readOSMachineIDFor(goos string, late bool) (result machineIDRead) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = machineIDRead{reason: fmt.Sprintf("panic: %v", recovered), code: hwidReasonError, attempt: 1}
		}
	}()

	switch goos {
	case "darwin":
		if late {
			return readIoregPlatformUUID(macOSIoregRetryTimeout, 1)
		}
		result = readIoregPlatformUUID(machineIDCommandTimeout, 1)
		if result.id == "" {
			result = readIoregPlatformUUID(macOSIoregRetryTimeout, 2)
		}
		return result
	case "linux":
		var problems []string
		code := hwidReasonNoFile
		for _, path := range []string{linuxMachineIDPath, linuxDbusMachineIDPath} {
			data, err := machineIDFile(path)
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			if id, ok := normalizeMachineID(string(data)); ok {
				return machineIDRead{id: id, attempt: 1}
			}
			problems = append(problems, path+" is not a valid machine id")
			code = hwidReasonBadFile
		}
		return machineIDRead{reason: strings.Join(problems, "; "), code: code, attempt: 1}
	case "windows":
		raw, err := windowsMachineGUID()
		if err != nil {
			return machineIDRead{reason: "MachineGuid: " + err.Error(), code: hwidReasonRegistry, attempt: 1}
		}
		if id, ok := normalizeMachineID(raw); ok {
			return machineIDRead{id: id, attempt: 1}
		}
		return machineIDRead{reason: "MachineGuid is not a valid machine id", code: hwidReasonNoID, attempt: 1}
	default:
		return machineIDRead{reason: "no machine id source on " + goos, code: hwidReasonNoSource, attempt: 1}
	}
}

// machineIDFile reads a Linux machine id file and windowsMachineGUID the
// registry value; only tests replace them.
var (
	machineIDFile      = os.ReadFile
	windowsMachineGUID = readWindowsMachineGUID
)

// readIoregPlatformUUID asks ioreg for IOPlatformUUID, waiting at most timeout.
func readIoregPlatformUUID(timeout time.Duration, attempt int) machineIDRead {
	output, err := machineIDCommand(timeout, macOSIoregPath, "-rd1", "-c", "IOPlatformExpertDevice")
	if err != nil {
		return machineIDRead{reason: "ioreg: " + err.Error(), code: machineIDCommandFailureCode(err), attempt: attempt}
	}
	raw, ok := parseIoregPlatformUUID(output)
	if !ok {
		return machineIDRead{reason: "ioreg printed no IOPlatformUUID", code: hwidReasonNoID, attempt: attempt}
	}
	id, ok := normalizeMachineID(raw)
	if !ok {
		return machineIDRead{reason: "IOPlatformUUID is not a valid machine id", code: hwidReasonNoID, attempt: attempt}
	}
	return machineIDRead{id: id, attempt: attempt}
}

// legacyInterfaces lists the network interfaces and legacyHostname reads the
// host name for the legacy fingerprint; only tests replace them.
var (
	legacyInterfaces = net.Interfaces
	legacyHostname   = os.Hostname
)

// legacyFingerprint is the pre-2.0 HWID, kept unchanged only as the fallback when
// no OS machine id is readable.
func legacyFingerprint() string {
	fingerprint, _ := legacyFingerprintWithAddress()
	return fingerprint
}

// legacyFingerprintWithAddress is legacyFingerprint with the
// hwidFallbackAddress word: whether the fingerprint holds a real network
// address ("found") or none: the "mac-unavailable" constant, or an address
// of zeros only.
func legacyFingerprintWithAddress() (fingerprint string, address string) {
	hostname, err := legacyHostname()
	if err != nil || hostname == "" {
		hostname = "hostname-unavailable"
	}

	macAddress := "mac-unavailable"
	address = hwidAddressNone
	interfaces, err := legacyInterfaces()
	if err == nil {
		for _, iface := range interfaces {
			if len(iface.HardwareAddr) == 0 {
				continue
			}
			macAddress = iface.HardwareAddr.String()
			for _, octet := range iface.HardwareAddr {
				if octet != 0 {
					address = hwidAddressFound
					break
				}
			}
			break
		}
	}

	material := hostname + "|" + runtime.GOOS + "|" + runtime.GOARCH + "|" + macAddress
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:]), address
}
