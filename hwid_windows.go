//go:build windows

package authforge

import (
	"fmt"
	"syscall"
	"unsafe"
)

// readWindowsMachineGUID reads HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
// through the registry API, from the 64-bit view (KEY_WOW64_64KEY) so 32-bit
// builds read the same value. No child process, no console window.
func readWindowsMachineGUID() (string, error) {
	subkey, err := syscall.UTF16PtrFromString(windowsCryptographyRegKey)
	if err != nil {
		return "", err
	}
	var key syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, subkey, 0, syscall.KEY_READ|syscall.KEY_WOW64_64KEY, &key); err != nil {
		return "", err
	}
	defer syscall.RegCloseKey(key)

	name, err := syscall.UTF16PtrFromString("MachineGuid")
	if err != nil {
		return "", err
	}
	buffer := make([]uint16, 64)
	for {
		var valueType uint32
		size := uint32(len(buffer) * 2)
		err := syscall.RegQueryValueEx(key, name, nil, &valueType, (*byte)(unsafe.Pointer(&buffer[0])), &size)
		if err == syscall.ERROR_MORE_DATA && int(size) > len(buffer)*2 && size <= 4096 {
			buffer = make([]uint16, size/2+1)
			continue
		}
		if err != nil {
			return "", err
		}
		if valueType != syscall.REG_SZ && valueType != syscall.REG_EXPAND_SZ {
			return "", fmt.Errorf("value type %d is not a string", valueType)
		}
		return syscall.UTF16ToString(buffer[:size/2]), nil
	}
}
