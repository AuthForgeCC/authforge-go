# Next major release

Breaking changes deferred to the next major version. The SDKs version in lockstep on major.minor, so these ship in the same release as the other SDKs' deferred changes. When one lands, move it to `CHANGELOG.md` and delete it here.

- **`SelfBan` takes an options struct.** It takes `revokeLicense`, `blacklistHwid` and `blacklistIP` as three positional bools, so the safe choice for `blacklistIP` (false: an IP is often shared by many users) cannot be a default and a call site does not show which flag is which. A `SelfBanOptions` struct with `BlacklistIP` false unless set would fix both; the other SDKs already default `blacklistIp` to false.
