A very vibed port of GhostLock (CVE-2026-43499) to the Pixel 4 and Pixel 2 by DeepSeek. See `src/PIXEL4.md` and `src/PIXEL2.md` for target-specific details.

# Build

* Set `$ANDROID_NDK_HOME` appropriately (tested with r29)
* Run `make -C src lsprivilege`
* Built binary is at `build/native/lsprivilege`

# Run

Supported targets:
- Pixel 4: `13.0.0 (TP1A.221005.002.B2, Feb 2023)`, kernel `4.14.276-g6ef255005cea-ab9062920` (`--pixel4`, auto-detected).
- Pixel 2: Android 11 `RP1A.201005.004.A1`, kernel `4.4.223-g52750b8f2138-ab6846512` (`--pixel2 --no-perf`, auto-detected; perf is unavailable on this kernel). Works in Termux even when its cpuset excludes the recommended big cores 4/5 (falls back to the highest two allowed CPUs).

`./lsprivilege` with no arguments spawns an interactive root shell, with selinux set to permissive while the shell is open. It should work from both the adb shell and within an app (like Termux). The built-in target is auto-selected from the running kernel release; pass `--pixel4` or `--pixel2 --no-perf` explicitly if desired.

To also set the selinux context of the shell, use `--context (context)` - even with selinux globally permissive, some checks still apply - e.g. for `setprop` to work, you need to be `u:r:vendor_init:s0`.

To run a custom post-exploitation command as root instead of opening an interactive shell, use `-c (command)`; the argument is passed verbatim to `/system/bin/sh -c` (and selinux is not set back to enforcing afterwards).

# Credits
* https://github.com/NebuSec/CyberMeowfia
* https://github.com/LSPosed/LSPrivilege
