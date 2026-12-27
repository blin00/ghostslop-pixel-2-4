A very vibed port of GhostLock (CVE-2026-43499) to the Pixel 2 and 4 (last released firmwares) by DeepSeek. See `src/PIXEL2.md` and `src/PIXEL4.md` for its details.

# Build

* Set `$ANDROID_NDK_HOME` to point to a copy of the Android NDK (tested with r29)
* Run `make -C src lsprivilege`
* Built binary is at `build/native/lsprivilege`

# Run

The exact supported targets are:
- Pixel 2: Build `11.0.0 (RP1A.201005.004.A1, Dec 2020)`, with kernel `4.4.223-g52750b8f2138-ab6846512`
- Pixel 4: Build `13.0.0 (TP1A.221005.002.B2, Feb 2023)`, with kernel `4.14.276-g6ef255005cea-ab9062920`

`./lsprivilege` with no arguments spawns an interactive root shell, with selinux set to permissive while the shell is open. It should work from both the adb shell and within an app (like Termux).

To also set the selinux context of this shell, use `--context (context)`. Even with selinux globally permissive, some checks still apply - e.g. for `setprop` to work, you need to be `u:r:vendor_init:s0`.

To run a custom post-exploitation command as root instead of opening an interactive shell, use `-c (command)`; the argument is passed verbatim to `/system/bin/sh -c`. selinux is not set back to enforcing afterwards, and `--context` still applies.

# TODO

* Find a better KASLR leak? The Pixel 2 leak is pretty cursed...

# Credits
* https://github.com/NebuSec/CyberMeowfia
* https://github.com/LSPosed/LSPrivilege
