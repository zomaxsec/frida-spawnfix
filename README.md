# dlzqv

frida-server package for jailbroken iOS with the iOS 18.5 spawn fix built in.

Spawn from a PC fails on iOS 18.5: frida-server sets exception ports on the suspended
process during spawn, and the kernel kills it because the binary lacks the private
entitlement `com.apple.private.set-exception-port` (EXC_GUARD, OS_REASON_GUARD).
See https://github.com/frida/frida/issues/3779 - version independent, no frida release
fixes it on its own.

This package applies the fix at install time and keeps the server out of every scan
that looks for the default name and port.

## what the installer does

- installs frida-server 17.31.0 (official deb binary, universal arm64)
- adds the entitlement and re-signs the binary with ldid
- writes launchd plists for the server and its policyd helper
- if magicName is set in the prefs (exactly 5 letters), replaces every frida tag in
  the server and agent dylib with it, same idea as fridare
- if binaryPath is set, installs that binary instead of the bundled one
- on roothide: trust-caches the binaries with jbctl, rewrites plist paths into the
  real jbroot, marks the daemons CS_DEBUGGED

## config

/var/mobile/Library/Preferences/dlzqv.plist

    port       listening port (default 8899)
    magicName  5-letter rename tag, empty keeps stock strings
    binaryPath path to your own server binary, empty uses the bundled one

edit with Filza, then reinstall the package or run /DEBIAN/postinst again.

## client

match the client to the server: both patched with the same 5-letter tag. stock
clients speak frida:rpc and cannot drive a renamed server. frida USB transport is
hard-coded to port 27042, so connect over wifi with -H <ip>:<port>.

## actions

Run "build" from the Actions tab. It pulls the official frida-server deb, applies
the packaging, builds the .deb and pushes an apt repo to the gh-pages branch.

In Sileo: Sources -> Add -> https://zomaxsec.github.io/dlzqv/
