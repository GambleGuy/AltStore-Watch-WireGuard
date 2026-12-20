# Apple Watch apps and WireGuard for AltStore Classic

Two independent additions on top of AltStore Classic 2.3.1 (`classic` at 96adc5d) and draft PR #1859.
Each one can be adopted on its own. Everything here runs daily on an iPhone (iOS 27) with a paired
Apple Watch and a free Apple developer account.

## Overview: which part does what

### A. Apple Watch apps (commit "Apple Watch: register the paired Watch …")

| # | Where | What it does | Repo it belongs to |
|---|-------|--------------|--------------------|
| A1 | #1859 (calebmech) + AltSign #64 + ldid #7 | Signs the watch app and its extensions inside the IPA. Not part of this work, used as the base. | AltStore, AltSign, ldid |
| A2 | `patches/AltSign-watchos-devices.patch` | `ALTDeviceTypeAppleWatch`: register a device and request profiles with `DTDK_Platform=watchos`. Deliberately not in `ALTDeviceTypeAll`. | AltSign (on top of #64) |
| A3 | `patches/ldid-arm64_32.patch` | ldid knows the Watch CPU type `arm64_32`. Without it signing crashes in `ldid::Allocate` (`std::string(nullptr)`). | ldid |
| A4 | `OnDeviceClient.swift`: `pairedWatchUDIDs()`, `.companionProxy` | Reads the paired Watch's UDID via `companion_proxy` over the existing RSD tunnel. No Xcode needed for the UDID. | AltStore |
| A5 | `AuthenticationOperation.swift`: `registerPairedWatches` | Registers the Watch with the team during sign-in. Best effort, never fails sign-in. | AltStore |
| A6 | `FetchProvisioningProfilesOperation.swift` | Watch bundles request their profile as `.applewatch`. | AltStore |
| A7 | `patches/idevice-1-watch-install.patch` (`ffi/src/watch_install.rs`) | Rust: pairs with the Watch through `com.apple.companion_proxy.shim.remote` and streams the app via `com.apple.streaming_zip_conduit`. Port of Fairway's `WatchInstall.rs` (AGPL-3.0). | idevice |
| A8 | `OnDeviceClient.swift`: `WatchInstaller`, `performWithTunnel`; `InstallAppOperation.swift` | After the iPhone app is installed, transfers `Watch/*.app` to the Watch. Keeps the Watch pairing in the keychain (Watch asks "Trust" once). Up to 3 attempts, re-pairs only on `WI_SESSION`/`WI_PAIR`. Never fails the install, result is logged. | AltStore |

Minimum to get a watch app onto the Watch: A1 + A2 + A3 + A4 + A5 + A6 + A7 + A8.
Without A7/A8 (signing and registration only), the watch app is signed correctly but has to be
moved to the Watch some other way.

### B. WireGuard instead of LocalDevVPN (commit "WireGuard as an alternative …", see #1902)

| # | Where | What it does | Repo it belongs to |
|---|-------|--------------|--------------------|
| B1 | `patches/em_proxy.patch` | em_proxy builds as `rlib` (so it can be a Cargo dependency) and initiates the WireGuard handshake itself after a restart (`NoCurrentSession`), so the tunnel is back in ~1 s instead of ~15 s. | em_proxy (jkcoxson) |
| B2 | `patches/idevice-2-em-proxy.patch`, `patches/boringtun.patch` | Links em_proxy into `idevice-ffi` (re-export), so there is no second Rust static library with duplicate std symbols. boringtun 0.4.0 needs `crate-type = ["lib"]` because of `panic = "abort"`. | idevice |
| B3 | `OnDeviceClient.swift`: `WireGuardProxy`, `isReachable()` | Starts em_proxy on `127.0.0.1:51820`, restarts it once if iOS suspended it, waits up to ~9 s. | AltStore |
| B4 | `AppDelegate.swift` | Starts em_proxy at launch. | AltStore |
| B5 | `SettingsViewController.swift` | Settings > Remote AltServer > "Share WireGuard Profile…" (the same profile as SideStore.conf; keys are built into em_proxy) and a footer hint. | AltStore |
| B6 | `RemoteAltServerSetupView.swift`, `RemoteAltServerView.swift`, `OperationError.swift`, `OnDeviceClient.swift` | Setup detects an active WireGuard tunnel (interface address 10.7.0.10); texts mention WireGuard next to LocalDevVPN. | AltStore |

LocalDevVPN keeps working unchanged; em_proxy is simply unused then.

## Building

1. AltSign: apply A2, then in `Dependencies/ldid` apply A3.
2. idevice: apply A7 (and for WireGuard B2; put em_proxy with B1 in `vendor/em_proxy` and boringtun in `vendor/boringtun`).
   Rebuild `IDevice.xcframework` for `aarch64-apple-ios` and update `swift/include/idevice.h`.
   AltStore currently uses IDevice as a remote binary target, so a new xcframework release
   (or a local `path:` binary target) is needed.
3. Build AltStore as usual.

The Swift side declares em_proxy's two C functions with `@_silgen_name`, because they are not in `idevice.h`.

## Tested

- iPhone with iOS 27, paired Apple Watch, free Apple developer account, AltStore Classic 2.3.1 base.
- Installing and updating an app with an embedded watch app (iPhone app, watchOS app, watch widget)
  from a source: the watch app arrives on the Watch. The first transfer attempt often fails with
  `WI_INSTALL`, the retry works. The Watch has to be unlocked (on the wrist, not on the charger).
- Manual refresh over WireGuard, including the Watch.
- Not yet tested: a full 7-day cycle of background refresh.

## What is not included

- Personal build settings (team, bundle IDs, icon) and local Xcode workarounds.
- The SMS 2FA fix: that comes from AltSign's own branch `caro/client_info_2fa_fixes`.

## Licenses and credits

- Fairway `WatchInstall.rs`: AGPL-3.0, https://github.com/9andmoai/Fairway
- em_proxy: AGPL-3.0, https://github.com/jkcoxson/em_proxy (Jackson Coxson)
- boringtun: BSD-3-Clause
- ldid: AGPL-3.0; idevice: MIT
- "WireGuard" is a registered trademark of Jason A. Donenfeld. The code uses only the name, no logo.
