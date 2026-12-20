//
//  OnDeviceClient.swift
//  AltStore
//
//  Created by Caroline Moore on 8/12/26.
//  Copyright © 2026 Riley Testut. All rights reserved.
//

import Foundation
import Network
import Security
import IDevice
import AltStoreCore
import AltSign

/// Installs apps and manages provisioning profiles on this device itself, over the loopback VPN. Each operation opens and closes its own tunnel.
final class OnDeviceClient: Sendable
{
    private static let tunnelHost = "10.7.0.1" // The address LocalDevVPN (or WireGuard + em_proxy) assigns to this device (must match the VPN's configured address).
    private static let tunnelPort: UInt16 = 49152 // The fixed port iOS's pairing service listens on.
    
    private static let tunnelAddress: sockaddr_in = {
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = tunnelPort.bigEndian
        inet_pton(AF_INET, tunnelHost, &address.sin_addr)
        return address
    }()
    
    private let pairingFileData: Data
    
    // idevice calls block their thread, so they all run on this shared background queue one at a time.
    private static let queue = DispatchQueue(label: "io.altstore.on-device-client", qos: .userInitiated)
    
    init(pairingFile: Data) throws
    {
        let record: [String: Any]?
        do
        {
            record = try PropertyListSerialization.propertyList(from: pairingFile, options: [], format: nil) as? [String: Any]
        }
        catch
        {
            Logger.sideload.error("Failed to parse pairing file: \(error.localizedDescription, privacy: .public)")
            throw OnDeviceError.invalidPairingFile()
        }
        
        // RP-pairing records (iOS 17+) contain `private_key` (and older lockdown records aren't supported yet).
        guard let record, record["private_key"] != nil else { throw OnDeviceError.invalidPairingFile() }
        
        self.pairingFileData = pairingFile
    }
    
    func installApp(ipaURL: URL, bundleIdentifier: String, progress: Progress) async throws
    {
        progress.totalUnitCount = 100
        
        let stagingPath = "/PublicStaging/\(bundleIdentifier).ipa"
        
        Logger.sideload.notice("Transferring \(bundleIdentifier, privacy: .public) to device...")
        
        // First, copy the .ipa into the device's staging folder.
        try await self.perform(withService: .afc) { afc in
            let ipaData = try Data(contentsOf: ipaURL, options: .mappedIfSafe)
            
            var file: OpaquePointer?
            if let openError = afc_file_open(afc, stagingPath, AfcWrOnly, &file)
            {
                throw OnDeviceError.serviceFailed(ffiError: openError)
            }
            defer
            {
                // Close the file, and since we can't throw, just log any error and free it.
                if let closeError = afc_file_close(file)
                {
                    let error = OnDeviceError.serviceFailed(ffiError: closeError)
                    Logger.sideload.error("Failed to close staged .ipa on device: \(error.ffiUnderlyingError?.localizedDescription ?? "unknown error", privacy: .public)")
                }
            }
            
            try ipaData.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
                let bytes = buffer.bindMemory(to: UInt8.self)
                if let writeError = afc_file_write(file, bytes.baseAddress, bytes.count)
                {
                    throw OnDeviceError.serviceFailed(ffiError: writeError)
                }
            }
        }
        
        progress.completedUnitCount += 50
        
        Logger.sideload.notice("Installing \(bundleIdentifier, privacy: .public)...")
        
        // Then, ask the device to install the app from that staged file.
        try await self.perform(withService: .installationProxy) { proxy in
            if let installError = installation_proxy_install(proxy, stagingPath, nil)
            {
                throw OnDeviceError.serviceFailed(ffiError: installError)
            }
        }
        
        progress.completedUnitCount += 50
    }
    
    func removeApp(bundleIdentifier: String) async throws
    {
        try await self.perform(withService: .installationProxy) { proxy in
            if let uninstallError = installation_proxy_uninstall(proxy, bundleIdentifier, nil)
            {
                throw OnDeviceError.serviceFailed(ffiError: uninstallError)
            }
        }
    }
    
    func installProvisioningProfile(_ profile: ALTProvisioningProfile) async throws
    {
        try await self.perform(withService: .misagent) { misagent in
            try profile.data.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
                let bytes = buffer.bindMemory(to: UInt8.self)
                if let installError = misagent_install(misagent, bytes.baseAddress, bytes.count)
                {
                    throw OnDeviceError.serviceFailed(ffiError: installError)
                }
            }
        }
    }
    
    func installedProvisioningProfiles() async throws -> [ALTProvisioningProfile]
    {
        try await self.perform(withService: .misagent) { misagent in
            // misagent hands back two arrays: the raw bytes of each installed profile, and the length of each one.
            var rawProfiles: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?
            var lengths: UnsafeMutablePointer<Int>?
            var count = 0
            
            if let copyError = misagent_copy_all(misagent, &rawProfiles, &lengths, &count)
            {
                throw OnDeviceError.serviceFailed(ffiError: copyError)
            }
            defer { misagent_free_profiles(rawProfiles, lengths, count) }
            
            var profiles: [ALTProvisioningProfile] = []
            
            for i in 0 ..< count
            {
                guard let bytes = rawProfiles?[i], let length = lengths?[i] else { continue }
                
                // Copy profiles into Data so the bytes stay valid after they're freed in the defer above.
                let data = Data(bytes: bytes, count: length)
                if let profile = ALTProvisioningProfile(data: data)
                {
                    profiles.append(profile)
                }
            }
            
            return profiles
        }
    }
    
    func removeProvisioningProfile(_ profile: ALTProvisioningProfile) async throws
    {
        try await self.perform(withService: .misagent) { misagent in
            if let removeError = misagent_remove(misagent, profile.uuid.uuidString.lowercased()) // Lowercase required, confirmed on device.
            {
                throw OnDeviceError.serviceFailed(ffiError: removeError)
            }
        }
    }
    
    /// UDIDs of the Apple Watches paired with this device, read from companion_proxy over the same tunnel.
    func pairedWatchUDIDs() async throws -> [String]
    {
        try await self.perform(withService: .companionProxy) { client in
            var udids: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
            var count: UInt = 0

            if let error = companion_proxy_get_device_registry(client, &udids, &count)
            {
                throw OnDeviceError.serviceFailed(ffiError: error)
            }
            guard let udids else { return [] }

            var result: [String] = []
            for index in 0 ..< Int(count)
            {
                guard let pointer = udids[index] else { continue }
                result.append(String(cString: pointer))
                idevice_string_free(pointer)
            }
            idevice_outer_slice_free(udids, count)
            return result
        }
    }

    // Returns false when the VPN tunnel is down, the network is unavailable, or the device isn't responding.
    // Can block while waiting for a response, so it's async to keep callers off the main thread.
    @concurrent
    static func isReachable() async -> Bool
    {
        // WireGuard as an alternative to LocalDevVPN: em_proxy runs inside AltStore and reflects the packets the
        // WireGuard app sends to 127.0.0.1:51820 back to this device (same approach as SideStore).
        // With LocalDevVPN em_proxy is simply unused. If iOS suspended it in the background, restart it once and retry.
        WireGuardProxy.ensureRunning()
        if await probe() { return true }
        guard WireGuardProxy.restart() else { return false }
        for _ in 0..<6
        {
            if await probe() { return true }
            try? await Task.sleep(nanoseconds: 1_500_000_000)
        }
        return false
    }

    private static func probe() async -> Bool
    {
        // Give up if the device hasn't responded in a second. Normally connects in a few ms.
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.connectionTimeout = 1
        
        let isReachable = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let connection = NWConnection(host: NWEndpoint.Host(tunnelHost), port: NWEndpoint.Port(integerLiteral: tunnelPort), using: NWParameters(tls: nil, tcp: tcpOptions))
            let queue = DispatchQueue(label: "io.altstore.reachability-probe")
            
            // We can only resume the continuation once, so stop listening for state changes before we do.
            @Sendable func finish(_ result: Bool)
            {
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: result)
            }
            
            connection.stateUpdateHandler = { (state) in
                switch state
                {
                case .ready: finish(true)
                case .waiting(let error):
                    // https://developer.apple.com/documentation/network/nwconnection/state-swift.enum/waiting(_:)
                    // Waiting means "no route to the device right now." Signals VPN is off.
                    Logger.sideload.error("Couldn't reach the device. \(error.localizedDescription, privacy: .public)")
                    finish(false)
                    
                case .failed(let error):
                    Logger.sideload.error("Reachability probe failed. \(error.localizedDescription, privacy: .public)")
                    finish(false)
                    
                default: break // Still connecting (.setup/.preparing), or the .cancelled we trigger in finish().
                }
            }
            
            connection.start(queue: queue)
        }
        
        guard isReachable else
        {
            Logger.sideload.error("Device not reachable at \(tunnelHost, privacy: .public) — VPN tunnel likely down.")
            return false
        }
        return true
    }
}

private extension OnDeviceClient
{
    enum Service
    {
        case afc                // moves files
        case installationProxy  // installs/removes apps
        case misagent           // manages provisioning profiles
        case companionProxy     // talks to paired Apple Watches
    }
    
    // Runs a device session on the shared background queue, suspending until it finishes. Sessions always run to completion.
    func perform<T>(withService service: Service, _ body: @escaping (OpaquePointer) throws -> T) async throws -> T
    {
        // Make sure the device is reachable (Wi-Fi + VPN on) before we touch the tunnel. (This also means a socket error later can't be blamed on the VPN.)
        guard await Self.isReachable() else { throw OperationError.vpnNotConnected() }

        return try await withCheckedThrowingContinuation { continuation in
            Self.queue.async {
                let result = Result { try self._perform(withService: service, body) }
                continuation.resume(with: result)
            }
        }
    }
    
    // One complete conversation with the device: opens a new tunnel, connects the requested service, runs the work, and closes everything before returning.
    func _perform<T>(withService service: Service, _ body: (OpaquePointer) throws -> T) throws -> T
    {
        // 1. Convert our pairing file data to the form idevice needs.
        var pairingFile: OpaquePointer?
        
        let parseError = self.pairingFileData.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            let bytes = buffer.bindMemory(to: UInt8.self)
            return rp_pairing_file_from_bytes(bytes.baseAddress, UInt(bytes.count), &pairingFile)
        }
        if let parseError
        {
            throw OnDeviceError.invalidPairingFile(ffiError: parseError)
        }
        defer { rp_pairing_file_free(pairingFile) } // tunnel_create_rppairing only borrows the file, so we have to free it ourselves.
        
        // 2. Open the encrypted tunnel to the device through the VPN and perform the RSD handshake.
        var address = Self.tunnelAddress
        let addressSize = idevice_socklen_t(MemoryLayout<sockaddr_in>.size)
        
        var adapter: OpaquePointer?
        var handshake: OpaquePointer?
        
        let connectError = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: idevice_sockaddr.self, capacity: 1) { address in
                tunnel_create_rppairing(address, addressSize, Self.tunnelHost, pairingFile, nil, nil, &adapter, &handshake) // The two nils signal idevice to use its default PIN (000000).
            }
        }
        if let connectError
        {
            // The device dropping our connection like this means it revoked its pairing trust (confirmed on device).
            let socketErrorCode: Int32 = 1
            let connectionResetSubCode: Int32 = 54
            if connectError.pointee.code == socketErrorCode, connectError.pointee.sub_code == connectionResetSubCode
            {
                throw OnDeviceError.pairingNotTrusted(ffiError: connectError)
            }
            throw OnDeviceError.connectionFailed(ffiError: connectError)
        }
        defer
        {
            rsd_handshake_free(handshake)
            adapter_free(adapter)
        }
        
        return try self._connect(service: service, adapter: adapter, handshake: handshake, body)
    }

    /// Runs `body` with a fresh tunnel (adapter + RSD handshake) on the shared queue.
    /// Used for the Watch install, which needs the adapter itself rather than a single service client.
    /// Note: duplicates steps 1 and 2 of `_perform(withService:)`; the two could share one helper.
    func performWithTunnel<T>(_ body: @escaping (OpaquePointer, OpaquePointer) throws -> T) async throws -> T
    {
        guard await Self.isReachable() else { throw OperationError.vpnNotConnected() }

        return try await withCheckedThrowingContinuation { continuation in
            Self.queue.async {
                let result = Result { try self._withTunnel(body) }
                continuation.resume(with: result)
            }
        }
    }

    func _withTunnel<T>(_ body: (OpaquePointer, OpaquePointer) throws -> T) throws -> T
    {
        var pairingFile: OpaquePointer?
        let parseError = self.pairingFileData.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            let bytes = buffer.bindMemory(to: UInt8.self)
            return rp_pairing_file_from_bytes(bytes.baseAddress, UInt(bytes.count), &pairingFile)
        }
        if let parseError { throw OnDeviceError.invalidPairingFile(ffiError: parseError) }
        defer { rp_pairing_file_free(pairingFile) }

        var address = Self.tunnelAddress
        let addressSize = idevice_socklen_t(MemoryLayout<sockaddr_in>.size)
        var adapter: OpaquePointer?
        var handshake: OpaquePointer?
        let connectError = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: idevice_sockaddr.self, capacity: 1) { address in
                tunnel_create_rppairing(address, addressSize, Self.tunnelHost, pairingFile, nil, nil, &adapter, &handshake)
            }
        }
        if let connectError { throw OnDeviceError.connectionFailed(ffiError: connectError) }
        defer
        {
            rsd_handshake_free(handshake)
            adapter_free(adapter)
        }
        guard let adapter, let handshake else { throw OperationError.unknown() }
        return try body(adapter, handshake)
    }

    private func _connect<T>(service: Service, adapter: OpaquePointer?, handshake: OpaquePointer?, _ body: (OpaquePointer) throws -> T) throws -> T
    {
        // 3. Connect the requested service, run the work, then free everything.
        var client: OpaquePointer?
        
        let serviceError: UnsafeMutablePointer<IdeviceFfiError>?
        switch service
        {
        case .afc: serviceError = afc_client_connect_rsd(adapter, handshake, &client)
        case .installationProxy: serviceError = installation_proxy_connect_rsd(adapter, handshake, &client)
        case .misagent: serviceError = misagent_connect_rsd(adapter, handshake, &client)
        case .companionProxy: serviceError = companion_proxy_connect_rsd(adapter, handshake, &client)
        }
        if let serviceError
        {
            throw OnDeviceError.serviceFailed(ffiError: serviceError)
        }
        
        guard let client else { throw OperationError.unknown() }
        
        defer
        {
            switch service
            {
            case .afc: afc_client_free(client)
            case .installationProxy: installation_proxy_client_free(client)
            case .misagent: misagent_client_free(client)
            case .companionProxy: companion_proxy_client_free(client)
            }
        }
        
        return try body(client)
    }
}

// MARK: - Errors

extension OnDeviceError
{
    enum Code: Int, ALTErrorCode
    {
        typealias Error = OnDeviceError
        
        case invalidPairingFile = 0
        case pairingNotTrusted = 1
        case connectionFailed = 2
        case serviceFailed = 3
    }
    
    static func invalidPairingFile(ffiError: UnsafeMutablePointer<IdeviceFfiError>? = nil, freeError: Bool = true, file: String = #fileID, line: UInt = #line) -> OnDeviceError {
        OnDeviceError(code: .invalidPairingFile, ffiError: ffiError, freeError: freeError, sourceFile: file, sourceLine: line)
    }
    
    static func pairingNotTrusted(ffiError: UnsafeMutablePointer<IdeviceFfiError>?, freeError: Bool = true, file: String = #fileID, line: UInt = #line) -> OnDeviceError {
        OnDeviceError(code: .pairingNotTrusted, ffiError: ffiError, freeError: freeError, sourceFile: file, sourceLine: line)
    }
    
    static func connectionFailed(ffiError: UnsafeMutablePointer<IdeviceFfiError>?, freeError: Bool = true, file: String = #fileID, line: UInt = #line) -> OnDeviceError {
        OnDeviceError(code: .connectionFailed, ffiError: ffiError, freeError: freeError, sourceFile: file, sourceLine: line)
    }
    
    static func serviceFailed(ffiError: UnsafeMutablePointer<IdeviceFfiError>?, freeError: Bool = true, file: String = #fileID, line: UInt = #line) -> OnDeviceError {
        OnDeviceError(code: .serviceFailed, ffiError: ffiError, freeError: freeError, sourceFile: file, sourceLine: line)
    }
}

struct OnDeviceError: ALTLocalizedError
{
    var code: Code
    var errorTitle: String?
    var errorFailure: String?
    
    // The original idevice error, stored under Apple's standard key so the Error Log shows it.
    @UserInfoValue(key: NSUnderlyingErrorKey)
    var ffiUnderlyingError: NSError? = nil
    
    var sourceFile: String?
    var sourceLine: UInt?
    
    fileprivate init(code: Code, ffiError: UnsafeMutablePointer<IdeviceFfiError>? = nil, freeError: Bool = true, sourceFile: String? = nil, sourceLine: UInt? = nil)
    {
        self.code = code
        self.sourceFile = sourceFile
        self.sourceLine = sourceLine
        
        if let ffiError
        {
            // Bundle everything idevice told us into one underlying error.
            var userInfo: [String: Any] = ["subCode": Int(ffiError.pointee.sub_code)]
            
            if let message = ffiError.pointee.message
            {
                userInfo[NSLocalizedDescriptionKey] = String(cString: message)
            }
            
            self.ffiUnderlyingError = NSError(domain: "IdeviceError", code: Int(ffiError.pointee.code), userInfo: userInfo)
            
            if freeError
            {
                idevice_error_free(ffiError) // Free the C error.
            }
        }
    }
    
    var errorFailureReason: String {
        switch self.code
        {
        case .invalidPairingFile: return String(localized: "AltStore couldn’t read this device’s pairing info.")
        case .pairingNotTrusted: return String(localized: "This device is no longer paired with AltStore.")
        case .connectionFailed: return String(localized: "AltStore couldn’t connect to the remote AltServer.")
        case .serviceFailed: return String(localized: "The remote AltServer couldn’t complete this operation.")
        }
    }
    
    var recoverySuggestion: String? {
        switch self.code
        {
        case .invalidPairingFile, .pairingNotTrusted: return String(localized: "Reset remote AltServer in AltStore’s settings, then set it up again.")
        case .connectionFailed: return String(localized: "Make sure Wi-Fi and LocalDevVPN (or WireGuard) are both connected, then try again.")
        case .serviceFailed: return String(localized: "Try again. If the problem continues, try restarting your device.")
        }
    }
}

// MARK: - Apple Watch install

/// Transfers the watch app of a freshly installed app to the paired Apple Watch, through the iPhone's
/// companion_proxy over the existing RSD tunnel. The Rust side (`fairway_watch_*`) is a port of
/// `WatchInstall.rs` from the Fairway project (https://github.com/9andmoai/Fairway, AGPL-3.0).
/// The Watch pairing record is kept in the keychain, so the Watch asks "Trust this computer?" only once.
enum WatchInstaller
{
    private static let keychainService = (Bundle.main.bundleIdentifier ?? "AltStore") + ".WatchPairing.v1"

    /// Installs every Watch/*.app of the resigned app on the paired Watch. Never throws: the iPhone app is already
    /// installed at this point, so a failed Watch transfer is only logged.
    static func installEmbeddedWatchApps(of resignedApp: ALTApplication, ipaURL: URL, client: OnDeviceClient) async
    {
        func findWatchApps(in appURL: URL) -> [URL]
        {
            let watchFolder = appURL.appendingPathComponent("Watch")
            return ((try? FileManager.default.contentsOfDirectory(at: watchFolder, includingPropertiesForKeys: nil)) ?? []).filter { $0.pathExtension == "app" }
        }

        // The resigned app folder is often already cleaned up here. In that case take the watch app from the signed IPA.
        var watchApps = findWatchApps(in: resignedApp.fileURL)
        let unzipDirectory = FileManager.default.temporaryDirectory.appendingPathComponent("WatchInstall-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: unzipDirectory) }
        if watchApps.isEmpty
        {
            try? FileManager.default.createDirectory(at: unzipDirectory, withIntermediateDirectories: true)
            if let unzipped = try? FileManager.default.unzipAppBundle(at: ipaURL, toDirectory: unzipDirectory)
            {
                watchApps = findWatchApps(in: unzipped)
            }
        }
        guard !watchApps.isEmpty else { return }

        var lines: [String] = ["\(resignedApp.name):"]
        do
        {
            guard let watchUDID = try await client.pairedWatchUDIDs().first?.lowercased() else {
                throw self.error("No paired Apple Watch found.")
            }

            for appURL in watchApps
            {
                // The first attempt often fails with WI_INSTALL (Watch not ready yet) and the second one works,
                // so try up to three times. Pair again only if the Watch rejected the saved pairing.
                var lastError: Error?
                for attempt in 1...3
                {
                    do
                    {
                        if self.savedPairing(watchUDID: watchUDID) == nil || (lastError.map { "\($0)".contains("WI_SESSION") || "\($0)".contains("WI_PAIR") } ?? false)
                        {
                            try await self.preparePairing(watchUDID: watchUDID, client: client)
                        }
                        try await self.install(appURL: appURL, watchUDID: watchUDID, client: client)
                        lines.append("\(appURL.lastPathComponent): installed on Watch (attempt \(attempt))")
                        lastError = nil
                        break
                    }
                    catch
                    {
                        lastError = error
                        lines.append("Attempt \(attempt): \(error.localizedDescription)")
                        try? await Task.sleep(nanoseconds: 3_000_000_000)
                    }
                }
                if lastError != nil { lines.append("\(appURL.lastPathComponent): NOT installed on Watch") }
            }
        }
        catch
        {
            lines.append(error.localizedDescription)
        }

        let summary = lines.joined(separator: "\n")
        Logger.sideload.notice("Watch install: \(summary, privacy: .public)")
    }

    // MARK: - Pairing

    static func preparePairing(watchUDID: String, client: OnDeviceClient) async throws
    {
        let query = self.pairingQuery(watchUDID: watchUDID)
        SecItemDelete(query as CFDictionary)

        let data: Data = try await client.performWithTunnel { adapter, handshake in
            let hostID = UUID().uuidString
            let systemBUID = UUID().uuidString
            var pairing: OpaquePointer?
            let ffiError = watchUDID.withCString { watch in
                hostID.withCString { host in
                    systemBUID.withCString { system in
                        fairway_watch_prepare_pairing(adapter, handshake, watch, host, system, &pairing)
                    }
                }
            }
            defer { if let pairing { idevice_pairing_file_free(pairing) } }
            try self.check(ffiError, "Pairing with Watch")
            guard let pairing else { throw self.error("Pairing with Watch: no response") }

            var bytes: UnsafeMutablePointer<UInt8>?
            var size: UInt = 0
            let serializeError = idevice_pairing_file_serialize(pairing, &bytes, &size)
            defer { if let bytes { idevice_data_free(bytes, size) } }
            try self.check(serializeError, "Saving Watch pairing")
            guard let bytes, size > 0 else { throw self.error("Saving Watch pairing: empty") }
            return Data(bytes: bytes, count: Int(size))
        }

        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw self.error("Saving Watch pairing: keychain") }
    }

    private static func savedPairing(watchUDID: String) -> Data?
    {
        var query = self.pairingQuery(watchUDID: watchUDID)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    private static func pairingQuery(watchUDID: String) -> [String: Any]
    {
        let phone = UserDefaults.shared.deviceID?.lowercased() ?? "iphone"
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: self.keychainService,
            kSecAttrAccount as String: phone + ":" + watchUDID,
        ]
    }

    // MARK: - Transfer

    private static func install(appURL: URL, watchUDID: String, client: OnDeviceClient) async throws
    {
        guard let data = self.savedPairing(watchUDID: watchUDID) else { throw self.error("No saved Watch pairing") }

        try await client.performWithTunnel { adapter, handshake in
            var pairing: OpaquePointer?
            let parseError = data.withUnsafeBytes { buffer in
                idevice_pairing_file_from_bytes(buffer.bindMemory(to: UInt8.self).baseAddress, UInt(data.count), &pairing)
            }
            defer { if let pairing { idevice_pairing_file_free(pairing) } }
            try self.check(parseError, "Reading Watch pairing")
            guard let pairing else { throw self.error("Reading Watch pairing: empty") }

            let ffiError = watchUDID.withCString { watch in
                appURL.path.withCString { path in
                    fairway_watch_install(adapter, handshake, watch, pairing, path)
                }
            }
            try self.check(ffiError, "Transfer to Watch")
        }
    }

    // MARK: - Errors

    private static func check(_ ffiError: UnsafeMutablePointer<IdeviceFfiError>?, _ step: String) throws
    {
        guard let ffiError else { return }
        defer { idevice_error_free(ffiError) }
        let message = ffiError.pointee.message.map { String(cString: $0) } ?? "code \(ffiError.pointee.code)"
        throw self.error("\(step): \(message)")
    }

    private static func error(_ message: String) -> NSError
    {
        NSError(domain: "WatchInstall", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}


// MARK: - WireGuard (em_proxy)

// em_proxy (https://github.com/jkcoxson/em_proxy, AGPL-3.0, same as SideStore) is linked into the IDevice
// framework (re-exported from idevice-ffi), so there is no second Rust static library with duplicate std symbols.
// Its C functions are not in idevice.h, hence @_silgen_name.

@_silgen_name("start_emotional_damage") private func em_proxy_start(_ bindAddress: UnsafePointer<CChar>) -> Int32
@_silgen_name("stop_emotional_damage") private func em_proxy_stop()

enum WireGuardProxy
{
    static let bindAddress = "127.0.0.1:51820"

    /// Same profile as SideStore.conf: the keys are built into em_proxy. The user imports it into the WireGuard app.
    static let profile = """
    [Interface]
    PrivateKey = AIIeeUDvk3NeAFJ9BWCQvPJize/9WZibMnGJ/0rt5k4=
    Address = 10.7.0.10/24

    [Peer]
    PublicKey = kHDoekeYhBvfW9a9UQ+UCmpbG423eejTjcjW+DT+JF0=
    AllowedIPs = 10.7.0.1/32
    Endpoint = 127.0.0.1:51820
    PersistentKeepalive = 25

    """

    private final class State: @unchecked Sendable
    {
        let lock = NSLock()
        var started = false
        var startedAt = Date.distantPast
    }
    private static let state = State()

    static func ensureRunning()
    {
        state.lock.lock(); defer { state.lock.unlock() }
        guard !state.started else { return }
        let result = bindAddress.withCString { em_proxy_start($0) }
        state.started = (result == 0)
        if result == 0 { state.startedAt = Date() }
        Logger.sideload.notice("em_proxy start: \(result)")
    }

    /// Restarts em_proxy. Returns false if it never ran (then a restart won't help either).
    @discardableResult
    static func restart() -> Bool
    {
        state.lock.lock()
        // Just started: WireGuard needs a few seconds for the handshake, don't interrupt it.
        guard Date().timeIntervalSince(state.startedAt) > 20 else { state.lock.unlock(); return false }
        let wasStarted = state.started
        if wasStarted { em_proxy_stop() }
        state.started = false
        state.lock.unlock()
        guard wasStarted else { return false }
        Thread.sleep(forTimeInterval: 0.3)
        ensureRunning()
        Thread.sleep(forTimeInterval: 0.3)
        return true
    }

    /// true if a network interface has the address from the WireGuard profile (WireGuard tunnel is on).
    /// LocalDevVPN uses a different address.
    static func isTunnelActive() -> Bool
    {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return false }
        defer { freeifaddrs(first) }
        var pointer: UnsafeMutablePointer<ifaddrs>? = first
        while let current = pointer
        {
            if let address = current.pointee.ifa_addr, address.pointee.sa_family == UInt8(AF_INET)
            {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0,
                   String(cString: host) == "10.7.0.10"
                {
                    return true
                }
            }
            pointer = current.pointee.ifa_next
        }
        return false
    }

    /// The profile as a file to share (WireGuard app → "Create from file or archive").
    static func profileFileURL() throws -> URL
    {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("AltStore.conf")
        try profile.write(to: url, atomically: true, encoding: .utf8)
        return url
    }
}
