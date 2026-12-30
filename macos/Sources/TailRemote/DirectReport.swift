import AppKit
import Foundation

struct RegistrySettings: Equatable, Sendable {
    static let defaultHost = "192.168.2.231"
    static let defaultPort: Int = 8080

    var host: String = defaultHost
    var port: Int = defaultPort
    var enabled: Bool = true

    static func isValidHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.count <= 253,
              !host.hasPrefix("."), !host.hasSuffix(".") else { return false }
        return host.utf8.allSatisfy { b in
            (0x41...0x5A).contains(b) || (0x61...0x7A).contains(b) ||
            (0x30...0x39).contains(b) || b == 0x2E || b == 0x2D
        }
    }

    static func save(_ settings: RegistrySettings, to url: URL = SettingsStore.defaultURL) throws {
        try SettingsStore.update(at: url) { root in
            root["registryHost"] = settings.host
            root["registryPort"] = settings.port
            root["registryEnabled"] = settings.enabled
        }
    }

    static func load(from url: URL = SettingsStore.defaultURL) -> RegistrySettings {
        var settings = RegistrySettings()
        let root = SettingsStore.readDictionary(from: url)
        if let host = root["registryHost"] as? String, isValidHost(host) {
            settings.host = host
        }
        if let port = JSONObject.int(root, "registryPort"), (1...65535).contains(port) {
            settings.port = port
        }
        if let enabled = JSONObject.bool(root, "registryEnabled") {
            settings.enabled = enabled
        }
        return settings
    }
}

/// Reports this host's Direct Network share URL (first LAN interface + token)
/// to the host registry, keyed by computer name: an existing entry with the
/// same name is PATCHed, otherwise a new entry is POSTed. Best-effort and
/// deduplicated per process: no-op when disabled, tokenless, interface-less,
/// or unchanged since the last successful report. Target comes from
/// TAILREMOTE_REGISTRY_URL, else persisted registryHost/registryPort/
/// registryEnabled settings (default http://192.168.2.231:8080).
enum DirectReport {
    private static let lock = NSLock()
    private static var lastReportedKey: String?

    private struct Target {
        var host: String
        var port: Int
        var secure: Bool
    }

    private static func parseTarget() -> Target? {
        if let env = ProcessInfo.processInfo.environment["TAILREMOTE_REGISTRY_URL"], !env.isEmpty {
            var base = env
            while base.hasSuffix("/") { base.removeLast() }
            guard let sep = base.range(of: "://") else { return nil }
            let scheme = String(base[..<sep.lowerBound])
            var secure: Bool
            var port: Int
            switch scheme {
            case "http": secure = false; port = 80
            case "https": secure = true; port = 443
            default: return nil
            }
            var rest = String(base[sep.upperBound...])
            if let slash = rest.firstIndex(of: "/") { rest = String(rest[..<slash]) }
            if let colon = rest.lastIndex(of: ":") {
                let portText = String(rest[rest.index(after: colon)...])
                guard let parsed = Int(portText), (1...65535).contains(parsed) else { return nil }
                port = parsed
                rest = String(rest[..<colon])
            }
            guard !rest.isEmpty else { return nil }
            return Target(host: rest, port: port, secure: secure)
        }
        let settings = RegistrySettings.load()
        guard settings.enabled, RegistrySettings.isValidHost(settings.host) else { return nil }
        return Target(host: settings.host, port: settings.port, secure: false)
    }

    private static func request(
        target: Target,
        method: String,
        path: String,
        body: Data?
    ) async -> (status: Int, data: Data)? {
        var components = URLComponents()
        components.scheme = target.secure ? "https" : "http"
        components.host = target.host
        components.port = target.port
        components.path = path
        guard let url = components.url else { return nil }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 3)
        request.httpMethod = method
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        } else {
            request.setValue("application/json", forHTTPHeaderField: "Accept")
        }
        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse else { return nil }
            return (http.statusCode, data)
        } catch {
            return nil
        }
    }

    static func reportNow(enabled: Bool, port: UInt16, token: String, force: Bool = false) async -> Bool {
        guard enabled, !token.isEmpty,
              let iface = DirectNetwork.interfaces().first,
              let name = Host.current().localizedName, !name.isEmpty else { return false }
        let url = DirectNetwork.shareURL(ip: iface.address, port: port, token: token)
        let key = "\(name)|\(url)"
        if !force {
            lock.lock()
            let already = lastReportedKey == key
            lock.unlock()
            if already { return true }
        }
        guard let target = parseTarget() else { return false }

        var existingID: String?
        if let (status, data) = await request(target: target, method: "GET", path: "/api/hosts", body: nil),
           status == 200,
           let entries = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            existingID = entries.first { ($0["name"] as? String) == name }?["id"] as? String
        }

        guard let body = try? JSONSerialization.data(withJSONObject: ["name": name, "url": url]) else {
            return false
        }
        let result: (status: Int, data: Data)?
        if let existingID, !existingID.isEmpty {
            result = await request(target: target, method: "PATCH", path: "/api/hosts/\(existingID)", body: body)
        } else {
            result = await request(target: target, method: "POST", path: "/api/hosts", body: body)
        }
        guard let result, (200...204).contains(result.status) else { return false }
        lock.lock()
        lastReportedKey = key
        lock.unlock()
        return true
    }

    static func reportAsync(enabled: Bool, port: UInt16, token: String, force: Bool = false) {
        guard enabled, !token.isEmpty else { return }
        Task { _ = await reportNow(enabled: enabled, port: port, token: token, force: force) }
    }
}
