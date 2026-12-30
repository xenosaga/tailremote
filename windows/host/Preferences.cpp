#include <windows.h>
#include <powrprof.h>
#include <wtsapi32.h>
#include "Json.h"
#include "I18n.h"
#include "SettingsStore.h"
#include "Tailnet.h"
#include "WinFs.h"

namespace tv {
namespace {
constexpr auto run = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr auto appUserKey = L"Software\\TailRemote";
constexpr auto configuredLoginVal = L"ConfiguredLoginItem";

struct UserHive {
    HKEY key = HKEY_CURRENT_USER;
    bool owned = false;
    ~UserHive() { if (owned && key) RegCloseKey(key); }
};

UserHive openActiveUserHive(REGSAM access) {
    UserHive out{};
    DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId != 0xFFFFFFFF) {
        HANDLE tok = nullptr;
        if (WTSQueryUserToken(sessionId, &tok)) {
            if (ImpersonateLoggedOnUser(tok)) {
                HKEY userKey = nullptr;
                if (RegOpenCurrentUser(access, &userKey) == ERROR_SUCCESS && userKey) {
                    out.key = userKey;
                    out.owned = true;
                }
                RevertToSelf();
            }
            CloseHandle(tok);
        }
    }
    return out;
}

std::wstring read(const wchar_t* path, const wchar_t* field) {
    auto hive = openActiveUserHive(KEY_QUERY_VALUE);
    DWORD size = 0;
    if (RegGetValueW(hive.key, path, field, RRF_RT_REG_SZ, nullptr, nullptr, &size) != ERROR_SUCCESS || size == 0 || size > 65536) return {};
    std::wstring value(size / sizeof(wchar_t), L'\0');
    if (RegGetValueW(hive.key, path, field, RRF_RT_REG_SZ, nullptr, value.data(), &size) != ERROR_SUCCESS) return {};
    value.resize(wcsnlen(value.c_str(), value.size()));
    return value;
}
bool save(const wchar_t* path, const wchar_t* field, const std::wstring& value, std::string* err = nullptr) {
    auto hive = openActiveUserHive(KEY_SET_VALUE | KEY_CREATE_SUB_KEY);
    if (RegSetKeyValueW(hive.key, path, field, REG_SZ, value.c_str(), DWORD((value.size() + 1) * sizeof(wchar_t))) != ERROR_SUCCESS) {
        if (err) *err = "Failed to save user preference";
        return false;
    }
    return true;
}
bool removeValue(const wchar_t* path, const wchar_t* field) {
    auto hive = openActiveUserHive(KEY_SET_VALUE);
    LSTATUS st = RegDeleteKeyValueW(hive.key, path, field);
    return st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND;
}
std::wstring loginCommand() {
    auto dir = executableDirectory();
    if (dir.empty()) return {};
    return L"\"" + fs::join(dir, L"TailRemote.exe") + L"\" --tray";
}
void markLoginItemConfigured() {
    auto hive = openActiveUserHive(KEY_SET_VALUE | KEY_CREATE_SUB_KEY);
    DWORD one = 1;
    RegSetKeyValueW(hive.key, appUserKey, configuredLoginVal, REG_DWORD, &one, sizeof(one));
}
}
bool launchAtLogin() {
    auto cmd = loginCommand();
    return !cmd.empty() && _wcsicmp(read(run, L"TailRemote").c_str(), cmd.c_str()) == 0;
}
void ensureDefaultLaunchAtLogin() {
    auto hive = openActiveUserHive(KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_CREATE_SUB_KEY);
    DWORD configured = 0, size = sizeof(configured);
    if (RegGetValueW(hive.key, appUserKey, configuredLoginVal, RRF_RT_REG_DWORD,
                     nullptr, &configured, &size) == ERROR_SUCCESS && configured != 0) {
        return;
    }
    auto cmd = loginCommand();
    if (cmd.empty()) return;
    if (launchAtLogin() || save(run, L"TailRemote", cmd)) {
        DWORD one = 1;
        RegSetKeyValueW(hive.key, appUserKey, configuredLoginVal, REG_DWORD, &one, sizeof(one));
    }
}
std::string deviceName() {
    wchar_t buffer[256]{};
    DWORD n = ARRAYSIZE(buffer);
    if (GetComputerNameExW(ComputerNameDnsHostname, buffer, &n) && n > 0)
        return i18n::toUtf8(std::wstring(buffer, n));
    n = ARRAYSIZE(buffer);
    if (GetComputerNameW(buffer, &n) && n > 0)
        return i18n::toUtf8(std::wstring(buffer, n));
    return "This PC";
}
std::string deviceType() {
    static const std::string cached = []() -> std::string {
        const POWER_PLATFORM_ROLE role = PowerDeterminePlatformRoleEx(POWER_PLATFORM_ROLE_V2);
        return (role == PlatformRoleMobile || role == PlatformRoleSlate) ? "laptop" : "desktop";
    }();
    return cached;
}
std::string resolvedLanguage() {
    return i18n::detectSystemLanguage();
}
std::string skippedUpdateVersion() {
    auto doc = settings::read();
    if (auto v = doc["skippedUpdateVersion"]; v.isString())
        return v.str();
    return {};
}
std::string registryHost() {
    auto doc = settings::read();
    if (auto v = doc["registryHost"]; v.isString() && isValidRegistryHost(v.str()))
        return v.str();
    return "192.168.2.231";
}
int registryPort() {
    auto doc = settings::read();
    if (auto v = doc["registryPort"]; v.isInt() && v.i32() >= 1 && v.i32() <= 65535)
        return v.i32();
    return 8080;
}
bool registryEnabled() {
    auto doc = settings::read();
    if (auto v = doc["registryEnabled"]; v.isBool())
        return v.boolean();
    return true;
}
bool isValidRegistryHost(std::string_view host) {
    if (host.empty() || host.size() > 253) return false;
    if (host.front() == '.' || host.back() == '.') return false;
    for (unsigned char c : host) {
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '-';
        if (!ok) return false;
    }
    return true;
}

bool saveSettings(JsonVal settings, std::string* err) {
    if (auto login = settings["launchAtLogin"]; login.isBool()) {
        if (login.boolean()) {
            auto cmd = loginCommand();
            if (cmd.empty()) {
                if (err) *err = "Cannot resolve executable directory";
                return false;
            }
            if (!save(run, L"TailRemote", cmd, err)) return false;
        } else if (!removeValue(run, L"TailRemote")) {
            if (err) *err = "Could not disable login startup";
            return false;
        }
        markLoginItemConfigured();
    }
    bool hasRegistry = false;
    std::string regHost;
    int regPort = 0;
    bool regEnabled = true;
    if (auto v = settings["registryHost"]; v.isString()) {
        hasRegistry = true;
        regHost = v.str();
        if (!isValidRegistryHost(regHost)) {
            if (err) *err = "Invalid registry server host";
            return false;
        }
    }
    if (auto v = settings["registryPort"]; v.isInt()) {
        hasRegistry = true;
        regPort = v.i32();
        if (regPort < 1 || regPort > 65535) {
            if (err) *err = "Registry port must be between 1 and 65535";
            return false;
        }
    }
    if (auto v = settings["registryEnabled"]; v.isBool()) {
        hasRegistry = true;
        regEnabled = v.boolean();
    }
    if (hasRegistry) {
        const std::string host = settings["registryHost"].isString() ? regHost : registryHost();
        const int port = settings["registryPort"].isInt() ? regPort : registryPort();
        const bool enabled = settings["registryEnabled"].isBool() ? regEnabled : registryEnabled();
        if (!settings::update([&](MutJsonVal root) {
                root.set("registryHost", host)
                    .set("registryPort", port)
                    .set("registryEnabled", enabled);
            }, err)) {
            return false;
        }
    }
    auto skippedVal = settings["skippedUpdateVersion"];
    if (skippedVal.isString()) {
        if (!settings::update([&](MutJsonVal root) {
            auto v = skippedVal.str();
            if (v.empty()) root.erase("skippedUpdateVersion");
            else root.set("skippedUpdateVersion", v);
        }, err)) {
            return false;
        }
    }
    return true;
}
}
