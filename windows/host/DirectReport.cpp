#include "DirectReport.h"
#include "HttpClient.h"
#include "I18n.h"
#include "Json.h"
#include "Tailnet.h"
#include <windows.h>
#include <mutex>
#include <thread>

namespace tv {
namespace {

std::mutex g_reportMu;
std::string g_lastReportedKey;

struct RegistryTarget {
    std::wstring host;
    uint16_t port = 80;
    bool secure = false;
};

bool parseRegistryTarget(RegistryTarget& out) {
    wchar_t buf[512]{};
    DWORD n = GetEnvironmentVariableW(L"TAILREMOTE_REGISTRY_URL", buf, ARRAYSIZE(buf));
    if (n == 0 || n >= ARRAYSIZE(buf)) {
        // Persisted UI settings (default 192.168.2.231:8080), plain HTTP.
        out.secure = false;
        out.port = static_cast<uint16_t>(registryPort());
        out.host = i18n::toWide(registryHost());
        return !out.host.empty() && registryEnabled();
    }
    std::wstring base(buf, n);
    while (!base.empty() && base.back() == L'/') base.pop_back();

    const std::wstring scheme = base.substr(0, base.find(L"://"));
    std::wstring rest;
    if (scheme == L"http") {
        out.secure = false;
        out.port = 80;
        rest = base.substr(scheme.size() + 3);
    } else if (scheme == L"https") {
        out.secure = true;
        out.port = 443;
        rest = base.substr(scheme.size() + 3);
    } else {
        return false;
    }
    // Strip any path; the API paths are appended below.
    auto slash = rest.find(L'/');
    if (slash != std::wstring::npos) rest = rest.substr(0, slash);
    auto colon = rest.rfind(L':');
    if (colon != std::wstring::npos) {
        out.host = rest.substr(0, colon);
        wchar_t* end = nullptr;
        unsigned long p = wcstoul(rest.c_str() + colon + 1, &end, 10);
        if (!end || *end != L'\0' || p < 1 || p > 65535) return false;
        out.port = static_cast<uint16_t>(p);
    } else {
        out.host = rest;
    }
    return !out.host.empty();
}

http::ClientResponse registryRequest(const RegistryTarget& target, const wchar_t* method,
                                     const wchar_t* path, const std::string& body) {
    http::RequestOptions opts;
    opts.method = method;
    opts.path = path;
    opts.secure = target.secure;
    opts.body = body;
    opts.headers = body.empty() ? L"Accept: application/json\r\n"
                                : L"Content-Type: application/json\r\n";
    opts.maxBytes = 1024 * 1024;
    return http::requestDirect(target.host.c_str(), target.port, opts, 2000, 2000, 3000, 5000);
}

std::string computerNameUtf8() {
    wchar_t buf[256]{};
    DWORD size = ARRAYSIZE(buf);
    if (!GetComputerNameW(buf, &size)) return {};
    return i18n::toUtf8(std::wstring(buf, size));
}

} // namespace

bool reportDirectShareNow(const DirectConfig& cfg) {
    if (!cfg.enabled || cfg.token.empty()) return false;
    auto ifaces = listDirectInterfaces();
    if (ifaces.empty()) return false;
    const std::string url = directShareURL(ifaces.front().address, cfg.port, cfg.token);
    const std::string name = computerNameUtf8();
    if (url.empty() || name.empty()) return false;

    const std::string key = name + "|" + url;
    {
        std::lock_guard lock(g_reportMu);
        if (key == g_lastReportedKey) return true;
    }

    RegistryTarget target;
    if (!parseRegistryTarget(target)) return false;

    std::string existingId;
    auto list = registryRequest(target, L"GET", L"/api/hosts", {});
    if (list.transportOk && list.status == 200) {
        auto doc = JsonDoc::parse(list.body);
        if (doc.isArray()) {
            doc.root().forEachArray([&](JsonVal entry) {
                if (entry.isObject() && entry.str("name") == name) existingId = entry.str("id");
            });
        }
    }

    auto payloadDoc = MutJsonDoc::object();
    payloadDoc.root().set("name", name).set("url", url);
    const std::string body = payloadDoc.dump();
    auto res = existingId.empty()
                   ? registryRequest(target, L"POST", L"/api/hosts", body)
                   : registryRequest(target, L"PATCH",
                                     (L"/api/hosts/" + i18n::toWide(existingId)).c_str(), body);
    if (!res.transportOk || (res.status != 200 && res.status != 201 && res.status != 204))
        return false;
    std::lock_guard lock(g_reportMu);
    g_lastReportedKey = key;
    return true;
}

void reportDirectShareAsync(const DirectConfig& cfg) {
    std::thread([cfg] { (void)reportDirectShareNow(cfg); }).detach();
}

} // namespace tv
