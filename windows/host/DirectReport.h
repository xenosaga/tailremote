#pragma once
#include "DirectNetwork.h"
#include <string>

namespace tv {

// Reports this host's Direct Network share URL (first LAN interface + passcode)
// to the LAN host registry, keyed by computer name: an existing entry with the
// same name is PATCHed, otherwise a new entry is POSTed. Best-effort and
// deduplicated: no-op when disabled, tokenless, interface-less, or unchanged
// since the last successful report. Default base URL is
// http://192.168.2.231:8080 (override with TAILREMOTE_REGISTRY_URL).
void reportDirectShareAsync(const DirectConfig& cfg);
bool reportDirectShareNow(const DirectConfig& cfg);

} // namespace tv
