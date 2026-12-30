#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Reports this host's Direct Network share URL (first LAN interface + token)
 * to the host registry, keyed by hostname: an existing entry with the same
 * name is PATCHed, otherwise a new entry is POSTed. Best-effort and
 * deduplicated per process: no-op when disabled, tokenless, interface-less,
 * or unchanged since the last successful report. Target comes from
 * TAILREMOTE_REGISTRY_URL, else persisted registryHost/registryPort/
 * registryEnabled settings (default http://192.168.2.231:8080). */
bool tr_direct_report_now(bool enabled, uint16_t port, const char *token);
void tr_direct_report_async(bool enabled, uint16_t port, const char *token);
