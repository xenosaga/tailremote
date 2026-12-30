#include "host/tr_direct_report.h"

#include "host/tr_host.h"
#include "tr_json.h"
#include "tr_settings.h"
#include "tr_tailscale.h"
#include "util/tr_curl.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    char host[512];
    uint16_t port;
    bool secure;
} registry_target_t;

static pthread_mutex_t g_report_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_last_reported_key[512];

static bool parse_registry_target(registry_target_t *out) {
    memset(out, 0, sizeof(*out));
    const char *env = getenv("TAILREMOTE_REGISTRY_URL");
    if (env && env[0]) {
        char base[512];
        snprintf(base, sizeof(base), "%s", env);
        size_t len = strlen(base);
        while (len > 0 && base[len - 1] == '/') base[--len] = '\0';
        const char *sep = strstr(base, "://");
        if (!sep) return false;
        size_t scheme_len = (size_t)(sep - base);
        char rest[512];
        if (strncmp(base, "http", scheme_len) == 0 && scheme_len == 4) {
            out->secure = false;
            out->port = 80;
        } else if (strncmp(base, "https", scheme_len) == 0 && scheme_len == 5) {
            out->secure = true;
            out->port = 443;
        } else {
            return false;
        }
        snprintf(rest, sizeof(rest), "%s", sep + 3);
        char *slash = strchr(rest, '/');
        if (slash) *slash = '\0';
        char *colon = strrchr(rest, ':');
        if (colon) {
            *colon = '\0';
            char *end = NULL;
            long p = strtol(colon + 1, &end, 10);
            if (!end || *end != '\0' || p < 1 || p > 65535) return false;
            out->port = (uint16_t)p;
        }
        if (!rest[0] || strlen(rest) >= sizeof(out->host)) return false;
        snprintf(out->host, sizeof(out->host), "%s", rest);
        return true;
    }
    /* Persisted settings (default 192.168.2.231:8080), plain HTTP. */
    tr_registry_settings_t cfg;
    tr_settings_load_registry(&cfg);
    if (!cfg.enabled || !tr_settings_is_valid_registry_host(cfg.host)) return false;
    snprintf(out->host, sizeof(out->host), "%s", cfg.host);
    out->port = (uint16_t)cfg.port;
    out->secure = false;
    return true;
}

static bool registry_request(const registry_target_t *target, const char *method,
                             const char *path, const char *body, char *resp_buf,
                             size_t resp_cap, long *code_out) {
    const tr_curl_api_t *curl = tr_curl_get();
    if (!curl || !target || !method || !path) return false;
    void *easy = curl->easy_init();
    if (!easy) return false;
    char url[768];
    snprintf(url, sizeof(url), "%s://%s:%u%s", target->secure ? "https" : "http",
             target->host, (unsigned)target->port, path);
    tr_curl_buf_t resp = { .buf = resp_buf, .cap = resp_cap, .len = 0 };
    if (resp_buf) resp_buf[0] = '\0';
    void *hdrs = NULL;
    (void)curl->easy_setopt(easy, TR_CURLOPT_URL, url);
    (void)curl->easy_setopt(easy, TR_CURLOPT_PROXY, "");
    (void)curl->easy_setopt(easy, TR_CURLOPT_NOSIGNAL, 1L);
    (void)curl->easy_setopt(easy, TR_CURLOPT_TIMEOUT_MS, 3000L);
    (void)curl->easy_setopt(easy, TR_CURLOPT_CONNECTTIMEOUT_MS, 2000L);
    (void)curl->easy_setopt(easy, TR_CURLOPT_WRITEFUNCTION, tr_curl_write_buf_cb);
    (void)curl->easy_setopt(easy, TR_CURLOPT_WRITEDATA, &resp);
    if (body && body[0]) {
        (void)curl->easy_setopt(easy, TR_CURLOPT_POST, 1L);
        (void)curl->easy_setopt(easy, TR_CURLOPT_CUSTOMREQUEST, method);
        (void)curl->easy_setopt(easy, TR_CURLOPT_POSTFIELDS, body);
        (void)curl->easy_setopt(easy, TR_CURLOPT_POSTFIELDSIZE, (long)strlen(body));
        hdrs = curl->slist_append(hdrs, "Content-Type: application/json\r\n");
        (void)curl->easy_setopt(easy, TR_CURLOPT_HTTPHEADER, hdrs);
    } else {
        hdrs = curl->slist_append(hdrs, "Accept: application/json\r\n");
        (void)curl->easy_setopt(easy, TR_CURLOPT_HTTPHEADER, hdrs);
    }
    bool ok = curl->easy_perform(easy) == 0;
    if (ok && code_out) (void)curl->easy_getinfo(easy, TR_CURLINFO_RESPONSE_CODE, code_out);
    if (hdrs) curl->slist_free_all(hdrs);
    curl->easy_cleanup(easy);
    return ok;
}

static bool is_excluded_ipv4(const char *ip) {
    unsigned char a = 0, b = 0;
    if (sscanf(ip, "%hhu.%hhu.", &a, &b) != 2) return true;
    if (a == 0 || a == 127 || a >= 224) return true;      /* unspecified, loopback, multicast */
    if (a == 169 && b == 254) return true;                /* link-local */
    if (a == 198 && (b == 18 || b == 19)) return true;    /* benchmark */
    return false;
}

static bool first_lan_ipv4(char *out, size_t cap) {
    char ips[8][64];
    size_t n = tr_tailscale_local_ipv4s(ips, 8);
    for (size_t i = 0; i < n; ++i) {
        if (!is_excluded_ipv4(ips[i])) {
            snprintf(out, cap, "%s", ips[i]);
            return true;
        }
    }
    return false;
}

static bool computer_name(char *out, size_t cap) {
    char buf[256];
    if (gethostname(buf, sizeof(buf)) != 0 || !buf[0]) return false;
    buf[sizeof(buf) - 1] = '\0';
    char *dot = strchr(buf, '.');
    if (dot) *dot = '\0';
    if (!buf[0] || strlen(buf) >= cap) return false;
    snprintf(out, cap, "%s", buf);
    return true;
}

bool tr_direct_report_now(bool enabled, uint16_t port, const char *token) {
    if (!enabled || port == 0 || !token || !token[0]) return false;
    char ip[64];
    char url[320];
    char name[256];
    if (!first_lan_ipv4(ip, sizeof(ip)) || !computer_name(name, sizeof(name))) return false;
    tr_host_format_direct_share_url(ip, port, token, url, sizeof(url));
    if (!url[0]) return false;

    char key[512];
    snprintf(key, sizeof(key), "%s|%s", name, url);
    pthread_mutex_lock(&g_report_mu);
    bool already = strcmp(key, g_last_reported_key) == 0;
    pthread_mutex_unlock(&g_report_mu);
    if (already) return true;

    registry_target_t target;
    if (!parse_registry_target(&target)) return false;

    char resp[1024 * 1024];
    long code = 0;
    char existing_id[256] = {0};
    if (registry_request(&target, "GET", "/api/hosts", NULL, resp, sizeof(resp), &code) && code == 200) {
        tr_jv_t *root = tr_json_parse(resp, strlen(resp));
        if (tr_jv_is_arr(root)) {
            size_t n = tr_jv_len(root);
            for (size_t i = 0; i < n && !existing_id[0]; ++i) {
                const tr_jv_t *entry = tr_jv_at(root, i);
                const char *entry_name = tr_jv_str(tr_jv_get(entry, "name"), NULL);
                const char *entry_id = tr_jv_str(tr_jv_get(entry, "id"), NULL);
                if (entry_name && strcmp(entry_name, name) == 0 && entry_id && entry_id[0]) {
                    snprintf(existing_id, sizeof(existing_id), "%s", entry_id);
                }
            }
        }
        tr_json_free(root);
    }

    tr_jb_t jb;
    tr_jb_init(&jb, 256);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "name", name);
    tr_jb_kv_str(&jb, "url", url);
    tr_jb_obj_end(&jb);
    size_t body_len = 0;
    char *body = tr_jb_take(&jb, &body_len);
    if (!body) return false;

    char path[768];
    bool is_patch = existing_id[0] != '\0';
    if (is_patch) snprintf(path, sizeof(path), "/api/hosts/%s", existing_id);
    else snprintf(path, sizeof(path), "/api/hosts");
    code = 0;
    bool ok = registry_request(&target, is_patch ? "PATCH" : "POST", path, body, NULL, 0, &code);
    free(body);
    if (!ok || (code != 200 && code != 201 && code != 204)) return false;
    pthread_mutex_lock(&g_report_mu);
    snprintf(g_last_reported_key, sizeof(g_last_reported_key), "%s", key);
    pthread_mutex_unlock(&g_report_mu);
    return true;
}

typedef struct {
    bool enabled;
    uint16_t port;
    char token[65];
} report_job_t;

static void *report_thread_main(void *arg) {
    report_job_t *job = (report_job_t *)arg;
    (void)tr_direct_report_now(job->enabled, job->port, job->token);
    free(job);
    return NULL;
}

void tr_direct_report_async(bool enabled, uint16_t port, const char *token) {
    if (!enabled || port == 0 || !token || !token[0]) return;
    report_job_t *job = (report_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->enabled = enabled;
    job->port = port;
    snprintf(job->token, sizeof(job->token), "%s", token);
    pthread_t th;
    if (pthread_create(&th, NULL, report_thread_main, job) != 0) {
        free(job);
        return;
    }
    pthread_detach(th);
}
