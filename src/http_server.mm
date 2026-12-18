#import <Foundation/Foundation.h>
#include "common.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sstream>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace mb {

namespace {

std::string docs_dir() {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (paths.count == 0) return "";
    return std::string(paths.firstObject.UTF8String);
}

bool safe_doc_path(const std::string &rel, std::string &out) {
    if (rel.empty() || rel.find("..") != std::string::npos) return false;
    std::string base = docs_dir();
    if (base.empty()) return false;
    out = base + "/" + rel;
    return true;
}

std::string api_files_list() {
    std::string base = docs_dir();
    if (base.empty()) return "{\"ok\":false,\"error\":\"no documents dir\"}";
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:[NSString stringWithUTF8String:base.c_str()] error:nil];
    std::ostringstream oss;
    oss << "{\"ok\":true,\"dir\":\"" << json_escape(base) << "\",\"files\":[";
    bool first = true;
    for (NSString *item in items) {
        if (!first) oss << ",";
        first = false;
        oss << "\"" << json_escape(item.UTF8String) << "\"";
    }
    oss << "]}";
    return oss.str();
}

std::string api_files_read(const std::string &query) {
    std::string full;
    if (!safe_doc_path(get_query_param(query, "name"), full))
        return "{\"ok\":false,\"error\":\"invalid filename\"}";
    NSData *data = [NSData dataWithContentsOfFile:[NSString stringWithUTF8String:full.c_str()]];
    if (!data) return "{\"ok\":false,\"error\":\"file not found\"}";
    std::string content(static_cast<const char *>(data.bytes), data.length);
    return "{\"ok\":true,\"content\":\"" + json_escape(content) + "\"}";
}

std::string api_files_write(const std::string &query, const std::string &body) {
    std::string full;
    if (!safe_doc_path(get_query_param(query, "name"), full))
        return "{\"ok\":false,\"error\":\"invalid filename\"}";
    NSData *data = [NSData dataWithBytes:body.data() length:body.size()];
    BOOL ok = [data writeToFile:[NSString stringWithUTF8String:full.c_str()] atomically:YES];
    if (!ok) return "{\"ok\":false,\"error\":\"write failed\"}";
    set_last_action("Saved file: " + get_query_param(query, "name"));
    return "{\"ok\":true,\"bytes\":" + std::to_string(body.size()) + "}";
}

std::string api_ping() {
    std::ostringstream oss;
    oss << "{\"ok\":true,\"version\":\"2.0\",\"pid\":" << getpid()
        << ",\"arch\":\"arm64\",\"ip\":\"" << json_escape(get_wifi_ip())
        << "\",\"http_port\":" << kHttpPort
        << ",\"ce_port\":" << kCePort
        << ",\"paused\":" << (state().game_paused.load() ? "true" : "false")
        << ",\"ce_connected\":" << (state().ce_connected.load() ? "true" : "false")
        << "}";
    return oss.str();
}

void send_http(int fd, int status, const std::string &body) {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << status << " OK\r\n"
        << "Content-Type: application/json\r\n"
        << "Access-Control-Allow-Origin: *\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    std::string resp = oss.str();
    send(fd, resp.data(), resp.size(), 0);
}

std::string route_request(const std::string &path, const std::string &query, const std::string &body) {
    state().last_ai_ms.store(now_ms());

    if (path == "/ping" || path == "/status") return api_ping();
    if (path == "/modules")            return api_modules(get_query_param(query, "filter"));
    if (path == "/regions")            return api_regions(query);
    if (path == "/read")               return api_read(query);
    if (path == "/batch_read")         return api_batch_read(query);
    if (path == "/write")              return api_write(query);
    if (path == "/write_vec3")         return api_write_vec3(query);
    if (path == "/pointer")            return api_pointer(query);

    if (path == "/scan/start")         return api_scan_start(query);
    if (path == "/scan/next")          return api_scan_next(query);
    if (path == "/scan/results")       return api_scan_results(query);
    if (path == "/scan/aob")           return api_scan_aob(query);
    if (path == "/scan/string")        return api_scan_string(query);
    if (path == "/scan/behavior")      return api_scan_behavior(query);

    if (path == "/pointer/scan")       return api_pointer_scan(query);
    if (path == "/snapshot/save")      return api_snapshot_save(query);
    if (path == "/snapshot/diff")      return api_snapshot_diff(query);

    if (path == "/pause")              return api_pause(query);
    if (path == "/resume")             return api_resume();
    if (path == "/panic")              return api_panic();

    if (path == "/freeze/add")         return api_freeze_add(query);
    if (path == "/freeze/toggle")      return api_freeze_toggle(query);
    if (path == "/freeze/remove")      return api_freeze_remove(query);
    if (path == "/freeze/list")        return api_freeze_list();

    if (path == "/rule/add")           return api_rule_add(query);
    if (path == "/rule/list")          return api_rule_list();
    if (path == "/rule/clear")         return api_rule_clear();

    if (path == "/watch/add")          return api_watch_add(query);
    if (path == "/watch/list")         return api_watch_list();
    if (path == "/watch/clear")        return api_watch_clear();

    if (path == "/dump/module")        return api_dump_module(query);

    if (path == "/il2cpp/status")      return api_il2cpp_status();
    if (path == "/il2cpp/classes")     return api_il2cpp_classes(query);
    if (path == "/il2cpp/inspect")     return api_il2cpp_inspect_class(query);
    if (path == "/il2cpp/find_objects")return api_il2cpp_find_objects(query);
    if (path == "/il2cpp/call")        return api_il2cpp_call(query);
    if (path == "/unity/timescale")    return api_unity_timescale(query);
    if (path == "/inspect/struct")     return api_inspect_struct(query);

    if (path == "/files/list")         return api_files_list();
    if (path == "/files/read")         return api_files_read(query);
    if (path == "/files/write")        return api_files_write(query, body);

    return "{\"ok\":false,\"error\":\"unknown endpoint\"}";
}

void *http_thread(void *) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return nullptr;
    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(kHttpPort);

    if (bind(srv, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0 || listen(srv, 16) < 0) {
        close(srv);
        return nullptr;
    }

    while (true) {
        int client = accept(srv, nullptr, nullptr);
        if (client < 0) continue;

        int nosig = 1;
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));

        if (!state().server_enabled.load()) {
            send_http(client, 503, "{\"ok\":false,\"error\":\"server disabled via HUD\"}");
            close(client);
            continue;
        }

        std::string raw;
        char buf[4096];
        ssize_t n = recv(client, buf, sizeof(buf), 0);
        if (n > 0) {
            raw.append(buf, static_cast<size_t>(n));
            size_t hdr_end = raw.find("\r\n\r\n");
            std::string body;
            if (hdr_end != std::string::npos) {
                body = raw.substr(hdr_end + 4);
                // Read remaining Content-Length if POST
                size_t cl_pos = raw.find("Content-Length:");
                if (cl_pos == std::string::npos) cl_pos = raw.find("content-length:");
                if (cl_pos != std::string::npos && cl_pos < hdr_end) {
                    size_t cl = static_cast<size_t>(strtoull(raw.c_str() + cl_pos + 15, nullptr, 10));
                    while (body.size() < cl && body.size() < 262144) {
                        ssize_t m = recv(client, buf, sizeof(buf), 0);
                        if (m <= 0) break;
                        body.append(buf, static_cast<size_t>(m));
                    }
                }
            }

            size_t eol = raw.find("\r\n");
            std::string first_line = (eol != std::string::npos) ? raw.substr(0, eol) : raw;
            size_t sp1 = first_line.find(' ');
            size_t sp2 = (sp1 != std::string::npos) ? first_line.find(' ', sp1 + 1) : std::string::npos;
            std::string target = (sp1 != std::string::npos && sp2 != std::string::npos)
                                     ? first_line.substr(sp1 + 1, sp2 - sp1 - 1)
                                     : "/";
            std::string path = target, query;
            size_t qpos = target.find('?');
            if (qpos != std::string::npos) {
                path = target.substr(0, qpos);
                query = target.substr(qpos + 1);
            }

            std::string resp = route_request(path, query, body);
            send_http(client, 200, resp);
        }
        close(client);
    }
    return nullptr;
}

} // namespace

void http_server_start() {
    pthread_t tid;
    pthread_create(&tid, nullptr, http_thread, nullptr);
    pthread_detach(tid);
}

// ---------------- Dylib Entry Point ----------------
__attribute__((constructor))
static void membridge_v2_entry() {
    mem_engine_start();
    il2cpp_init();
    http_server_start();
    ce_server_start();
    hud_overlay_start();
}

} // namespace mb
