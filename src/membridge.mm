#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <errno.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr uint16_t kListenPort = 19842;
constexpr size_t kMaxReadSize = 65536;
constexpr size_t kMaxScanResults = 256;

std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

std::string to_hex_u64(uint64_t v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return std::string(buf);
}

std::string bytes_to_hex(const uint8_t *data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = kHex[(data[i] >> 4) & 0xF];
        out[i * 2 + 1] = kHex[data[i] & 0xF];
    }
    return out;
}

bool hex_to_bytes(const std::string &hex, std::vector<uint8_t> &out) {
    std::string clean;
    clean.reserve(hex.size());
    for (char c : hex) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        clean.push_back(c);
    }
    if (clean.empty() || (clean.size() % 2) != 0) return false;
    out.clear();
    out.reserve(clean.size() / 2);
    for (size_t i = 0; i < clean.size(); i += 2) {
        char pair[3] = {clean[i], clean[i + 1], '\0'};
        char *end = nullptr;
        unsigned long val = strtoul(pair, &end, 16);
        if (end != pair + 2) return false;
        out.push_back(static_cast<uint8_t>(val));
    }
    return true;
}

bool parse_u64(const std::string &s, uint64_t &out) {
    if (s.empty()) return false;
    char *end = nullptr;
    errno = 0;
    unsigned long long v = strtoull(s.c_str(), &end, 0);
    if (errno != 0 || end == s.c_str() || *end != '\0') return false;
    out = static_cast<uint64_t>(v);
    return true;
}

std::string get_query_param(const std::string &query, const std::string &key) {
    size_t pos = 0;
    while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        if (amp == std::string::npos) amp = query.size();
        size_t eq = query.find('=', pos);
        if (eq != std::string::npos && eq < amp) {
            if (query.compare(pos, eq - pos, key) == 0) {
                return query.substr(eq + 1, amp - (eq + 1));
            }
        }
        pos = amp + 1;
    }
    return "";
}

bool safe_read(uint64_t addr, void *dst, size_t size) {
    if (addr == 0 || size == 0) return false;
    vm_size_t out_size = 0;
    kern_return_t kr = vm_read_overwrite(
        mach_task_self(),
        static_cast<vm_address_t>(addr),
        static_cast<vm_size_t>(size),
        reinterpret_cast<vm_address_t>(dst),
        &out_size
    );
    return (kr == KERN_SUCCESS && out_size == size);
}

std::string handle_ping() {
    std::ostringstream oss;
    oss << "{\"ok\":true,\"pid\":" << getpid() << ",\"arch\":\"arm64\",\"port\":" << kListenPort << "}";
    return oss.str();
}

std::string handle_modules() {
    uint32_t count = _dyld_image_count();
    std::ostringstream oss;
    oss << "{\"ok\":true,\"count\":" << count << ",\"modules\":[";
    for (uint32_t i = 0; i < count; ++i) {
        const char *name = _dyld_get_image_name(i);
        const struct mach_header *hdr = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (i > 0) oss << ",";
        oss << "{\"index\":" << i
            << ",\"name\":\"" << json_escape(name ? name : "") << "\""
            << ",\"base\":\"" << to_hex_u64(reinterpret_cast<uint64_t>(hdr)) << "\""
            << ",\"slide\":\"" << to_hex_u64(static_cast<uint64_t>(slide)) << "\"}";
    }
    oss << "]}";
    return oss.str();
}

std::string handle_regions() {
    std::ostringstream oss;
    oss << "{\"ok\":true,\"regions\":[";
    vm_address_t address = 0;
    vm_size_t size = 0;
    uint32_t depth = 1;
    bool first = true;
    int guard = 0;

    while (guard++ < 4096) {
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = vm_region_recurse_64(
            mach_task_self(), &address, &size, &depth,
            reinterpret_cast<vm_region_recurse_info_t>(&info), &count
        );
        if (kr != KERN_SUCCESS) break;

        if (info.is_submap) {
            depth++;
            continue;
        }

        char prot[4] = {
            (info.protection & VM_PROT_READ) ? 'r' : '-',
            (info.protection & VM_PROT_WRITE) ? 'w' : '-',
            (info.protection & VM_PROT_EXECUTE) ? 'x' : '-',
            '\0'
        };

        if (!first) oss << ",";
        first = false;
        oss << "{\"start\":\"" << to_hex_u64(address) << "\""
            << ",\"size\":" << static_cast<uint64_t>(size)
            << ",\"prot\":\"" << prot << "\"}";

        if (address + size < address) break;
        address += size;
    }
    oss << "]}";
    return oss.str();
}

std::string handle_read(const std::string &query) {
    uint64_t addr = 0;
    uint64_t size = 64;
    if (!parse_u64(get_query_param(query, "addr"), addr)) {
        return "{\"ok\":false,\"error\":\"invalid addr\"}";
    }
    std::string size_str = get_query_param(query, "size");
    if (!size_str.empty() && !parse_u64(size_str, size)) {
        return "{\"ok\":false,\"error\":\"invalid size\"}";
    }
    if (size == 0 || size > kMaxReadSize) {
        return "{\"ok\":false,\"error\":\"size out of range (1..65536)\"}";
    }

    std::vector<uint8_t> buf(size);
    if (!safe_read(addr, buf.data(), size)) {
        return "{\"ok\":false,\"error\":\"vm_read_overwrite failed\"}";
    }

    std::ostringstream oss;
    oss << "{\"ok\":true,\"addr\":\"" << to_hex_u64(addr) << "\""
        << ",\"size\":" << size
        << ",\"hex\":\"" << bytes_to_hex(buf.data(), size) << "\"}";
    return oss.str();
}

std::string handle_pointer(const std::string &query) {
    uint64_t base = 0;
    if (!parse_u64(get_query_param(query, "base"), base)) {
        return "{\"ok\":false,\"error\":\"invalid base\"}";
    }
    std::string offsets_str = get_query_param(query, "offsets");
    std::vector<uint64_t> offsets;
    size_t pos = 0;
    while (pos < offsets_str.size()) {
        size_t comma = offsets_str.find(',', pos);
        if (comma == std::string::npos) comma = offsets_str.size();
        uint64_t off = 0;
        if (!parse_u64(offsets_str.substr(pos, comma - pos), off)) {
            return "{\"ok\":false,\"error\":\"invalid offset in list\"}";
        }
        offsets.push_back(off);
        pos = comma + 1;
    }

    uint64_t curr = base;
    std::ostringstream hops;
    hops << "[";
    for (size_t i = 0; i < offsets.size(); ++i) {
        uint64_t ptr = 0;
        if (!safe_read(curr, &ptr, sizeof(ptr))) {
            return "{\"ok\":false,\"error\":\"deref failed\",\"failed_at\":\"" + to_hex_u64(curr) + "\"}";
        }
        curr = ptr + offsets[i];
        if (i > 0) hops << ",";
        hops << "\"" << to_hex_u64(curr) << "\"";
    }
    hops << "]";

    std::ostringstream oss;
    oss << "{\"ok\":true,\"final\":\"" << to_hex_u64(curr) << "\",\"hops\":" << hops.str() << "}";
    return oss.str();
}

std::string handle_write(const std::string &query) {
    uint64_t addr = 0;
    if (!parse_u64(get_query_param(query, "addr"), addr)) {
        return "{\"ok\":false,\"error\":\"invalid addr\"}";
    }
    std::vector<uint8_t> bytes;
    if (!hex_to_bytes(get_query_param(query, "hex"), bytes) || bytes.size() > 4096) {
        return "{\"ok\":false,\"error\":\"invalid hex\"}";
    }

    kern_return_t kr = vm_write(
        mach_task_self(),
        static_cast<vm_address_t>(addr),
        reinterpret_cast<vm_offset_t>(bytes.data()),
        static_cast<mach_msg_type_number_t>(bytes.size())
    );
    if (kr != KERN_SUCCESS) {
        std::ostringstream oss;
        oss << "{\"ok\":false,\"error\":\"vm_write failed (page may not be writable)\",\"kr\":" << kr << "}";
        return oss.str();
    }
    return "{\"ok\":true,\"written\":" + std::to_string(bytes.size()) + "}";
}

std::string handle_scan(const std::string &query) {
    std::vector<uint8_t> needle;
    if (!hex_to_bytes(get_query_param(query, "hex"), needle) || needle.empty() || needle.size() > 256) {
        return "{\"ok\":false,\"error\":\"invalid hex pattern\"}";
    }
    bool writable_only = (get_query_param(query, "writable") == "1");
    uint64_t max_res = 64;
    std::string max_str = get_query_param(query, "max");
    if (!max_str.empty()) parse_u64(max_str, max_res);
    if (max_res == 0 || max_res > kMaxScanResults) max_res = kMaxScanResults;

    std::vector<uint64_t> matches;
    vm_address_t address = 0;
    vm_size_t size = 0;
    uint32_t depth = 1;
    std::vector<uint8_t> chunk(65536);
    int guard = 0;

    while (guard++ < 4096 && matches.size() < max_res) {
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = vm_region_recurse_64(
            mach_task_self(), &address, &size, &depth,
            reinterpret_cast<vm_region_recurse_info_t>(&info), &count
        );
        if (kr != KERN_SUCCESS) break;
        if (info.is_submap) { depth++; continue; }

        bool readable = (info.protection & VM_PROT_READ) != 0;
        bool writable = (info.protection & VM_PROT_WRITE) != 0;
        if (readable && (!writable_only || writable) && size >= needle.size()) {
            vm_size_t offset = 0;
            while (offset < size && matches.size() < max_res) {
                size_t to_read = (size - offset > chunk.size()) ? chunk.size() : static_cast<size_t>(size - offset);
                if (safe_read(address + offset, chunk.data(), to_read) && to_read >= needle.size()) {
                    for (size_t i = 0; i <= to_read - needle.size(); ++i) {
                        if (memcmp(chunk.data() + i, needle.data(), needle.size()) == 0) {
                            matches.push_back(address + offset + i);
                            if (matches.size() >= max_res) break;
                        }
                    }
                }
                if (to_read <= needle.size()) break;
                offset += (to_read - needle.size() + 1);
            }
        }

        if (address + size < address) break;
        address += size;
    }

    std::ostringstream oss;
    oss << "{\"ok\":true,\"count\":" << matches.size() << ",\"matches\":[";
    for (size_t i = 0; i < matches.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << to_hex_u64(matches[i]) << "\"";
    }
    oss << "]}";
    return oss.str();
}

void send_http_json(int fd, int status, const std::string &body) {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << status << " OK\r\n"
        << "Content-Type: application/json\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    std::string resp = oss.str();
    send(fd, resp.data(), resp.size(), 0);
}

void *server_thread(void *) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return nullptr;

    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(kListenPort);

    if (bind(srv, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        close(srv);
        return nullptr;
    }
    if (listen(srv, 8) < 0) {
        close(srv);
        return nullptr;
    }

    while (true) {
        int client = accept(srv, nullptr, nullptr);
        if (client < 0) continue;

        char req[4096];
        ssize_t n = recv(client, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            std::string first_line(req);
            size_t eol = first_line.find("\r\n");
            if (eol != std::string::npos) first_line.resize(eol);

            size_t sp1 = first_line.find(' ');
            size_t sp2 = (sp1 != std::string::npos) ? first_line.find(' ', sp1 + 1) : std::string::npos;
            std::string target = (sp1 != std::string::npos && sp2 != std::string::npos)
                                     ? first_line.substr(sp1 + 1, sp2 - sp1 - 1)
                                     : "/";

            std::string path = target;
            std::string query;
            size_t qpos = target.find('?');
            if (qpos != std::string::npos) {
                path = target.substr(0, qpos);
                query = target.substr(qpos + 1);
            }

            std::string body;
            if (path == "/ping")         body = handle_ping();
            else if (path == "/modules") body = handle_modules();
            else if (path == "/regions") body = handle_regions();
            else if (path == "/read")    body = handle_read(query);
            else if (path == "/pointer") body = handle_pointer(query);
            else if (path == "/write")   body = handle_write(query);
            else if (path == "/scan")    body = handle_scan(query);
            else body = "{\"ok\":false,\"error\":\"unknown endpoint\"}";

            send_http_json(client, 200, body);
        }
        close(client);
    }
    return nullptr;
}

__attribute__((constructor))
static void membridge_init() {
    pthread_t tid;
    pthread_create(&tid, nullptr, server_thread, nullptr);
    pthread_detach(tid);
}

}  // namespace
