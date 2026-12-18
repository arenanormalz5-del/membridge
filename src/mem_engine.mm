#import <Foundation/Foundation.h>
#include "common.h"

#include <arpa/inet.h>
#include <chrono>
#include <cmath>
#include <errno.h>
#include <ifaddrs.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <net/if.h>
#include <pthread.h>
#include <sstream>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <unordered_map>

namespace mb {

static SharedState g_state;
SharedState &state() { return g_state; }

// Internal scan & snapshot states
static std::mutex g_scan_mtx;
static ValType g_scan_type = ValType::F32;
static std::vector<uint64_t> g_scan_addrs;
static std::vector<double> g_scan_vals;

static std::mutex g_snap_mtx;
static uint64_t g_snap_addr = 0;
static std::vector<uint8_t> g_snap_bytes;

static std::mutex g_pause_mtx;
static std::vector<thread_t> g_suspended_threads;

// ---------------- Utilities ----------------

uint64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

void set_last_action(const std::string &msg) {
    std::lock_guard<std::mutex> lk(g_state.status_mtx);
    g_state.last_action = msg;
}

std::string get_last_action() {
    std::lock_guard<std::mutex> lk(g_state.status_mtx);
    return g_state.last_action;
}

std::string get_wifi_ip() {
    struct ifaddrs *ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr) return "0.0.0.0";
    std::string result = "0.0.0.0";
    for (struct ifaddrs *ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
        char buf[INET_ADDRSTRLEN] = {};
        auto *sa = reinterpret_cast<sockaddr_in *>(ifa->ifa_addr);
        if (inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf))) {
            std::string name(ifa->ifa_name ? ifa->ifa_name : "");
            result = buf;
            if (name == "en0") break; // Prefer Wi-Fi
        }
    }
    freeifaddrs(ifaddr);
    return result;
}

std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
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
    std::string out(len * 2, '0');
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

bool parse_double(const std::string &s, double &out) {
    if (s.empty()) return false;
    char *end = nullptr;
    errno = 0;
    double v = strtod(s.c_str(), &end);
    if (errno != 0 || end == s.c_str() || *end != '\0') return false;
    out = v;
    return true;
}

ValType parse_val_type(const std::string &s) {
    if (s == "i32" || s == "int32" || s == "4") return ValType::I32;
    if (s == "i64" || s == "int64" || s == "8") return ValType::I64;
    if (s == "f64" || s == "double") return ValType::F64;
    if (s == "bytes" || s == "hex") return ValType::BYTES;
    return ValType::F32;
}

size_t type_size(ValType t) {
    switch (t) {
        case ValType::I32: return 4;
        case ValType::F32: return 4;
        case ValType::I64: return 8;
        case ValType::F64: return 8;
        default: return 4;
    }
}

std::vector<uint8_t> encode_value(ValType t, double v) {
    std::vector<uint8_t> out(type_size(t), 0);
    if (t == ValType::I32) {
        int32_t x = static_cast<int32_t>(v);
        memcpy(out.data(), &x, 4);
    } else if (t == ValType::I64) {
        int64_t x = static_cast<int64_t>(v);
        memcpy(out.data(), &x, 8);
    } else if (t == ValType::F64) {
        memcpy(out.data(), &v, 8);
    } else {
        float x = static_cast<float>(v);
        memcpy(out.data(), &x, 4);
    }
    return out;
}

double decode_value(ValType t, const uint8_t *buf) {
    if (t == ValType::I32) {
        int32_t x = 0; memcpy(&x, buf, 4); return static_cast<double>(x);
    } else if (t == ValType::I64) {
        int64_t x = 0; memcpy(&x, buf, 8); return static_cast<double>(x);
    } else if (t == ValType::F64) {
        double x = 0; memcpy(&x, buf, 8); return x;
    } else {
        float x = 0; memcpy(&x, buf, 4); return static_cast<double>(x);
    }
}

std::string url_decode(const std::string &s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            char hex[3] = {s[i + 1], s[i + 2], '\0'};
            char *end = nullptr;
            unsigned long v = strtoul(hex, &end, 16);
            if (end == hex + 2) {
                out.push_back(static_cast<char>(v));
                i += 2;
                continue;
            }
        } else if (s[i] == '+') {
            out.push_back(' ');
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string get_query_param(const std::string &query, const std::string &key) {
    size_t pos = 0;
    while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        if (amp == std::string::npos) amp = query.size();
        size_t eq = query.find('=', pos);
        if (eq != std::string::npos && eq < amp) {
            if (query.compare(pos, eq - pos, key) == 0) {
                return url_decode(query.substr(eq + 1, amp - (eq + 1)));
            }
        }
        pos = amp + 1;
    }
    return "";
}

// ---------------- Core Mach VM ----------------

bool safe_read(uint64_t addr, void *dst, size_t size) {
    if (addr < 0x10000 || size == 0) return false;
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

bool safe_write(uint64_t addr, const void *src, size_t size) {
    if (addr < 0x10000 || size == 0) return false;
    kern_return_t kr = vm_write(
        mach_task_self(),
        static_cast<vm_address_t>(addr),
        reinterpret_cast<vm_offset_t>(src),
        static_cast<mach_msg_type_number_t>(size)
    );
    return (kr == KERN_SUCCESS);
}

std::vector<RegionInfo> enumerate_regions(uint64_t min_addr, uint64_t max_addr, bool rw_only, uint64_t min_size) {
    std::vector<RegionInfo> out;
    vm_address_t address = static_cast<vm_address_t>(min_addr);
    vm_size_t size = 0;
    uint32_t depth = 1;

    while (true) {
        if (max_addr > 0 && address >= max_addr) break;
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

        bool r = (info.protection & VM_PROT_READ) != 0;
        bool w = (info.protection & VM_PROT_WRITE) != 0;
        bool x = (info.protection & VM_PROT_EXECUTE) != 0;

        if ((!rw_only || (r && w)) && size >= min_size && (max_addr == 0 || address < max_addr)) {
            RegionInfo ri;
            ri.start = static_cast<uint64_t>(address);
            ri.size = static_cast<uint64_t>(size);
            ri.prot = (r ? 1 : 0) | (w ? 2 : 0) | (x ? 4 : 0);
            ri.prot_str = std::string(1, r ? 'r' : '-') + (w ? 'w' : '-') + (x ? 'x' : '-');
            out.push_back(std::move(ri));
        }

        if (address + size <= address) break;
        address += size;
    }
    return out;
}

// ---------------- Background Worker (Freeze, Rules, Watchdog, Telemetry) ----------------

static bool eval_op(const std::string &op, double cur, double thr) {
    if (op == "<")  return cur < thr;
    if (op == "<=") return cur <= thr;
    if (op == ">")  return cur > thr;
    if (op == ">=") return cur >= thr;
    if (op == "==") return std::fabs(cur - thr) < 1e-4;
    if (op == "!=") return std::fabs(cur - thr) >= 1e-4;
    return false;
}

static void *worker_thread(void *) {
    while (true) {
        usleep(50000); // 50 ms tick

        // 1. Auto-Resume Watchdog
        if (g_state.game_paused.load()) {
            uint64_t dl = g_state.pause_deadline_ms.load();
            if (dl > 0 && now_ms() >= dl) {
                api_resume();
                set_last_action("Watchdog: Auto-Resumed");
            }
        }

        // 2. Apply Freezes
        {
            std::lock_guard<std::mutex> lk(g_state.freeze_mtx);
            for (const auto &f : g_state.freezes) {
                if (f.enabled && !f.bytes.empty()) {
                    safe_write(f.addr, f.bytes.data(), f.bytes.size());
                }
            }
        }

        // 3. Apply Rules
        {
            std::lock_guard<std::mutex> lk(g_state.rule_mtx);
            for (const auto &r : g_state.rules) {
                if (!r.enabled) continue;
                uint8_t buf[8] = {};
                if (safe_read(r.addr, buf, type_size(r.type))) {
                    double cur = decode_value(r.type, buf);
                    if (eval_op(r.op, cur, r.threshold)) {
                        auto wb = encode_value(r.type, r.write_val);
                        safe_write(r.addr, wb.data(), wb.size());
                    }
                }
            }
        }

        // 4. Update Live Watches
        {
            std::lock_guard<std::mutex> lk(g_state.watch_mtx);
            for (auto &w : g_state.watches) {
                uint8_t buf[8] = {};
                if (safe_read(w.addr, buf, type_size(w.type))) {
                    double v = decode_value(w.type, buf);
                    char num[32];
                    snprintf(num, sizeof(num), "%.3f", v);
                    std::string sv(num);
                    if (sv != w.last_val) {
                        w.last_val = sv;
                        std::string entry = std::to_string(now_ms()) + ":" + w.label + "=" + sv;
                        g_state.telemetry_log.push_back(entry);
                        if (g_state.telemetry_log.size() > 200) {
                            g_state.telemetry_log.erase(g_state.telemetry_log.begin());
                        }
                    }
                }
            }
        }
    }
    return nullptr;
}

void mem_engine_start() {
    pthread_t tid;
    pthread_create(&tid, nullptr, worker_thread, nullptr);
    pthread_detach(tid);
}

// ---------------- HTTP Endpoint Implementations ----------------

std::string api_modules(const std::string &filter) {
    uint32_t count = _dyld_image_count();
    std::ostringstream oss;
    oss << "{\"ok\":true,\"modules\":[";
    bool first = true;
    for (uint32_t i = 0; i < count; ++i) {
        const char *cname = _dyld_get_image_name(i);
        std::string name = cname ? cname : "";
        if (!filter.empty()) {
            std::string nl = name, fl = filter;
            for (auto &c : nl) c = static_cast<char>(tolower(c));
            for (auto &c : fl) c = static_cast<char>(tolower(c));
            if (nl.find(fl) == std::string::npos) continue;
        }
        const struct mach_header *hdr = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (!first) oss << ",";
        first = false;
        oss << "{\"index\":" << i
            << ",\"name\":\"" << json_escape(name) << "\""
            << ",\"base\":\"" << to_hex_u64(reinterpret_cast<uint64_t>(hdr)) << "\""
            << ",\"slide\":\"" << to_hex_u64(static_cast<uint64_t>(slide)) << "\"}";
    }
    oss << "]}";
    return oss.str();
}

std::string api_regions(const std::string &query) {
    uint64_t start = 0, end = 0, min_size = 0, limit = 2000;
    parse_u64(get_query_param(query, "start"), start);
    parse_u64(get_query_param(query, "end"), end);
    parse_u64(get_query_param(query, "min_size"), min_size);
    parse_u64(get_query_param(query, "limit"), limit);
    bool rw = (get_query_param(query, "prot") == "rw" || get_query_param(query, "rw") == "1");

    auto regs = enumerate_regions(start, end, rw, min_size);
    std::ostringstream oss;
    oss << "{\"ok\":true,\"total\":" << regs.size() << ",\"regions\":[";
    size_t n = (limit > 0 && regs.size() > limit) ? static_cast<size_t>(limit) : regs.size();
    for (size_t i = 0; i < n; ++i) {
        if (i > 0) oss << ",";
        oss << "{\"start\":\"" << to_hex_u64(regs[i].start) << "\""
            << ",\"size\":" << regs[i].size
            << ",\"prot\":\"" << regs[i].prot_str << "\"}";
    }
    oss << "]}";
    return oss.str();
}

std::string api_read(const std::string &query) {
    uint64_t addr = 0, size = 64;
    if (!parse_u64(get_query_param(query, "addr"), addr))
        return "{\"ok\":false,\"error\":\"invalid addr\"}";
    parse_u64(get_query_param(query, "size"), size);
    if (size == 0 || size > kMaxReadSize)
        return "{\"ok\":false,\"error\":\"size out of range\"}";

    std::vector<uint8_t> buf(size);
    if (!safe_read(addr, buf.data(), size))
        return "{\"ok\":false,\"error\":\"vm_read_overwrite failed\"}";

    std::ostringstream oss;
    oss << "{\"ok\":true,\"addr\":\"" << to_hex_u64(addr) << "\",\"size\":" << size
        << ",\"hex\":\"" << bytes_to_hex(buf.data(), size) << "\"}";
    return oss.str();
}

std::string api_batch_read(const std::string &query) {
    // ?addrs=0x1,0x2,0x3&size=8
    std::string list = get_query_param(query, "addrs");
    uint64_t size = 8;
    parse_u64(get_query_param(query, "size"), size);
    if (size == 0 || size > 4096) size = 8;

    std::ostringstream oss;
    oss << "{\"ok\":true,\"results\":[";
    size_t pos = 0;
    bool first = true;
    std::vector<uint8_t> buf(size);
    while (pos < list.size()) {
        size_t comma = list.find(',', pos);
        if (comma == std::string::npos) comma = list.size();
        uint64_t addr = 0;
        if (parse_u64(list.substr(pos, comma - pos), addr)) {
            if (!first) oss << ",";
            first = false;
            if (safe_read(addr, buf.data(), size)) {
                oss << "{\"addr\":\"" << to_hex_u64(addr) << "\",\"ok\":true,\"hex\":\""
                    << bytes_to_hex(buf.data(), size) << "\"}";
            } else {
                oss << "{\"addr\":\"" << to_hex_u64(addr) << "\",\"ok\":false}";
            }
        }
        pos = comma + 1;
    }
    oss << "]}";
    return oss.str();
}

std::string api_write(const std::string &query) {
    uint64_t addr = 0;
    if (!parse_u64(get_query_param(query, "addr"), addr))
        return "{\"ok\":false,\"error\":\"invalid addr\"}";

    std::vector<uint8_t> bytes;
    std::string hex = get_query_param(query, "hex");
    if (!hex.empty()) {
        if (!hex_to_bytes(hex, bytes)) return "{\"ok\":false,\"error\":\"invalid hex\"}";
    } else {
        double val = 0;
        if (!parse_double(get_query_param(query, "val"), val))
            return "{\"ok\":false,\"error\":\"missing hex or val\"}";
        ValType t = parse_val_type(get_query_param(query, "type"));
        bytes = encode_value(t, val);
    }

    if (!safe_write(addr, bytes.data(), bytes.size()))
        return "{\"ok\":false,\"error\":\"vm_write failed\"}";

    set_last_action("Write " + to_hex_u64(addr));
    return "{\"ok\":true,\"written\":" + std::to_string(bytes.size()) + "}";
}

std::string api_write_vec3(const std::string &query) {
    uint64_t addr = 0;
    double x = 0, y = 0, z = 0;
    if (!parse_u64(get_query_param(query, "addr"), addr) ||
        !parse_double(get_query_param(query, "x"), x) ||
        !parse_double(get_query_param(query, "y"), y) ||
        !parse_double(get_query_param(query, "z"), z)) {
        return "{\"ok\":false,\"error\":\"need addr,x,y,z\"}";
    }
    float v[3] = {static_cast<float>(x), static_cast<float>(y), static_cast<float>(z)};
    if (!safe_write(addr, v, sizeof(v)))
        return "{\"ok\":false,\"error\":\"vm_write failed\"}";

    set_last_action("Warp Vec3 -> " + to_hex_u64(addr));
    return "{\"ok\":true}";
}

std::string api_pointer(const std::string &query) {
    uint64_t base = 0;
    if (!parse_u64(get_query_param(query, "base"), base))
        return "{\"ok\":false,\"error\":\"invalid base\"}";
    std::string offs = get_query_param(query, "offsets");
    uint64_t curr = base;
    std::ostringstream hops;
    hops << "[";
    size_t pos = 0, idx = 0;
    while (pos < offs.size()) {
        size_t comma = offs.find(',', pos);
        if (comma == std::string::npos) comma = offs.size();
        uint64_t off = 0;
        if (!parse_u64(offs.substr(pos, comma - pos), off))
            return "{\"ok\":false,\"error\":\"invalid offset\"}";
        uint64_t ptr = 0;
        if (!safe_read(curr, &ptr, sizeof(ptr)))
            return "{\"ok\":false,\"error\":\"deref failed\",\"failed_at\":\"" + to_hex_u64(curr) + "\"}";
        curr = ptr + off;
        if (idx++ > 0) hops << ",";
        hops << "\"" << to_hex_u64(curr) << "\"";
        pos = comma + 1;
    }
    hops << "]";
    return "{\"ok\":true,\"final\":\"" + to_hex_u64(curr) + "\",\"hops\":" + hops.str() + "}";
}

// ---------------- Stateful First / Next Scan ----------------

std::string api_scan_start(const std::string &query) {
    ValType t = parse_val_type(get_query_param(query, "type"));
    std::string val_str = get_query_param(query, "val");
    double target = 0.0, tol = 0.01;
    bool has_val = parse_double(val_str, target);
    parse_double(get_query_param(query, "tol"), tol);

    uint64_t start = 0x280000000ULL, end = 0, align = 4, max_hits = 200000;
    parse_u64(get_query_param(query, "start"), start);
    parse_u64(get_query_param(query, "end"), end);
    parse_u64(get_query_param(query, "align"), align);
    parse_u64(get_query_param(query, "max"), max_hits);
    if (align == 0) align = 4;

    size_t tsz = type_size(t);
    auto regs = enumerate_regions(start, end, true, tsz);

    std::vector<uint64_t> addrs;
    std::vector<double> vals;
    std::vector<uint8_t> chunk(262144);

    for (const auto &r : regs) {
        if (addrs.size() >= max_hits) break;
        for (uint64_t off = 0; off < r.size && addrs.size() < max_hits; off += chunk.size()) {
            size_t to_read = (r.size - off > chunk.size()) ? chunk.size() : static_cast<size_t>(r.size - off);
            if (!safe_read(r.start + off, chunk.data(), to_read)) continue;
            for (size_t i = 0; i + tsz <= to_read; i += static_cast<size_t>(align)) {
                double v = decode_value(t, chunk.data() + i);
                if (std::isnan(v) || std::isinf(v)) continue;
                bool match = !has_val;
                if (has_val) {
                    if (t == ValType::F32 || t == ValType::F64) match = (std::fabs(v - target) <= tol);
                    else match = (static_cast<int64_t>(v) == static_cast<int64_t>(target));
                }
                if (match) {
                    addrs.push_back(r.start + off + i);
                    vals.push_back(v);
                    if (addrs.size() >= max_hits) break;
                }
            }
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_scan_mtx);
        g_scan_type = t;
        g_scan_addrs = std::move(addrs);
        g_scan_vals = std::move(vals);
    }

    set_last_action("ScanStart: " + std::to_string(g_scan_addrs.size()) + " hits");
    return "{\"ok\":true,\"count\":" + std::to_string(g_scan_addrs.size()) + "}";
}

std::string api_scan_next(const std::string &query) {
    std::string mode = get_query_param(query, "mode");
    if (mode.empty()) mode = "exact";
    double target = 0.0, tol = 0.01;
    parse_double(get_query_param(query, "val"), target);
    parse_double(get_query_param(query, "tol"), tol);

    std::lock_guard<std::mutex> lk(g_scan_mtx);
    size_t tsz = type_size(g_scan_type);
    std::vector<uint64_t> next_a;
    std::vector<double> next_v;
    uint8_t buf[8] = {};

    for (size_t i = 0; i < g_scan_addrs.size(); ++i) {
        if (!safe_read(g_scan_addrs[i], buf, tsz)) continue;
        double cur = decode_value(g_scan_type, buf);
        double old = g_scan_vals[i];
        if (std::isnan(cur) || std::isinf(cur)) continue;

        bool keep = false;
        if (mode == "exact")      keep = (std::fabs(cur - target) <= tol);
        else if (mode == "changed")   keep = (std::fabs(cur - old) > 1e-4);
        else if (mode == "unchanged") keep = (std::fabs(cur - old) <= 1e-4);
        else if (mode == "increased") keep = (cur > old + 1e-4);
        else if (mode == "decreased") keep = (cur < old - 1e-4);

        if (keep) {
            next_a.push_back(g_scan_addrs[i]);
            next_v.push_back(cur);
        }
    }

    g_scan_addrs = std::move(next_a);
    g_scan_vals = std::move(next_v);
    set_last_action("ScanNext(" + mode + "): " + std::to_string(g_scan_addrs.size()));
    return "{\"ok\":true,\"count\":" + std::to_string(g_scan_addrs.size()) + "}";
}

std::string api_scan_results(const std::string &query) {
    uint64_t limit = 64;
    parse_u64(get_query_param(query, "limit"), limit);
    std::lock_guard<std::mutex> lk(g_scan_mtx);
    size_t n = (g_scan_addrs.size() > limit) ? static_cast<size_t>(limit) : g_scan_addrs.size();
    std::ostringstream oss;
    oss << "{\"ok\":true,\"total\":" << g_scan_addrs.size() << ",\"matches\":[";
    for (size_t i = 0; i < n; ++i) {
        if (i > 0) oss << ",";
        oss << "{\"addr\":\"" << to_hex_u64(g_scan_addrs[i]) << "\",\"val\":" << g_scan_vals[i] << "}";
    }
    oss << "]}";
    return oss.str();
}

// ---------------- AOB Wildcard & String Scan ----------------

std::string api_scan_aob(const std::string &query) {
    // ?pattern=48%208B%20??%2000&rw=1&max=64
    std::string pat = get_query_param(query, "pattern");
    std::vector<int> bytes; // -1 = wildcard
    std::istringstream iss(pat);
    std::string tok;
    while (iss >> tok) {
        if (tok == "?" || tok == "??") bytes.push_back(-1);
        else {
            char *end = nullptr;
            unsigned long v = strtoul(tok.c_str(), &end, 16);
            if (end != tok.c_str() + tok.size() || v > 0xFF)
                return "{\"ok\":false,\"error\":\"invalid AOB token\"}";
            bytes.push_back(static_cast<int>(v));
        }
    }
    if (bytes.empty()) return "{\"ok\":false,\"error\":\"empty pattern\"}";

    uint64_t start = 0, end = 0, max_res = 64;
    parse_u64(get_query_param(query, "start"), start);
    parse_u64(get_query_param(query, "end"), end);
    parse_u64(get_query_param(query, "max"), max_res);
    bool rw = (get_query_param(query, "rw") == "1");

    auto regs = enumerate_regions(start, end, rw, bytes.size());
    std::vector<uint64_t> hits;
    std::vector<uint8_t> chunk(262144);

    for (const auto &r : regs) {
        if (hits.size() >= max_res) break;
        for (uint64_t off = 0; off < r.size && hits.size() < max_res; ) {
            size_t to_read = (r.size - off > chunk.size()) ? chunk.size() : static_cast<size_t>(r.size - off);
            if (safe_read(r.start + off, chunk.data(), to_read) && to_read >= bytes.size()) {
                for (size_t i = 0; i <= to_read - bytes.size(); ++i) {
                    bool ok = true;
                    for (size_t j = 0; j < bytes.size(); ++j) {
                        if (bytes[j] != -1 && chunk[i + j] != static_cast<uint8_t>(bytes[j])) {
                            ok = false; break;
                        }
                    }
                    if (ok) {
                        hits.push_back(r.start + off + i);
                        if (hits.size() >= max_res) break;
                    }
                }
            }
            if (to_read <= bytes.size()) break;
            off += (to_read - bytes.size() + 1);
        }
    }

    std::ostringstream oss;
    oss << "{\"ok\":true,\"count\":" << hits.size() << ",\"matches\":[";
    for (size_t i = 0; i < hits.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << to_hex_u64(hits[i]) << "\"";
    }
    oss << "]}";
    return oss.str();
}

std::string api_scan_string(const std::string &query) {
    std::string text = get_query_param(query, "text");
    if (text.empty()) return "{\"ok\":false,\"error\":\"missing text\"}";
    bool utf16 = (get_query_param(query, "enc") == "utf16");

    std::vector<uint8_t> needle;
    for (char c : text) {
        needle.push_back(static_cast<uint8_t>(c));
        if (utf16) needle.push_back(0);
    }

    uint64_t start = 0x280000000ULL, end = 0, max_res = 64;
    parse_u64(get_query_param(query, "start"), start);
    parse_u64(get_query_param(query, "end"), end);
    parse_u64(get_query_param(query, "max"), max_res);

    auto regs = enumerate_regions(start, end, true, needle.size());
    std::vector<uint64_t> hits;
    std::vector<uint8_t> chunk(262144);

    for (const auto &r : regs) {
        if (hits.size() >= max_res) break;
        for (uint64_t off = 0; off < r.size && hits.size() < max_res; ) {
            size_t to_read = (r.size - off > chunk.size()) ? chunk.size() : static_cast<size_t>(r.size - off);
            if (safe_read(r.start + off, chunk.data(), to_read) && to_read >= needle.size()) {
                for (size_t i = 0; i <= to_read - needle.size(); ++i) {
                    if (memcmp(chunk.data() + i, needle.data(), needle.size()) == 0) {
                        hits.push_back(r.start + off + i);
                        if (hits.size() >= max_res) break;
                    }
                }
            }
            if (to_read <= needle.size()) break;
            off += (to_read - needle.size() + 1);
        }
    }

    std::ostringstream oss;
    oss << "{\"ok\":true,\"count\":" << hits.size() << ",\"matches\":[";
    for (size_t i = 0; i < hits.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << to_hex_u64(hits[i]) << "\"";
    }
    oss << "]}";
    return oss.str();
}

// ---------------- Behavior Scan (Auto SP / Vec3) ----------------

std::string api_scan_behavior(const std::string &query) {
    // ?mode=drop_then_rise&min=0&max=1000&duration_ms=3500
    std::string mode = get_query_param(query, "mode");
    if (mode.empty()) mode = "drop_then_rise";
    double vmin = 0.0, vmax = 1000.0;
    parse_double(get_query_param(query, "min"), vmin);
    parse_double(get_query_param(query, "max"), vmax);
    uint64_t dur = 3500, start = 0x280000000ULL;
    parse_u64(get_query_param(query, "duration_ms"), dur);
    parse_u64(get_query_param(query, "start"), start);
    if (dur < 1000) dur = 1000;
    if (dur > 10000) dur = 10000;

    set_last_action("BehaviorScan: " + mode);
    auto regs = enumerate_regions(start, 0, true, 16);

    struct Cand { uint64_t addr; float v0; float vmin_seen; float vmax_seen; bool dropped; bool rose; };
    std::vector<Cand> cands;
    std::vector<uint8_t> chunk(262144);

    // T0: capture initial candidates
    for (const auto &r : regs) {
        if (cands.size() >= 150000) break;
        for (uint64_t off = 0; off < r.size && cands.size() < 150000; off += chunk.size()) {
            size_t to_read = (r.size - off > chunk.size()) ? chunk.size() : static_cast<size_t>(r.size - off);
            if (!safe_read(r.start + off, chunk.data(), to_read)) continue;
            for (size_t i = 0; i + 4 <= to_read; i += 4) {
                float v = 0; memcpy(&v, chunk.data() + i, 4);
                if (std::isnan(v) || std::isinf(v)) continue;
                if (v >= vmin && v <= vmax) {
                    cands.push_back({r.start + off + i, v, v, v, false, false});
                    if (cands.size() >= 150000) break;
                }
            }
        }
    }

    // Sample every 250ms
    uint64_t steps = dur / 250;
    for (uint64_t s = 0; s < steps; ++s) {
        usleep(250000);
        for (auto &c : cands) {
            float v = 0;
            if (!safe_read(c.addr, &v, 4) || std::isnan(v) || std::isinf(v)) continue;
            if (v < c.vmin_seen - 0.5f) { c.vmin_seen = v; c.dropped = true; }
            if (c.dropped && v > c.vmin_seen + 0.5f) { c.rose = true; }
            if (v > c.vmax_seen) c.vmax_seen = v;
        }
    }

    std::ostringstream oss;
    oss << "{\"ok\":true,\"mode\":\"" << json_escape(mode) << "\",\"matches\":[";
    int emitted = 0;
    for (const auto &c : cands) {
        bool ok = false;
        if (mode == "drop_then_rise") ok = (c.dropped && c.rose);
        else ok = (c.vmax_seen - c.vmin_seen > 1.0f);
        if (ok) {
            if (emitted++ > 0) oss << ",";
            oss << "{\"addr\":\"" << to_hex_u64(c.addr) << "\",\"v0\":" << c.v0
                << ",\"min\":" << c.vmin_seen << ",\"max\":" << c.vmax_seen << "}";
            if (emitted >= 64) break;
        }
    }
    oss << "]}";
    set_last_action("BehaviorScan done: " + std::to_string(emitted));
    return oss.str();
}

// ---------------- Snapshot Diff & Pointer Scanner ----------------

std::string api_snapshot_save(const std::string &query) {
    uint64_t addr = 0, size = 1024;
    if (!parse_u64(get_query_param(query, "addr"), addr))
        return "{\"ok\":false,\"error\":\"invalid addr\"}";
    parse_u64(get_query_param(query, "size"), size);
    if (size == 0 || size > 65536) size = 1024;

    std::vector<uint8_t> buf(size);
    if (!safe_read(addr, buf.data(), size))
        return "{\"ok\":false,\"error\":\"read failed\"}";

    std::lock_guard<std::mutex> lk(g_snap_mtx);
    g_snap_addr = addr;
    g_snap_bytes = std::move(buf);
    return "{\"ok\":true,\"addr\":\"" + to_hex_u64(addr) + "\",\"size\":" + std::to_string(size) + "}";
}

std::string api_snapshot_diff(const std::string &query) {
    std::lock_guard<std::mutex> lk(g_snap_mtx);
    if (g_snap_bytes.empty()) return "{\"ok\":false,\"error\":\"no snapshot saved\"}";
    std::vector<uint8_t> cur(g_snap_bytes.size());
    if (!safe_read(g_snap_addr, cur.data(), cur.size()))
        return "{\"ok\":false,\"error\":\"read failed\"}";

    std::ostringstream oss;
    oss << "{\"ok\":true,\"base\":\"" << to_hex_u64(g_snap_addr) << "\",\"diffs\":[";
    bool first = true;
    for (size_t i = 0; i + 4 <= cur.size(); i += 4) {
        if (memcmp(cur.data() + i, g_snap_bytes.data() + i, 4) != 0) {
            float of = 0, nf = 0;
            int32_t oi = 0, ni = 0;
            memcpy(&of, g_snap_bytes.data() + i, 4); memcpy(&nf, cur.data() + i, 4);
            memcpy(&oi, g_snap_bytes.data() + i, 4); memcpy(&ni, cur.data() + i, 4);
            if (!first) oss << ",";
            first = false;
            oss << "{\"offset\":\"" << to_hex_u64(i) << "\",\"old_i32\":" << oi << ",\"new_i32\":" << ni;
            if (!std::isnan(of) && !std::isinf(of) && !std::isnan(nf) && !std::isinf(nf)) {
                oss << ",\"old_f32\":" << of << ",\"new_f32\":" << nf;
            }
            oss << "}";
        }
    }
    oss << "]}";
    return oss.str();
}

std::string api_pointer_scan(const std::string &query) {
    uint64_t target = 0, max_off = 0x400, max_res = 64;
    if (!parse_u64(get_query_param(query, "target"), target))
        return "{\"ok\":false,\"error\":\"invalid target\"}";
    parse_u64(get_query_param(query, "max_off"), max_off);
    parse_u64(get_query_param(query, "max"), max_res);

    auto regs = enumerate_regions(0x100000000ULL, 0, true, 8);
    std::ostringstream oss;
    oss << "{\"ok\":true,\"target\":\"" << to_hex_u64(target) << "\",\"pointers\":[";
    std::vector<uint8_t> chunk(262144);
    size_t found = 0;

    for (const auto &r : regs) {
        if (found >= max_res) break;
        for (uint64_t off = 0; off < r.size && found < max_res; off += chunk.size()) {
            size_t to_read = (r.size - off > chunk.size()) ? chunk.size() : static_cast<size_t>(r.size - off);
            if (!safe_read(r.start + off, chunk.data(), to_read)) continue;
            for (size_t i = 0; i + 8 <= to_read; i += 8) {
                uint64_t ptr = 0; memcpy(&ptr, chunk.data() + i, 8);
                if (ptr <= target && (target - ptr) <= max_off) {
                    if (found++ > 0) oss << ",";
                    oss << "{\"addr\":\"" << to_hex_u64(r.start + off + i)
                        << "\",\"offset\":\"" << to_hex_u64(target - ptr) << "\"}";
                    if (found >= max_res) break;
                }
            }
        }
    }
    oss << "]}";
    return oss.str();
}

// ---------------- Pause / Resume / Panic ----------------

std::string api_pause(const std::string &query) {
    uint64_t timeout_ms = 8000;
    parse_u64(get_query_param(query, "timeout_ms"), timeout_ms);
    if (timeout_ms > 15000) timeout_ms = 15000;

    std::lock_guard<std::mutex> lk(g_pause_mtx);
    if (g_state.game_paused.load()) return "{\"ok\":true,\"already_paused\":true}";

    thread_act_array_t threads = nullptr;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS)
        return "{\"ok\":false,\"error\":\"task_threads failed\"}";

    thread_t self = mach_thread_self();
    g_suspended_threads.clear();
    for (mach_msg_type_number_t i = 0; i < count; ++i) {
        if (threads[i] == self) continue;
        if (thread_suspend(threads[i]) == KERN_SUCCESS) {
            g_suspended_threads.push_back(threads[i]);
        }
    }
    vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(threads), count * sizeof(thread_t));
    g_state.game_paused.store(true);
    g_state.pause_deadline_ms.store(now_ms() + timeout_ms);
    set_last_action("Game Paused");
    return "{\"ok\":true,\"suspended\":" + std::to_string(g_suspended_threads.size()) + "}";
}

std::string api_resume() {
    std::lock_guard<std::mutex> lk(g_pause_mtx);
    for (thread_t t : g_suspended_threads) {
        thread_resume(t);
    }
    size_t n = g_suspended_threads.size();
    g_suspended_threads.clear();
    g_state.game_paused.store(false);
    g_state.pause_deadline_ms.store(0);
    set_last_action("Game Resumed");
    return "{\"ok\":true,\"resumed\":" + std::to_string(n) + "}";
}

std::string api_panic() {
    {
        std::lock_guard<std::mutex> lk(g_state.freeze_mtx);
        g_state.freezes.clear();
    }
    {
        std::lock_guard<std::mutex> lk(g_state.rule_mtx);
        g_state.rules.clear();
    }
    api_resume();
    set_last_action("PANIC: Cleared All");
    return "{\"ok\":true,\"status\":\"all_cleared_and_resumed\"}";
}

// ---------------- Freeze / Rules / Watch ----------------

std::string api_freeze_add(const std::string &query) {
    uint64_t addr = 0;
    double val = 0;
    if (!parse_u64(get_query_param(query, "addr"), addr) || !parse_double(get_query_param(query, "val"), val))
        return "{\"ok\":false,\"error\":\"need addr and val\"}";

    FreezeEntry e;
    e.label = get_query_param(query, "label");
    if (e.label.empty()) e.label = to_hex_u64(addr);
    e.addr = addr;
    e.type = parse_val_type(get_query_param(query, "type"));
    e.bytes = encode_value(e.type, val);
    e.enabled = true;

    std::lock_guard<std::mutex> lk(g_state.freeze_mtx);
    e.id = g_state.next_freeze_id++;
    g_state.freezes.push_back(e);
    set_last_action("Freeze: " + e.label);
    return "{\"ok\":true,\"id\":" + std::to_string(e.id) + "}";
}

std::string api_freeze_toggle(const std::string &query) {
    uint64_t id = 0;
    if (!parse_u64(get_query_param(query, "id"), id)) return "{\"ok\":false,\"error\":\"invalid id\"}";
    std::lock_guard<std::mutex> lk(g_state.freeze_mtx);
    for (auto &f : g_state.freezes) {
        if (static_cast<uint64_t>(f.id) == id) {
            f.enabled = !f.enabled;
            return "{\"ok\":true,\"enabled\":" + std::string(f.enabled ? "true" : "false") + "}";
        }
    }
    return "{\"ok\":false,\"error\":\"not found\"}";
}

std::string api_freeze_remove(const std::string &query) {
    uint64_t id = 0;
    if (!parse_u64(get_query_param(query, "id"), id)) return "{\"ok\":false,\"error\":\"invalid id\"}";
    std::lock_guard<std::mutex> lk(g_state.freeze_mtx);
    for (auto it = g_state.freezes.begin(); it != g_state.freezes.end(); ++it) {
        if (static_cast<uint64_t>(it->id) == id) {
            g_state.freezes.erase(it);
            return "{\"ok\":true}";
        }
    }
    return "{\"ok\":false,\"error\":\"not found\"}";
}

std::string api_freeze_list() {
    std::lock_guard<std::mutex> lk(g_state.freeze_mtx);
    std::ostringstream oss;
    oss << "{\"ok\":true,\"freezes\":[";
    for (size_t i = 0; i < g_state.freezes.size(); ++i) {
        const auto &f = g_state.freezes[i];
        if (i > 0) oss << ",";
        oss << "{\"id\":" << f.id << ",\"label\":\"" << json_escape(f.label)
            << "\",\"addr\":\"" << to_hex_u64(f.addr) << "\",\"enabled\":"
            << (f.enabled ? "true" : "false") << "}";
    }
    oss << "]}";
    return oss.str();
}

std::string api_rule_add(const std::string &query) {
    uint64_t addr = 0;
    double thr = 0, wv = 0;
    std::string op = get_query_param(query, "op");
    if (!parse_u64(get_query_param(query, "addr"), addr) ||
        !parse_double(get_query_param(query, "threshold"), thr) ||
        !parse_double(get_query_param(query, "write"), wv) || op.empty()) {
        return "{\"ok\":false,\"error\":\"need addr,op,threshold,write\"}";
    }
    RuleEntry r;
    r.label = get_query_param(query, "label");
    if (r.label.empty()) r.label = to_hex_u64(addr);
    r.addr = addr;
    r.type = parse_val_type(get_query_param(query, "type"));
    r.op = op;
    r.threshold = thr;
    r.write_val = wv;

    std::lock_guard<std::mutex> lk(g_state.rule_mtx);
    r.id = g_state.next_rule_id++;
    g_state.rules.push_back(r);
    set_last_action("Rule: " + r.label);
    return "{\"ok\":true,\"id\":" + std::to_string(r.id) + "}";
}

std::string api_rule_list() {
    std::lock_guard<std::mutex> lk(g_state.rule_mtx);
    std::ostringstream oss;
    oss << "{\"ok\":true,\"rules\":[";
    for (size_t i = 0; i < g_state.rules.size(); ++i) {
        const auto &r = g_state.rules[i];
        if (i > 0) oss << ",";
        oss << "{\"id\":" << r.id << ",\"label\":\"" << json_escape(r.label)
            << "\",\"addr\":\"" << to_hex_u64(r.addr) << "\",\"op\":\"" << json_escape(r.op)
            << "\",\"threshold\":" << r.threshold << ",\"write\":" << r.write_val << "}";
    }
    oss << "]}";
    return oss.str();
}

std::string api_rule_clear() {
    std::lock_guard<std::mutex> lk(g_state.rule_mtx);
    g_state.rules.clear();
    return "{\"ok\":true}";
}

std::string api_watch_add(const std::string &query) {
    uint64_t addr = 0;
    if (!parse_u64(get_query_param(query, "addr"), addr))
        return "{\"ok\":false,\"error\":\"invalid addr\"}";
    WatchEntry w;
    w.label = get_query_param(query, "label");
    if (w.label.empty()) w.label = to_hex_u64(addr);
    w.addr = addr;
    w.type = parse_val_type(get_query_param(query, "type"));

    std::lock_guard<std::mutex> lk(g_state.watch_mtx);
    w.id = g_state.next_watch_id++;
    g_state.watches.push_back(w);
    return "{\"ok\":true,\"id\":" + std::to_string(w.id) + "}";
}

std::string api_watch_list() {
    std::lock_guard<std::mutex> lk(g_state.watch_mtx);
    std::ostringstream oss;
    oss << "{\"ok\":true,\"watches\":[";
    for (size_t i = 0; i < g_state.watches.size(); ++i) {
        const auto &w = g_state.watches[i];
        if (i > 0) oss << ",";
        oss << "{\"id\":" << w.id << ",\"label\":\"" << json_escape(w.label)
            << "\",\"addr\":\"" << to_hex_u64(w.addr) << "\",\"val\":\"" << json_escape(w.last_val) << "\"}";
    }
    oss << "],\"log\":[";
    for (size_t i = 0; i < g_state.telemetry_log.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << json_escape(g_state.telemetry_log[i]) << "\"";
    }
    oss << "]}";
    return oss.str();
}

std::string api_watch_clear() {
    std::lock_guard<std::mutex> lk(g_state.watch_mtx);
    g_state.watches.clear();
    g_state.telemetry_log.clear();
    return "{\"ok\":true}";
}

std::string api_dump_module(const std::string &query) {
    // Dump a chunk of a loaded module (for PC to reconstruct decrypted binary)
    std::string name = get_query_param(query, "name");
    uint64_t offset = 0, size = 65536;
    parse_u64(get_query_param(query, "offset"), offset);
    parse_u64(get_query_param(query, "size"), size);
    if (size == 0 || size > kMaxReadSize) size = 65536;

    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const char *cname = _dyld_get_image_name(i);
        if (cname && std::string(cname).find(name) != std::string::npos) {
            uint64_t base = reinterpret_cast<uint64_t>(_dyld_get_image_header(i));
            std::vector<uint8_t> buf(size);
            if (!safe_read(base + offset, buf.data(), size))
                return "{\"ok\":false,\"error\":\"read failed at offset\"}";
            return "{\"ok\":true,\"base\":\"" + to_hex_u64(base) + "\",\"offset\":" +
                   std::to_string(offset) + ",\"hex\":\"" + bytes_to_hex(buf.data(), size) + "\"}";
        }
    }
    return "{\"ok\":false,\"error\":\"module not found\"}";
}

} // namespace mb
