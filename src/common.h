#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace mb {

constexpr uint16_t kHttpPort = 19842;
constexpr uint16_t kCePort   = 52736;
constexpr size_t   kMaxReadSize = 1024 * 1024; // 1 MB

enum class ValType : int {
    I32 = 0,
    I64 = 1,
    F32 = 2,
    F64 = 3,
    BYTES = 4
};

struct FreezeEntry {
    int id = 0;
    std::string label;
    uint64_t addr = 0;
    ValType type = ValType::F32;
    std::vector<uint8_t> bytes;
    bool enabled = true;
};

struct RuleEntry {
    int id = 0;
    std::string label;
    uint64_t addr = 0;
    ValType type = ValType::F32;
    std::string op; // "<", "<=", ">", ">=", "==", "!="
    double threshold = 0.0;
    double write_val = 0.0;
    bool enabled = true;
};

struct WatchEntry {
    int id = 0;
    std::string label;
    uint64_t addr = 0;
    ValType type = ValType::F32;
    std::string last_val;
};

struct RegionInfo {
    uint64_t start = 0;
    uint64_t size = 0;
    int prot = 0; // bitmask: 1=r, 2=w, 4=x
    std::string prot_str;
};

// Shared runtime state (accessed by HTTP, CE, MemEngine, HUD)
struct SharedState {
    std::atomic<bool> server_enabled{true};
    std::atomic<bool> ce_connected{false};
    std::atomic<bool> game_paused{false};
    std::atomic<uint64_t> last_ai_ms{0};
    std::atomic<uint64_t> pause_deadline_ms{0};
    std::atomic<float> current_timescale{1.0f};

    std::mutex status_mtx;
    std::string last_action = "Ready";

    std::mutex freeze_mtx;
    int next_freeze_id = 1;
    std::vector<FreezeEntry> freezes;

    std::mutex rule_mtx;
    int next_rule_id = 1;
    std::vector<RuleEntry> rules;

    std::mutex watch_mtx;
    int next_watch_id = 1;
    std::vector<WatchEntry> watches;
    std::vector<std::string> telemetry_log; // ring buffer
};

SharedState &state();

// Utilities
uint64_t now_ms();
void set_last_action(const std::string &msg);
std::string get_last_action();
std::string get_wifi_ip();
std::string json_escape(const std::string &s);
std::string to_hex_u64(uint64_t v);
std::string bytes_to_hex(const uint8_t *data, size_t len);
bool hex_to_bytes(const std::string &hex, std::vector<uint8_t> &out);
bool parse_u64(const std::string &s, uint64_t &out);
bool parse_double(const std::string &s, double &out);
ValType parse_val_type(const std::string &s);
std::vector<uint8_t> encode_value(ValType t, double v);
double decode_value(ValType t, const uint8_t *buf);
size_t type_size(ValType t);
std::string url_decode(const std::string &s);
std::string get_query_param(const std::string &query, const std::string &key);

// MemEngine API (src/mem_engine.mm)
void mem_engine_start();
bool safe_read(uint64_t addr, void *dst, size_t size);
bool safe_write(uint64_t addr, const void *src, size_t size);
std::vector<RegionInfo> enumerate_regions(uint64_t min_addr, uint64_t max_addr, bool rw_only, uint64_t min_size);
std::string api_modules(const std::string &filter);
std::string api_regions(const std::string &query);
std::string api_read(const std::string &query);
std::string api_batch_read(const std::string &query);
std::string api_write(const std::string &query);
std::string api_write_vec3(const std::string &query);
std::string api_pointer(const std::string &query);
std::string api_scan_start(const std::string &query);
std::string api_scan_next(const std::string &query);
std::string api_scan_results(const std::string &query);
std::string api_scan_aob(const std::string &query);
std::string api_scan_string(const std::string &query);
std::string api_scan_behavior(const std::string &query);
std::string api_pointer_scan(const std::string &query);
std::string api_snapshot_save(const std::string &query);
std::string api_snapshot_diff(const std::string &query);
std::string api_pause(const std::string &query);
std::string api_resume();
std::string api_panic();
std::string api_freeze_add(const std::string &query);
std::string api_freeze_toggle(const std::string &query);
std::string api_freeze_remove(const std::string &query);
std::string api_freeze_list();
std::string api_rule_add(const std::string &query);
std::string api_rule_list();
std::string api_rule_clear();
std::string api_watch_add(const std::string &query);
std::string api_watch_list();
std::string api_watch_clear();
std::string api_dump_module(const std::string &query);

// IL2CPP Bridge API (src/il2cpp_bridge.mm)
void il2cpp_init();
std::string api_il2cpp_status();
std::string api_il2cpp_classes(const std::string &query);
std::string api_il2cpp_inspect_class(const std::string &query);
std::string api_il2cpp_find_objects(const std::string &query);
std::string api_il2cpp_call(const std::string &query);
std::string api_unity_timescale(const std::string &query);
std::string api_inspect_struct(const std::string &query);

// Servers & HUD
void ce_server_start();
void http_server_start();
void hud_overlay_start();

} // namespace mb
