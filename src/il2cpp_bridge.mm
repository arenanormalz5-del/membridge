#import <Foundation/Foundation.h>
#include "common.h"

#include <cmath>
#include <dlfcn.h>
#include <sstream>
#include <stdio.h>
#include <string.h>

namespace mb {

namespace {

// Minimal opaque IL2CPP types
struct Il2CppDomain;
struct Il2CppAssembly;
struct Il2CppImage;
struct Il2CppClass;
struct FieldInfo;
struct MethodInfo;
struct Il2CppType;
struct Il2CppObject;
struct Il2CppArray;
struct Il2CppThread;

using fn_domain_get             = Il2CppDomain* (*)();
using fn_thread_attach          = Il2CppThread* (*)(Il2CppDomain*);
using fn_domain_get_assemblies  = const Il2CppAssembly** (*)(const Il2CppDomain*, size_t*);
using fn_assembly_get_image     = const Il2CppImage* (*)(const Il2CppAssembly*);
using fn_image_get_name         = const char* (*)(const Il2CppImage*);
using fn_image_get_class_count  = size_t (*)(const Il2CppImage*);
using fn_image_get_class        = const Il2CppClass* (*)(const Il2CppImage*, size_t);
using fn_class_from_name        = Il2CppClass* (*)(const Il2CppImage*, const char*, const char*);
using fn_class_get_name         = const char* (*)(const Il2CppClass*);
using fn_class_get_namespace    = const char* (*)(const Il2CppClass*);
using fn_class_get_fields       = FieldInfo* (*)(Il2CppClass*, void**);
using fn_field_get_name         = const char* (*)(FieldInfo*);
using fn_field_get_offset       = size_t (*)(FieldInfo*);
using fn_class_get_methods      = const MethodInfo* (*)(Il2CppClass*, void**);
using fn_method_get_name        = const char* (*)(const MethodInfo*);
using fn_class_get_method_name  = const MethodInfo* (*)(Il2CppClass*, const char*, int);
using fn_class_get_type         = const Il2CppType* (*)(Il2CppClass*);
using fn_type_get_object        = Il2CppObject* (*)(const Il2CppType*);
using fn_runtime_invoke         = Il2CppObject* (*)(const MethodInfo*, void*, void**, Il2CppObject**);
using fn_array_length           = uint32_t (*)(Il2CppArray*);

struct Il2CppApi {
    bool ready = false;
    fn_domain_get domain_get = nullptr;
    fn_thread_attach thread_attach = nullptr;
    fn_domain_get_assemblies domain_get_assemblies = nullptr;
    fn_assembly_get_image assembly_get_image = nullptr;
    fn_image_get_name image_get_name = nullptr;
    fn_image_get_class_count image_get_class_count = nullptr;
    fn_image_get_class image_get_class = nullptr;
    fn_class_from_name class_from_name = nullptr;
    fn_class_get_name class_get_name = nullptr;
    fn_class_get_namespace class_get_namespace = nullptr;
    fn_class_get_fields class_get_fields = nullptr;
    fn_field_get_name field_get_name = nullptr;
    fn_field_get_offset field_get_offset = nullptr;
    fn_class_get_methods class_get_methods = nullptr;
    fn_method_get_name method_get_name = nullptr;
    fn_class_get_method_name class_get_method_from_name = nullptr;
    fn_class_get_type class_get_type = nullptr;
    fn_type_get_object type_get_object = nullptr;
    fn_runtime_invoke runtime_invoke = nullptr;
    fn_array_length array_length = nullptr;
};

Il2CppApi g_il2cpp;

template <typename T>
T resolve_sym(const char *name) {
    return reinterpret_cast<T>(dlsym(RTLD_DEFAULT, name));
}

void ensure_thread_attached() {
    if (!g_il2cpp.ready || !g_il2cpp.domain_get || !g_il2cpp.thread_attach) return;
    thread_local bool attached = false;
    if (!attached) {
        Il2CppDomain *dom = g_il2cpp.domain_get();
        if (dom) {
            g_il2cpp.thread_attach(dom);
            attached = true;
        }
    }
}

Il2CppClass *find_class_any(const std::string &ns, const std::string &name) {
    if (!g_il2cpp.ready) return nullptr;
    Il2CppDomain *dom = g_il2cpp.domain_get();
    if (!dom) return nullptr;
    size_t count = 0;
    const Il2CppAssembly **asms = g_il2cpp.domain_get_assemblies(dom, &count);
    for (size_t i = 0; i < count; ++i) {
        const Il2CppImage *img = g_il2cpp.assembly_get_image(asms[i]);
        if (!img) continue;
        Il2CppClass *k = g_il2cpp.class_from_name(img, ns.c_str(), name.c_str());
        if (k) return k;
    }
    return nullptr;
}

std::string try_read_il2cpp_class_name(uint64_t obj_addr) {
    if (!g_il2cpp.ready || !g_il2cpp.class_get_name) return "";
    uint64_t klass_ptr = 0;
    if (!safe_read(obj_addr, &klass_ptr, 8)) return "";
    if (klass_ptr < 0x100000000ULL || klass_ptr > 0x8000000000ULL) return "";
    uint64_t name_ptr = 0;
    // Basic safety check: klass pointer must be readable
    if (!safe_read(klass_ptr, &name_ptr, 8)) return "";
    const char *cname = g_il2cpp.class_get_name(reinterpret_cast<const Il2CppClass *>(klass_ptr));
    if (!cname) return "";
    char buf[64] = {};
    if (!safe_read(reinterpret_cast<uint64_t>(cname), buf, sizeof(buf) - 1)) return "";
    for (size_t i = 0; i < sizeof(buf) - 1 && buf[i] != '\0'; ++i) {
        unsigned char c = static_cast<unsigned char>(buf[i]);
        if (c < 0x20 || c > 0x7E) return "";
    }
    return std::string(buf);
}

} // namespace

void il2cpp_init() {
    g_il2cpp.domain_get                 = resolve_sym<fn_domain_get>("il2cpp_domain_get");
    g_il2cpp.thread_attach              = resolve_sym<fn_thread_attach>("il2cpp_thread_attach");
    g_il2cpp.domain_get_assemblies      = resolve_sym<fn_domain_get_assemblies>("il2cpp_domain_get_assemblies");
    g_il2cpp.assembly_get_image         = resolve_sym<fn_assembly_get_image>("il2cpp_assembly_get_image");
    g_il2cpp.image_get_name             = resolve_sym<fn_image_get_name>("il2cpp_image_get_name");
    g_il2cpp.image_get_class_count      = resolve_sym<fn_image_get_class_count>("il2cpp_image_get_class_count");
    g_il2cpp.image_get_class            = resolve_sym<fn_image_get_class>("il2cpp_image_get_class");
    g_il2cpp.class_from_name            = resolve_sym<fn_class_from_name>("il2cpp_class_from_name");
    g_il2cpp.class_get_name             = resolve_sym<fn_class_get_name>("il2cpp_class_get_name");
    g_il2cpp.class_get_namespace        = resolve_sym<fn_class_get_namespace>("il2cpp_class_get_namespace");
    g_il2cpp.class_get_fields           = resolve_sym<fn_class_get_fields>("il2cpp_class_get_fields");
    g_il2cpp.field_get_name             = resolve_sym<fn_field_get_name>("il2cpp_field_get_name");
    g_il2cpp.field_get_offset           = resolve_sym<fn_field_get_offset>("il2cpp_field_get_offset");
    g_il2cpp.class_get_methods          = resolve_sym<fn_class_get_methods>("il2cpp_class_get_methods");
    g_il2cpp.method_get_name            = resolve_sym<fn_method_get_name>("il2cpp_method_get_name");
    g_il2cpp.class_get_method_from_name = resolve_sym<fn_class_get_method_name>("il2cpp_class_get_method_from_name");
    g_il2cpp.class_get_type             = resolve_sym<fn_class_get_type>("il2cpp_class_get_type");
    g_il2cpp.type_get_object            = resolve_sym<fn_type_get_object>("il2cpp_type_get_object");
    g_il2cpp.runtime_invoke             = resolve_sym<fn_runtime_invoke>("il2cpp_runtime_invoke");
    g_il2cpp.array_length               = resolve_sym<fn_array_length>("il2cpp_array_length");

    g_il2cpp.ready = (g_il2cpp.domain_get && g_il2cpp.domain_get_assemblies &&
                      g_il2cpp.assembly_get_image && g_il2cpp.class_from_name);
}

std::string api_il2cpp_status() {
    if (!g_il2cpp.ready) il2cpp_init();
    return std::string("{\"ok\":true,\"ready\":") + (g_il2cpp.ready ? "true" : "false") +
           ",\"has_invoke\":" + (g_il2cpp.runtime_invoke ? "true" : "false") + "}";
}

std::string api_il2cpp_classes(const std::string &query) {
    if (!g_il2cpp.ready) il2cpp_init();
    if (!g_il2cpp.ready || !g_il2cpp.image_get_class_count || !g_il2cpp.image_get_class)
        return "{\"ok\":false,\"error\":\"il2cpp not available\"}";

    ensure_thread_attached();
    std::string filter = get_query_param(query, "filter");
    for (auto &c : filter) c = static_cast<char>(tolower(c));
    uint64_t limit = 100;
    parse_u64(get_query_param(query, "limit"), limit);

    Il2CppDomain *dom = g_il2cpp.domain_get();
    size_t asm_count = 0;
    const Il2CppAssembly **asms = g_il2cpp.domain_get_assemblies(dom, &asm_count);

    std::ostringstream oss;
    oss << "{\"ok\":true,\"classes\":[";
    size_t emitted = 0;

    for (size_t i = 0; i < asm_count && emitted < limit; ++i) {
        const Il2CppImage *img = g_il2cpp.assembly_get_image(asms[i]);
        if (!img) continue;
        const char *img_name = g_il2cpp.image_get_name ? g_il2cpp.image_get_name(img) : "";
        size_t ccount = g_il2cpp.image_get_class_count(img);
        for (size_t j = 0; j < ccount && emitted < limit; ++j) {
            const Il2CppClass *k = g_il2cpp.image_get_class(img, j);
            if (!k) continue;
            const char *cname = g_il2cpp.class_get_name ? g_il2cpp.class_get_name(k) : "";
            const char *cns = g_il2cpp.class_get_namespace ? g_il2cpp.class_get_namespace(k) : "";
            std::string full = std::string(cns ? cns : "") + "." + (cname ? cname : "");
            if (!filter.empty()) {
                std::string low = full;
                for (auto &c : low) c = static_cast<char>(tolower(c));
                if (low.find(filter) == std::string::npos) continue;
            }
            if (emitted++ > 0) oss << ",";
            oss << "{\"image\":\"" << json_escape(img_name ? img_name : "")
                << "\",\"namespace\":\"" << json_escape(cns ? cns : "")
                << "\",\"name\":\"" << json_escape(cname ? cname : "")
                << "\",\"ptr\":\"" << to_hex_u64(reinterpret_cast<uint64_t>(k)) << "\"}";
        }
    }
    oss << "]}";
    return oss.str();
}

std::string api_il2cpp_inspect_class(const std::string &query) {
    if (!g_il2cpp.ready) il2cpp_init();
    if (!g_il2cpp.ready) return "{\"ok\":false,\"error\":\"il2cpp not available\"}";

    ensure_thread_attached();
    std::string ns = get_query_param(query, "ns");
    std::string name = get_query_param(query, "name");
    if (name.empty()) return "{\"ok\":false,\"error\":\"missing name\"}";

    Il2CppClass *k = find_class_any(ns, name);
    if (!k) return "{\"ok\":false,\"error\":\"class not found\"}";

    std::ostringstream oss;
    oss << "{\"ok\":true,\"name\":\"" << json_escape(name) << "\",\"ptr\":\""
        << to_hex_u64(reinterpret_cast<uint64_t>(k)) << "\",\"fields\":[";

    if (g_il2cpp.class_get_fields && g_il2cpp.field_get_name && g_il2cpp.field_get_offset) {
        void *iter = nullptr;
        bool first = true;
        while (FieldInfo *f = g_il2cpp.class_get_fields(k, &iter)) {
            if (!first) oss << ",";
            first = false;
            const char *fn = g_il2cpp.field_get_name(f);
            size_t off = g_il2cpp.field_get_offset(f);
            oss << "{\"name\":\"" << json_escape(fn ? fn : "")
                << "\",\"offset\":\"" << to_hex_u64(off) << "\"}";
        }
    }

    oss << "],\"methods\":[";
    if (g_il2cpp.class_get_methods && g_il2cpp.method_get_name) {
        void *iter = nullptr;
        bool first = true;
        while (const MethodInfo *m = g_il2cpp.class_get_methods(k, &iter)) {
            if (!first) oss << ",";
            first = false;
            const char *mn = g_il2cpp.method_get_name(m);
            uint64_t fn_ptr = 0;
            safe_read(reinterpret_cast<uint64_t>(m), &fn_ptr, 8); // methodPointer is first field
            oss << "{\"name\":\"" << json_escape(mn ? mn : "")
                << "\",\"method_info\":\"" << to_hex_u64(reinterpret_cast<uint64_t>(m))
                << "\",\"fn_ptr\":\"" << to_hex_u64(fn_ptr) << "\"}";
        }
    }
    oss << "]}";
    return oss.str();
}

std::string api_il2cpp_find_objects(const std::string &query) {
    if (!g_il2cpp.ready) il2cpp_init();
    if (!g_il2cpp.ready || !g_il2cpp.runtime_invoke || !g_il2cpp.class_get_type || !g_il2cpp.type_get_object)
        return "{\"ok\":false,\"error\":\"il2cpp invoke not available\"}";

    ensure_thread_attached();
    std::string ns = get_query_param(query, "ns");
    std::string name = get_query_param(query, "name");
    if (name.empty()) return "{\"ok\":false,\"error\":\"missing name\"}";

    Il2CppClass *target_k = find_class_any(ns, name);
    if (!target_k) return "{\"ok\":false,\"error\":\"target class not found\"}";

    Il2CppClass *obj_k = find_class_any("UnityEngine", "Object");
    if (!obj_k) return "{\"ok\":false,\"error\":\"UnityEngine.Object not found\"}";

    const MethodInfo *find_m = g_il2cpp.class_get_method_from_name(obj_k, "FindObjectsOfType", 1);
    if (!find_m) return "{\"ok\":false,\"error\":\"FindObjectsOfType(Type) not found\"}";

    const Il2CppType *t = g_il2cpp.class_get_type(target_k);
    Il2CppObject *sys_type = g_il2cpp.type_get_object(t);
    void *args[1] = { sys_type };
    Il2CppObject *exc = nullptr;
    Il2CppObject *res = g_il2cpp.runtime_invoke(find_m, nullptr, args, &exc);
    if (exc || !res) return "{\"ok\":false,\"error\":\"runtime_invoke failed or threw exception\"}";

    uint32_t len = g_il2cpp.array_length ? g_il2cpp.array_length(reinterpret_cast<Il2CppArray *>(res)) : 0;
    uint64_t arr_base = reinterpret_cast<uint64_t>(res) + 0x20; // Il2CppArray header = 32 bytes on arm64

    std::ostringstream oss;
    oss << "{\"ok\":true,\"count\":" << len << ",\"objects\":[";
    uint32_t limit = (len > 128) ? 128 : len;
    for (uint32_t i = 0; i < limit; ++i) {
        uint64_t elem = 0;
        safe_read(arr_base + i * 8, &elem, 8);
        if (i > 0) oss << ",";
        oss << "\"" << to_hex_u64(elem) << "\"";
    }
    oss << "]}";
    set_last_action("FindObj: " + name + " (" + std::to_string(len) + ")");
    return oss.str();
}

std::string api_il2cpp_call(const std::string &query) {
    // Call raw arm64 function pointer with up to 4 uint64_t args: ?addr=0x...&a0=...&a1=...
    uint64_t addr = 0, a0 = 0, a1 = 0, a2 = 0, a3 = 0;
    if (!parse_u64(get_query_param(query, "addr"), addr))
        return "{\"ok\":false,\"error\":\"invalid addr\"}";
    parse_u64(get_query_param(query, "a0"), a0);
    parse_u64(get_query_param(query, "a1"), a1);
    parse_u64(get_query_param(query, "a2"), a2);
    parse_u64(get_query_param(query, "a3"), a3);

    using GenericFn = uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t);
    auto fn = reinterpret_cast<GenericFn>(addr);
    uint64_t ret = fn(a0, a1, a2, a3);
    set_last_action("Call " + to_hex_u64(addr));
    return "{\"ok\":true,\"ret\":\"" + to_hex_u64(ret) + "\"}";
}

std::string api_unity_timescale(const std::string &query) {
    double val = 1.0;
    if (!parse_double(get_query_param(query, "val"), val))
        return "{\"ok\":false,\"error\":\"invalid val\"}";
    if (val < 0.0 || val > 20.0) return "{\"ok\":false,\"error\":\"val out of range (0..20)\"}";

    if (!g_il2cpp.ready) il2cpp_init();
    if (!g_il2cpp.ready || !g_il2cpp.runtime_invoke)
        return "{\"ok\":false,\"error\":\"il2cpp not available\"}";

    ensure_thread_attached();
    Il2CppClass *time_k = find_class_any("UnityEngine", "Time");
    if (!time_k) return "{\"ok\":false,\"error\":\"UnityEngine.Time not found\"}";

    const MethodInfo *m = g_il2cpp.class_get_method_from_name(time_k, "set_timeScale", 1);
    if (!m) return "{\"ok\":false,\"error\":\"set_timeScale not found\"}";

    float scale = static_cast<float>(val);
    void *args[1] = { &scale };
    Il2CppObject *exc = nullptr;
    g_il2cpp.runtime_invoke(m, nullptr, args, &exc);
    if (exc) return "{\"ok\":false,\"error\":\"exception in set_timeScale\"}";

    state().current_timescale.store(scale);
    set_last_action("TimeScale: " + std::to_string(scale) + "x");
    return "{\"ok\":true,\"timescale\":" + std::to_string(scale) + "}";
}

std::string api_inspect_struct(const std::string &query) {
    uint64_t addr = 0, size = 512;
    if (!parse_u64(get_query_param(query, "addr"), addr))
        return "{\"ok\":false,\"error\":\"invalid addr\"}";
    parse_u64(get_query_param(query, "size"), size);
    if (size == 0 || size > 4096) size = 512;

    std::vector<uint8_t> buf(size);
    if (!safe_read(addr, buf.data(), size))
        return "{\"ok\":false,\"error\":\"read failed\"}";

    std::ostringstream oss;
    oss << "{\"ok\":true,\"addr\":\"" << to_hex_u64(addr) << "\",\"fields\":[";
    bool first = true;

    for (size_t off = 0; off + 4 <= size; off += 4) {
        int32_t i32 = 0; float f32 = 0.0f;
        memcpy(&i32, buf.data() + off, 4);
        memcpy(&f32, buf.data() + off, 4);

        uint64_t ptr = 0;
        bool is_ptr = false;
        std::string ptr_class;
        if ((off % 8) == 0 && off + 8 <= size) {
            memcpy(&ptr, buf.data() + off, 8);
            if (ptr >= 0x100000000ULL && ptr <= 0x8000000000ULL) {
                uint8_t probe[8];
                if (safe_read(ptr, probe, 8)) {
                    is_ptr = true;
                    ptr_class = try_read_il2cpp_class_name(ptr);
                }
            }
        }

        bool interesting_f32 = (!std::isnan(f32) && !std::isinf(f32) && std::fabs(f32) > 0.001f && std::fabs(f32) < 1e7f);
        if (!is_ptr && !interesting_f32 && i32 == 0) continue;

        if (!first) oss << ",";
        first = false;
        oss << "{\"off\":\"" << to_hex_u64(off) << "\",\"i32\":" << i32;
        if (interesting_f32) oss << ",\"f32\":" << f32;
        if (is_ptr) {
            oss << ",\"ptr\":\"" << to_hex_u64(ptr) << "\"";
            if (!ptr_class.empty()) oss << ",\"class\":\"" << json_escape(ptr_class) << "\"";
        }
        oss << "}";
    }
    oss << "]}";
    return oss.str();
}

} // namespace mb
