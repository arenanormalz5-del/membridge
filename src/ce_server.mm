#import <Foundation/Foundation.h>
#include "common.h"

#include <arpa/inet.h>
#include <mach-o/dyld.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace mb {

namespace {

// Standard Cheat Engine ceserver command IDs
enum CeCmd : uint8_t {
    CMD_GETVERSION               = 0,
    CMD_CLOSECONNECTION          = 1,
    CMD_TERMINATESERVER          = 2,
    CMD_OPENPROCESS              = 3,
    CMD_CREATETOOLHELP32SNAPSHOT = 4,
    CMD_PROCESS32FIRST           = 5,
    CMD_PROCESS32NEXT            = 6,
    CMD_MODULE32FIRST            = 7,
    CMD_MODULE32NEXT             = 8,
    CMD_CLOSEHANDLE              = 9,
    CMD_VIRTUALQUERYEX           = 10,
    CMD_READPROCESSMEMORY        = 11,
    CMD_WRITEPROCESSMEMORY       = 12,
    CMD_GETARCHITECTURE          = 24,
    CMD_VIRTUALQUERYEXFULL       = 25,
    CMD_CREATETOOLHELP32SNAP_EX  = 26,
    CMD_GETOPTIONS               = 30,
    CMD_GETABI                   = 32
};

#pragma pack(push, 1)
struct CeVersion {
    int32_t version;
    uint8_t stringsize;
};

struct CeReadInput {
    int32_t handle;
    uint64_t address;
    uint32_t size;
    uint8_t compress;
};

struct CeWriteInput {
    int32_t handle;
    uint64_t address;
    uint32_t size;
};

struct CeVirtualQueryInput {
    int32_t handle;
    uint64_t baseaddress;
};

struct CeVirtualQueryOutput {
    uint8_t result;
    uint32_t protection;
    uint32_t type;
    uint64_t baseaddress;
    uint64_t size;
};

struct CeRegionInfoFull {
    uint64_t baseaddress;
    uint64_t size;
    uint32_t protection;
    uint32_t type;
};
#pragma pack(pop)

bool recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = static_cast<uint8_t *>(buf);
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

bool send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

uint32_t prot_to_win(int p) {
    bool r = (p & 1) != 0;
    bool w = (p & 2) != 0;
    bool x = (p & 4) != 0;
    if (x && w) return 0x40; // PAGE_EXECUTE_READWRITE
    if (x && r) return 0x20; // PAGE_EXECUTE_READ
    if (x)      return 0x10; // PAGE_EXECUTE
    if (w)      return 0x04; // PAGE_READWRITE
    if (r)      return 0x02; // PAGE_READONLY
    return 0x01;             // PAGE_NOACCESS
}

void handle_ce_client(int fd) {
    int nosig = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));

    state().ce_connected.store(true);
    set_last_action("CE Connected");

    uint32_t mod_cursor = 0;
    bool proc_sent = false;
    std::vector<uint8_t> rw_buf;

    uint8_t cmd = 0;
    while (recv_all(fd, &cmd, 1)) {
        switch (cmd) {
            case CMD_GETVERSION: {
                const char *ver_str = "MemBridge CEServer v2";
                CeVersion v{6, static_cast<uint8_t>(strlen(ver_str))};
                send_all(fd, &v, sizeof(v));
                send_all(fd, ver_str, v.stringsize);
                break;
            }
            case CMD_CLOSECONNECTION:
            case CMD_TERMINATESERVER: {
                goto done;
            }
            case CMD_OPENPROCESS: {
                int32_t pid = 0;
                if (!recv_all(fd, &pid, 4)) goto done;
                int32_t handle = 1;
                send_all(fd, &handle, 4);
                break;
            }
            case CMD_CREATETOOLHELP32SNAPSHOT:
            case CMD_CREATETOOLHELP32SNAP_EX: {
                uint32_t flags = 0, pid = 0;
                if (!recv_all(fd, &flags, 4) || !recv_all(fd, &pid, 4)) goto done;
                proc_sent = false;
                mod_cursor = 0;
                int32_t h = (flags & 0x08) ? 3 : 2; // TH32CS_SNAPMODULE vs SNAPPROCESS
                send_all(fd, &h, 4);
                break;
            }
            case CMD_PROCESS32FIRST:
            case CMD_PROCESS32NEXT: {
                int32_t h = 0;
                if (!recv_all(fd, &h, 4)) goto done;
                if (cmd == CMD_PROCESS32FIRST) proc_sent = false;
                if (!proc_sent) {
                    proc_sent = true;
                    const char *exe = _dyld_get_image_name(0);
                    const char *short_name = exe ? strrchr(exe, '/') : nullptr;
                    std::string pname = short_name ? (short_name + 1) : "iOSGame";
                    int32_t result = 1, pid = getpid(), name_len = static_cast<int32_t>(pname.size());
                    send_all(fd, &result, 4);
                    send_all(fd, &pid, 4);
                    send_all(fd, &name_len, 4);
                    send_all(fd, pname.data(), pname.size());
                } else {
                    int32_t result = 0, zero = 0;
                    send_all(fd, &result, 4);
                    send_all(fd, &zero, 4);
                    send_all(fd, &zero, 4);
                }
                break;
            }
            case CMD_MODULE32FIRST:
            case CMD_MODULE32NEXT: {
                int32_t h = 0;
                if (!recv_all(fd, &h, 4)) goto done;
                if (cmd == CMD_MODULE32FIRST) mod_cursor = 0;
                uint32_t total = _dyld_image_count();
                if (mod_cursor < total) {
                    const char *mname = _dyld_get_image_name(mod_cursor);
                    uint64_t base = reinterpret_cast<uint64_t>(_dyld_get_image_header(mod_cursor));
                    mod_cursor++;
                    std::string sname = mname ? mname : "";
                    int32_t result = 1;
                    uint32_t part = 0, mod_size = 0x100000;
                    int32_t name_len = static_cast<int32_t>(sname.size());
                    send_all(fd, &result, 4);
                    send_all(fd, &base, 8);
                    send_all(fd, &part, 4);
                    send_all(fd, &mod_size, 4);
                    send_all(fd, &name_len, 4);
                    send_all(fd, sname.data(), sname.size());
                } else {
                    int32_t result = 0;
                    uint64_t z64 = 0;
                    uint32_t z32 = 0;
                    send_all(fd, &result, 4);
                    send_all(fd, &z64, 8);
                    send_all(fd, &z32, 4);
                    send_all(fd, &z32, 4);
                    send_all(fd, &z32, 4);
                }
                break;
            }
            case CMD_CLOSEHANDLE: {
                int32_t h = 0;
                if (!recv_all(fd, &h, 4)) goto done;
                int32_t ok = 1;
                send_all(fd, &ok, 4);
                break;
            }
            case CMD_VIRTUALQUERYEX: {
                CeVirtualQueryInput in{};
                if (!recv_all(fd, &in, sizeof(in))) goto done;
                auto regs = enumerate_regions(in.baseaddress, 0, false, 1);
                CeVirtualQueryOutput out{};
                if (!regs.empty()) {
                    out.result = 1;
                    out.baseaddress = regs[0].start;
                    out.size = regs[0].size;
                    out.protection = prot_to_win(regs[0].prot);
                    out.type = 0x20000; // MEM_PRIVATE
                }
                send_all(fd, &out, sizeof(out));
                break;
            }
            case CMD_VIRTUALQUERYEXFULL: {
                int32_t h = 0;
                uint8_t flags = 0;
                if (!recv_all(fd, &h, 4) || !recv_all(fd, &flags, 1)) goto done;
                auto regs = enumerate_regions(0, 0, false, 1);
                uint32_t count = static_cast<uint32_t>(regs.size());
                send_all(fd, &count, 4);
                for (const auto &r : regs) {
                    CeRegionInfoFull ri{r.start, r.size, prot_to_win(r.prot), 0x20000};
                    send_all(fd, &ri, sizeof(ri));
                }
                break;
            }
            case CMD_READPROCESSMEMORY: {
                CeReadInput in{};
                if (!recv_all(fd, &in, sizeof(in))) goto done;
                uint32_t sz = (in.size > kMaxReadSize) ? static_cast<uint32_t>(kMaxReadSize) : in.size;
                rw_buf.resize(sz);
                int32_t read_bytes = safe_read(in.address, rw_buf.data(), sz) ? static_cast<int32_t>(sz) : 0;
                send_all(fd, &read_bytes, 4);
                if (read_bytes > 0) send_all(fd, rw_buf.data(), static_cast<size_t>(read_bytes));
                break;
            }
            case CMD_WRITEPROCESSMEMORY: {
                CeWriteInput in{};
                if (!recv_all(fd, &in, sizeof(in))) goto done;
                if (in.size > kMaxReadSize) goto done;
                rw_buf.resize(in.size);
                if (!recv_all(fd, rw_buf.data(), in.size)) goto done;
                int32_t written = safe_write(in.address, rw_buf.data(), in.size) ? static_cast<int32_t>(in.size) : 0;
                send_all(fd, &written, 4);
                break;
            }
            case CMD_GETARCHITECTURE: {
                int32_t h = 0;
                if (!recv_all(fd, &h, 4)) goto done;
                uint8_t arch = 3; // AARCH64 (ARM64)
                send_all(fd, &arch, 1);
                break;
            }
            case CMD_GETABI: {
                uint8_t abi = 1; // Unix/SystemV
                send_all(fd, &abi, 1);
                break;
            }
            case CMD_GETOPTIONS: {
                int16_t count = 0;
                send_all(fd, &count, 2);
                break;
            }
            default:
                goto done;
        }
    }

done:
    close(fd);
    state().ce_connected.store(false);
    set_last_action("CE Disconnected");
}

void *ce_accept_thread(void *) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return nullptr;
    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(kCePort);

    if (bind(srv, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0 || listen(srv, 4) < 0) {
        close(srv);
        return nullptr;
    }

    while (true) {
        int client = accept(srv, nullptr, nullptr);
        if (client < 0) continue;
        if (!state().server_enabled.load()) {
            close(client);
            continue;
        }
        handle_ce_client(client);
    }
    return nullptr;
}

} // namespace

void ce_server_start() {
    pthread_t tid;
    pthread_create(&tid, nullptr, ce_accept_thread, nullptr);
    pthread_detach(tid);
}

} // namespace mb
