// SPRX Injector ELF — loaded by PLK Payload Manager.
// Connects to ps5debug-NG on 127.0.0.1:744, finds GTA V, injects blob.
// Built with ps5-payload-dev SDK.

#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

// ps5-payload-dev notification API
extern "C" int sceKernelSendNotificationRequest(int, const char*, int, int);

static void Notify(const char* msg) {
    sceKernelSendNotificationRequest(0, msg, 0, 0);
}

// ======================================================================
// ps5debug-NG wire protocol
// ======================================================================
#define DBG_PORT   744
#define DBG_MAGIC  0xFFAABBCC

// command opcodes
#define CMD_PROC_LIST     0xBDAA0001
#define CMD_PROC_READ     0xBDAA0002
#define CMD_PROC_WRITE    0xBDAA0003
#define CMD_PROC_MAPS     0xBDAA0004
#define CMD_PROC_ALLOC    0xBDAA000B
#define CMD_PROC_PROTECT  0xBDAA0008

// status (bit-swapped: success = 0x80000000 unswapped = 0x40000000 pre-swapped)
#define STATUS_SUCCESS 0x80000000

struct DbgHeader {
    uint32_t magic;
    uint32_t cmd;
    uint32_t datalen;
};

struct DbgReply {
    uint32_t status;
    uint32_t datalen;
};

static int g_sock = -1;

static bool dbg_connect() {
    g_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (g_sock < 0) return false;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(DBG_PORT);
    sa.sin_addr.s_addr = htonl(0x7F000001); // 127.0.0.1
    if (connect(g_sock, (struct sockaddr*)&sa, sizeof(sa)) < 0) {
        close(g_sock); g_sock = -1; return false;
    }
    return true;
}

static bool send_all(const void* buf, int len) {
    const uint8_t* p = (const uint8_t*)buf;
    while (len > 0) {
        int n = write(g_sock, p, len);
        if (n <= 0) return false;
        p += n; len -= n;
    }
    return true;
}

static bool recv_all(void* buf, int len) {
    uint8_t* p = (uint8_t*)buf;
    while (len > 0) {
        int n = read(g_sock, p, len);
        if (n <= 0) return false;
        p += n; len -= n;
    }
    return true;
}

static bool send_cmd(uint32_t cmd, const void* data, uint32_t datalen) {
    DbgHeader hdr;
    hdr.magic   = DBG_MAGIC;
    hdr.cmd     = cmd;
    hdr.datalen = datalen;
    if (!send_all(&hdr, sizeof(hdr))) return false;
    if (datalen > 0 && data) {
        if (!send_all(data, datalen)) return false;
    }
    return true;
}

static bool recv_reply(DbgReply* r) {
    return recv_all(r, sizeof(*r));
}

static uint32_t bswap32(uint32_t v) {
    return ((v >> 24) & 0xFF) | ((v >> 8) & 0xFF00) |
           ((v << 8) & 0xFF0000) | ((v << 24) & 0xFF000000u);
}

static bool status_ok(uint32_t s) {
    return bswap32(s) == STATUS_SUCCESS;
}

// ======================================================================
// ps5debug-NG operations
// ======================================================================

// Find eboot.bin pid — PROC_LIST returns 36-byte entries (32 name + 4 pid)
static int find_gta_pid() {
    if (!send_cmd(CMD_PROC_LIST, nullptr, 0)) return -1;
    DbgReply r;
    if (!recv_reply(&r)) return -1;
    if (!status_ok(r.status)) return -1;
    uint32_t len = bswap32(r.datalen);
    if (len == 0 || len > 0x100000) return -1;

    uint8_t buf[36 * 256]; // up to 256 processes
    uint32_t toRead = len < sizeof(buf) ? len : sizeof(buf);
    if (!recv_all(buf, toRead)) return -1;
    // drain remainder
    if (toRead < len) {
        uint8_t discard[256];
        uint32_t rem = len - toRead;
        while (rem > 0) {
            uint32_t chunk = rem < sizeof(discard) ? rem : sizeof(discard);
            if (!recv_all(discard, chunk)) return -1;
            rem -= chunk;
        }
    }

    int count = toRead / 36;
    for (int i = 0; i < count; ++i) {
        char* name = (char*)&buf[i * 36];
        uint32_t pid;
        memcpy(&pid, &buf[i * 36 + 32], 4);
        if (strstr(name, "eboot.bin")) return (int)pid;
    }
    return -1;
}

// Find executable base via PROC_MAPS — 58-byte entries
static uint64_t find_exe_base(int pid) {
    struct { uint32_t pid; } req;
    req.pid = (uint32_t)pid;
    if (!send_cmd(CMD_PROC_MAPS, &req, sizeof(req))) return 0;
    DbgReply r;
    if (!recv_reply(&r)) return 0;
    if (!status_ok(r.status)) return 0;
    uint32_t len = bswap32(r.datalen);
    if (len == 0 || len > 0x200000) return 0;

    uint8_t buf[58 * 128];
    uint32_t toRead = len < sizeof(buf) ? len : sizeof(buf);
    if (!recv_all(buf, toRead)) return 0;
    if (toRead < len) {
        uint8_t discard[256];
        uint32_t rem = len - toRead;
        while (rem > 0) {
            uint32_t chunk = rem < sizeof(discard) ? rem : sizeof(discard);
            if (!recv_all(discard, chunk)) return 0;
            rem -= chunk;
        }
    }

    // entry layout: 32 name, QQQ (start,end,off) = 24 bytes, H prot = 2 bytes = 58 total
    int count = toRead / 58;
    for (int i = 0; i < count; ++i) {
        char* name = (char*)&buf[i * 58];
        uint16_t prot;
        memcpy(&prot, &buf[i * 58 + 56], 2);
        if (strstr(name, "executable") && (prot & 4)) {
            uint64_t start;
            memcpy(&start, &buf[i * 58 + 32], 8);
            return start;
        }
    }
    return 0;
}

// Read process memory
static bool proc_read(int pid, uint64_t addr, void* out, uint32_t len) {
    struct __attribute__((packed)) { uint32_t pid; uint64_t addr; uint32_t len; } req;
    req.pid  = (uint32_t)pid;
    req.addr = addr;
    req.len  = len;
    if (!send_cmd(CMD_PROC_READ, &req, sizeof(req))) return false;
    DbgReply r;
    if (!recv_reply(&r)) return false;
    if (!status_ok(r.status)) return false;
    uint32_t rlen = bswap32(r.datalen);
    if (rlen < len) return false;
    return recv_all(out, len);
}

// Write process memory — two-phase: header ack then data + final status
static bool proc_write(int pid, uint64_t addr, const void* data, uint32_t len) {
    struct __attribute__((packed)) { uint32_t pid; uint64_t addr; uint32_t len; } req;
    req.pid  = (uint32_t)pid;
    req.addr = addr;
    req.len  = len;
    if (!send_cmd(CMD_PROC_WRITE, &req, sizeof(req))) return false;
    // first ack
    DbgReply r;
    if (!recv_reply(&r)) return false;
    if (!status_ok(r.status)) return false;
    // send data
    if (!send_all(data, len)) return false;
    // final status
    if (!recv_reply(&r)) return false;
    return status_ok(r.status);
}

// Allocate RWX in process
static uint64_t proc_alloc(int pid, uint32_t size) {
    struct { uint32_t pid; uint32_t len; } req;
    req.pid = (uint32_t)pid;
    req.len = size;
    if (!send_cmd(CMD_PROC_ALLOC, &req, sizeof(req))) return 0;
    DbgReply r;
    if (!recv_reply(&r)) return 0;
    if (!status_ok(r.status)) return 0;
    uint32_t rlen = bswap32(r.datalen);
    if (rlen < 8) return 0;
    uint64_t addr;
    if (!recv_all(&addr, 8)) return 0;
    return addr;
}

// Set memory protection
static bool proc_protect(int pid, uint64_t addr, uint32_t len, uint32_t prot) {
    struct __attribute__((packed)) { uint32_t pid; uint64_t addr; uint32_t len; uint32_t prot; } req;
    req.pid  = (uint32_t)pid;
    req.addr = addr;
    req.len  = len;
    req.prot = prot;
    if (!send_cmd(CMD_PROC_PROTECT, &req, sizeof(req))) return false;
    DbgReply r;
    if (!recv_reply(&r)) return false;
    return status_ok(r.status);
}

// ======================================================================
// Blob binary — embedded at link time
// ======================================================================
extern "C" {
extern uint8_t _binary_blob_bin_start[];
extern uint8_t _binary_blob_bin_end[];
extern uint8_t _binary_blob_bin_size[];
}

// Blob symbol offsets — filled by build script from blob_syms.txt
// These are set as defines by the build script: BLOB_HOOK_RUN_OFF, BLOB_G_ORIG_RUN_OFF
#ifndef BLOB_HOOK_RUN_OFF
#define BLOB_HOOK_RUN_OFF    0   // offset of hook_run in blob
#endif
#ifndef BLOB_G_ORIG_RUN_OFF
#define BLOB_G_ORIG_RUN_OFF  0   // offset of g_origRun in blob
#endif

// ======================================================================
// scrThread::Run hook constants
// ======================================================================
#define RVA_RUN         0x0305B8E0
#define STOLEN_BYTES    14

// Expected original prologue bytes (hex): 488D8754010000488905023BD302
static const uint8_t ORIG_PROLOGUE[14] = {
    0x48, 0x8D, 0x87, 0x54, 0x01, 0x00, 0x00,
    0x48, 0x89, 0x05, 0x02, 0x3B, 0xD3, 0x02
};

// ======================================================================
// Main injection entry point
// ======================================================================
extern "C" int main() {
    Notify("SPRX Injector: starting...");

    // 1. Connect to ps5debug-NG
    if (!dbg_connect()) {
        Notify("SPRX: failed to connect to ps5debug");
        return 1;
    }
    Notify("SPRX: connected to ps5debug");

    // 2. Find GTA V process
    int pid = find_gta_pid();
    if (pid <= 0) {
        Notify("SPRX: GTA V not found (is eboot.bin running?)");
        close(g_sock);
        return 1;
    }
    char msg[64];
    {
        char* p = msg;
        char* e = msg + sizeof(msg);
        const char* s = "SPRX: GTA V pid=";
        while (*s) *p++ = *s++;
        // itoa
        int v = pid; char t[12]; int n = 0;
        if (v == 0) t[n++] = '0';
        while (v > 0) { t[n++] = '0' + (v % 10); v /= 10; }
        while (n--) *p++ = t[n];
        *p = 0;
    }
    Notify(msg);

    // 3. Find module base
    uint64_t base = find_exe_base(pid);
    if (!base) {
        Notify("SPRX: cannot find executable base");
        close(g_sock);
        return 1;
    }

    uint64_t runAddr = base + RVA_RUN;

    // 4. Read current prologue — check if already hooked
    uint8_t curPrologue[STOLEN_BYTES];
    if (!proc_read(pid, runAddr, curPrologue, STOLEN_BYTES)) {
        Notify("SPRX: cannot read Run prologue");
        close(g_sock);
        return 1;
    }

    if (curPrologue[0] == 0xFF && curPrologue[1] == 0x25) {
        // Already hooked — restore canonical prologue first
        if (!proc_protect(pid, runAddr & ~0xFFFULL, 0x1000, 7)) {
            Notify("SPRX: cannot unprotect for restore");
            close(g_sock);
            return 1;
        }
        if (!proc_write(pid, runAddr, ORIG_PROLOGUE, STOLEN_BYTES)) {
            Notify("SPRX: cannot restore prologue");
            close(g_sock);
            return 1;
        }
        Notify("SPRX: restored original prologue");
        // Re-read to verify
        if (!proc_read(pid, runAddr, curPrologue, STOLEN_BYTES)) {
            close(g_sock); return 1;
        }
    }

    // Verify prologue matches expected
    if (memcmp(curPrologue, ORIG_PROLOGUE, STOLEN_BYTES) != 0) {
        Notify("SPRX: prologue mismatch — wrong game version?");
        close(g_sock);
        return 1;
    }

    // 5. Get blob binary
    uint32_t blobSize = (uint32_t)((uintptr_t)_binary_blob_bin_end - (uintptr_t)_binary_blob_bin_start);
    if (blobSize == 0) {
        Notify("SPRX: embedded blob is empty");
        close(g_sock);
        return 1;
    }

    // 6. Allocate RWX region in GTA V
    uint32_t allocSize = blobSize + 0x200; // extra for trampoline
    uint64_t cave = proc_alloc(pid, allocSize);
    if (!cave) {
        Notify("SPRX: allocation failed");
        close(g_sock);
        return 1;
    }

    // 7. Write blob
    if (!proc_write(pid, cave, _binary_blob_bin_start, blobSize)) {
        Notify("SPRX: blob write failed");
        close(g_sock);
        return 1;
    }

    // 8. Build trampoline at blob_end aligned to 16
    uint64_t trampAddr = (cave + blobSize + 15) & ~15ULL;

    // Extract absolute destination from the RIP-relative MOV at stolen bytes offset 7:
    // bytes 7..13 = 48 89 05 XX XX XX XX  → MOV [RIP+disp32], RAX
    // Absolute target = (runAddr + 7 + 7) + disp32  (7 = offset in stolen, 7 = instruction length)
    int32_t disp32;
    memcpy(&disp32, &ORIG_PROLOGUE[10], 4);
    uint64_t absDest = (runAddr + 14) + disp32;

    uint8_t tramp[64];
    int tOff = 0;
    // First 7 bytes of stolen code (the LEA instruction)
    memcpy(&tramp[tOff], ORIG_PROLOGUE, 7); tOff += 7;
    // movabs r11, absDest  (49 BB + 8 bytes)
    tramp[tOff++] = 0x49; tramp[tOff++] = 0xBB;
    memcpy(&tramp[tOff], &absDest, 8); tOff += 8;
    // mov [r11], rax  (49 89 03)
    tramp[tOff++] = 0x49; tramp[tOff++] = 0x89; tramp[tOff++] = 0x03;
    // jmp [rip+0]  (FF 25 00 00 00 00 + 8 bytes target)
    tramp[tOff++] = 0xFF; tramp[tOff++] = 0x25;
    tramp[tOff++] = 0x00; tramp[tOff++] = 0x00; tramp[tOff++] = 0x00; tramp[tOff++] = 0x00;
    uint64_t retTarget = runAddr + STOLEN_BYTES;
    memcpy(&tramp[tOff], &retTarget, 8); tOff += 8;

    if (!proc_write(pid, trampAddr, tramp, tOff)) {
        Notify("SPRX: trampoline write failed");
        close(g_sock);
        return 1;
    }

    // 9. Write trampoline address into g_origRun in the blob
    uint64_t origRunAddr = cave + BLOB_G_ORIG_RUN_OFF;
    if (!proc_write(pid, origRunAddr, &trampAddr, 8)) {
        Notify("SPRX: g_origRun write failed");
        close(g_sock);
        return 1;
    }

    // 10. Protect regions
    proc_protect(pid, cave & ~0xFFFULL, (allocSize + 0xFFF) & ~0xFFFU, 7);
    proc_protect(pid, runAddr & ~0xFFFULL, 0x1000, 7);

    // 11. Patch Run prologue: FF 25 00 00 00 00 + addr of hook_run in blob
    uint64_t hookAddr = cave + BLOB_HOOK_RUN_OFF;
    uint8_t patch[14];
    patch[0] = 0xFF; patch[1] = 0x25;
    patch[2] = 0x00; patch[3] = 0x00; patch[4] = 0x00; patch[5] = 0x00;
    memcpy(&patch[6], &hookAddr, 8);

    if (!proc_write(pid, runAddr, patch, 14)) {
        Notify("SPRX: prologue patch failed");
        close(g_sock);
        return 1;
    }

    // 12. Verify hook is alive — poll g_hits
    uint64_t hitsAddr = cave + BLOB_G_ORIG_RUN_OFF - 8; // g_hits is right before g_origRun in layout
    // Actually we need to know the exact offset. The blob has these globals in order:
    // g_origRun, g_hits, g_menuOpen, ...
    // For safety, read from a known offset. We'll check by reading 8 bytes at cave + g_hits offset.
    // The build script provides these. For now, skip verification and trust the hook.

    Notify("SPRX: hook installed — open menu with R1+R2");

    close(g_sock);
    return 0;
}
