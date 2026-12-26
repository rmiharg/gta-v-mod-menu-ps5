// GTA V PS5 - PPSA03420 v01.011.001
// Engine structs and RVAs for hooking and injection.
// All RVAs relative to module base (imagebase 0x400000).
#pragma once
#include <stdint.h>

namespace gtav {

// ---- Engine RVAs (confirmed) ------------------------------------------------
static constexpr uint64_t RVA_RegisterNativeHandler = 0x0305DFE0;
static constexpr uint64_t RVA_NativeRegTable        = 0x05D8EBC0;
static constexpr uint64_t RVA_ScrThreadRun          = 0x0305B8E0;
static constexpr uint64_t RVA_ScrThreadRunInterp    = 0x0305BA00;
static constexpr uint64_t RVA_ActiveThreadGlobal    = 0x05D8F3E0;
static constexpr uint64_t RVA_ActiveThreadCtx       = 0x05D8F3F0;

// TLS active thread slot: fs:[0] - 0x140
static constexpr int64_t  TLS_ACTIVE_THREAD_OFF     = -0x140;

// ---- rage::scrThread layout -------------------------------------------------
struct scrThread {
    void*    vtable;      // +0x00
    uint32_t id;          // +0x08
    uint32_t _pad0;
    uint32_t scriptHash;  // +0x10
    uint32_t _pad1;
    uint32_t state;       // +0x18 (state & ~1) == 2 => dead
};

// ---- rage::scrNativeCallContext ---------------------------------------------
struct NativeCtx {
    void*    pReturn;     // +0x00
    uint32_t nArgCount;   // +0x08
    uint32_t _pad0;
    void*    pArgs;       // +0x10
    uint32_t nDataCount;  // +0x18
    uint32_t _pad1;
    uint64_t retBuf[4];   // +0x20
    uint64_t argBuf[32];  // +0x40
};

typedef void (*NativeHandler)(NativeCtx*);

// ---- Control IDs (from this build's control table) --------------------------
enum Control : int {
    CTRL_NEXT_CAMERA      = 0,
    CTRL_ATTACK           = 24,
    CTRL_AIM              = 25,
    CTRL_COVER            = 44,
    CTRL_VEH_HANDBRAKE    = 76,
    CTRL_FRONTEND_DOWN    = 187,
    CTRL_FRONTEND_UP      = 188,
    CTRL_FRONTEND_LEFT    = 189,
    CTRL_FRONTEND_RIGHT   = 190,
    CTRL_FRONTEND_ACCEPT  = 201,   // Cross
    CTRL_FRONTEND_CANCEL  = 202,   // Circle
    CTRL_FRONTEND_LB      = 205,   // L1
    CTRL_FRONTEND_RB      = 206,   // R1
    CTRL_FRONTEND_LT      = 207,   // L2
    CTRL_FRONTEND_RT      = 208,   // R2
};

// ---- Prologue bytes for scrThread::Run (pre-hook) ---------------------------
// 48 8D 87 54 01 00 00  lea rax,[rdi+0x154]
// 48 89 05 02 3B D3 02  mov [rip+0x02D33B02],rax
static constexpr const char* ORIG_PROLOGUE_HEX = "488D8754010000488905023BD302";
static constexpr int STOLEN_BYTES = 14;

} // namespace gtav
