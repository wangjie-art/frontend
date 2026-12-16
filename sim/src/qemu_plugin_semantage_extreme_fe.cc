#include <glib.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <math.h>
#include <array>
#include <deque>
#include <vector>
#include <algorithm>

extern "C" {
#include <qemu-plugin.h>
}

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

namespace ns_sem_mtp {
#undef _TAGE_PREDICTOR_H_
#include "semantage_mtp_192.h"
}

enum BrKind : int8_t {
    BR_NONE = -1,
    BR_COND = 0,
    BR_UNCOND_DIR = 1,
    BR_UNCOND_IND = 2,
    BR_CALL_DIR = 3,
    BR_CALL_IND = 4,
    BR_RET = 5
};

enum ProdKind : uint8_t {
    PROD_ALU_IMM  = 0,
    PROD_ALU_2REG = 1,
    PROD_SLOW_FP  = 2,
    PROD_LOAD     = 3
};

struct ProdOp {
    uint64_t pc;
    uint8_t  rd, rs1, rs2;
    bool     is_load;
    uint8_t  prod_kind;
    bool     is_cmp_op;
};

struct TbMeta {
    uint64_t start_pc, br_pc, fallthrough_pc;
    uint32_t n_insns;
    BrKind   br_kind;
    uint8_t  br_rs1, br_rs2;
    bool     user_tb;
    std::vector<ProdOp> ops;
};

static GPtrArray *tb_meta_pool = nullptr;
static GMutex     meta_lock;

static char     *out_path = nullptr;
static uint64_t  entry_pc = 0, limit_insns = 0;
static uint32_t  ppu_lag = 3;
static bool      seen_entry = false;

static bool      prev_valid = false;
static uint64_t  prev_br_pc = 0, prev_fallthrough = 0;
static BrKind    prev_br_kind = BR_NONE;
static uint8_t   prev_rs1 = 0xFF, prev_rs2 = 0xFF;

static uint64_t  pure_insns = 0, total_br = 0, cond_br = 0;
static uint64_t  s4_cond_misp = 0;

struct DelayedOps { uint64_t ready_blk; const std::vector<ProdOp> *ops; };
static std::deque<DelayedOps> ppu_delay_q;

// Lightweight SPE semantic register provenance & CRCU call-stack hash for Semantic-ITTAGE
static std::array<uint16_t, 32> sem_reg_fp = {};
static std::array<uint16_t, 8>  sem_crcu_stk = {};
static uint32_t sem_crcu_sp = 0;
static uint64_t sem_crcu_hist = 0;

static inline bool is_user_pc(uint64_t pc) {
    if (pc >> 63) return false;
    if (pc >= 0x80000000ULL && pc < 0x88000000ULL) return false;
    return pc >= 0x10000ULL;
}

static void decode_rv64_insn(const uint8_t *bytes, size_t size, uint64_t ipc,
                             BrKind &kind, uint8_t &br_rs1, uint8_t &br_rs2,
                             ProdOp &pop, bool &has_prod) {
    kind = BR_NONE; br_rs1 = 0xFF; br_rs2 = 0xFF; has_prod = false;
    if (size == 2) {
        uint16_t raw = (uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8);
        uint16_t quad = raw & 0x3, f3 = (raw >> 13) & 0x7;
        if (quad == 0x0) {
            uint8_t rdp = (uint8_t)(8 + ((raw >> 2) & 0x7)), rs1p = (uint8_t)(8 + ((raw >> 7) & 0x7));
            if (f3 == 0x0 && raw != 0) { pop = {ipc, rdp, 2, 0xFF, false, PROD_ALU_IMM, false}; has_prod = true; }
            else if (f3 == 0x2 || f3 == 0x3) { pop = {ipc, rdp, rs1p, 0xFF, true, PROD_LOAD, false}; has_prod = true; }
        } else if (quad == 0x1) {
            if (f3 == 0x5) { kind = BR_UNCOND_DIR; return; }
            if (f3 == 0x6 || f3 == 0x7) { kind = BR_COND; br_rs1 = (uint8_t)(8 + ((raw >> 7) & 0x7)); br_rs2 = 0; return; }
            if (f3 <= 0x3) {
                uint8_t rd = (uint8_t)((raw >> 7) & 0x1f);
                if (rd != 0) { pop = {ipc, rd, (uint8_t)(f3 == 2 ? 0xFF : rd), 0xFF, false, PROD_ALU_IMM, false}; has_prod = true; }
            } else if (f3 == 0x4) {
                uint8_t rdp = (uint8_t)(8 + ((raw >> 7) & 0x7)), rs2p = (uint8_t)(8 + ((raw >> 2) & 0x7));
                bool two_reg = ((raw >> 10) & 0x3) == 3;
                pop = {ipc, rdp, rdp, (uint8_t)(two_reg ? rs2p : 0xFF), false, (uint8_t)(two_reg ? PROD_ALU_2REG : PROD_ALU_IMM), false};
                has_prod = true;
            }
        } else if (quad == 0x2) {
            uint8_t rd = (uint8_t)((raw >> 7) & 0x1f);
            if (f3 == 0x0 && rd != 0) { pop = {ipc, rd, rd, 0xFF, false, PROD_ALU_IMM, false}; has_prod = true; }
            else if ((f3 == 0x2 || f3 == 0x3) && rd != 0) { pop = {ipc, rd, 2, 0xFF, true, PROD_LOAD, false}; has_prod = true; }
            else if (f3 == 0x4) {
                uint16_t bit12 = (raw >> 12) & 0x1, rs2 = (raw >> 2) & 0x1f;
                if (rs2 == 0 && rd != 0) {
                    if (bit12 == 1) { kind = BR_CALL_IND; br_rs1 = rd; return; }
                    if (rd == 1 || rd == 5) { kind = BR_RET; br_rs1 = rd; return; }
                    kind = BR_UNCOND_IND; br_rs1 = rd; return;
                } else if (rs2 != 0 && rd != 0) {
                    pop = {ipc, rd, (uint8_t)(bit12 ? rd : 0xFF), (uint8_t)rs2, false, (uint8_t)(bit12 ? PROD_ALU_2REG : PROD_ALU_IMM), false};
                    has_prod = true;
                }
            }
        }
        return;
    }
    if (size == 4) {
        uint32_t raw = (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) | ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
        uint32_t op = raw & 0x7f, f3 = (raw >> 12) & 0x7;
        uint8_t rd = (uint8_t)((raw >> 7) & 0x1f), rs1 = (uint8_t)((raw >> 15) & 0x1f), rs2 = (uint8_t)((raw >> 20) & 0x1f);
        if (op == 0x63) { if (f3 != 2 && f3 != 3) { kind = BR_COND; br_rs1 = rs1; br_rs2 = rs2; } }
        else if (op == 0x6f) { kind = (rd == 1 || rd == 5) ? BR_CALL_DIR : BR_UNCOND_DIR; }
        else if (op == 0x67 && f3 == 0) {
            bool rdl = (rd == 1 || rd == 5), rs1l = (rs1 == 1 || rs1 == 5);
            br_rs1 = rs1;
            if (!rdl && rs1l) kind = BR_RET;
            else kind = rdl ? BR_CALL_IND : BR_UNCOND_IND;
        } else if (rd != 0) {
            if (op == 0x03 || op == 0x2f) { pop = {ipc, rd, rs1, (uint8_t)(op == 0x2f ? rs2 : 0xFF), true, PROD_LOAD, false}; has_prod = true; }
            else if (op == 0x13 || op == 0x1b || op == 0x37 || op == 0x17) {
                bool is_slti = (op == 0x13 && (f3 == 2 || f3 == 3));
                pop = {ipc, rd, (uint8_t)((op == 0x37 || op == 0x17) ? 0xFF : rs1), 0xFF, false, PROD_ALU_IMM, is_slti}; has_prod = true;
            } else if (op == 0x33 || op == 0x3b) {
                uint32_t f7 = (raw >> 25) & 0x7f;
                bool is_slt = (op == 0x33 && f7 == 0x00 && (f3 == 2 || f3 == 3));
                uint8_t pk = (f7 == 0x01) ? (uint8_t)PROD_SLOW_FP : (uint8_t)PROD_ALU_2REG;
                pop = {ipc, rd, rs1, rs2, false, pk, is_slt}; has_prod = true;
            }
        }
    }
}

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

// ============================================================================
// Set-Associative Cache / ITLB + Configurable Memory Hierarchy
// ============================================================================
template<size_t SETS, size_t WAYS, uint32_t SHIFT>
struct CacheSim {
    struct Line { bool valid=false; bool prefetched=false; uint64_t tag=0; uint8_t lru=0; };
    std::array<std::array<Line, WAYS>, SETS> arr;
    uint64_t accesses = 0, misses = 0;

    bool access(uint64_t addr, bool is_prefetch) {
        uint64_t blk = addr >> SHIFT;
        size_t s = (size_t)(blk & (SETS - 1));
        uint64_t t = blk >> __builtin_ctzll(SETS);
        auto &set = arr[s];
        if (!is_prefetch) accesses++;
        for (size_t w = 0; w < WAYS; ++w) {
            if (set[w].valid && set[w].tag == t) {
                if (!is_prefetch && set[w].prefetched) set[w].prefetched = false;
                uint8_t old = set[w].lru;
                for (size_t k = 0; k < WAYS; ++k) {
                    if (k == w) set[k].lru = 0;
                    else if (set[k].lru <= old && set[k].lru < WAYS - 1) set[k].lru++;
                }
                return true;
            }
        }
        if (!is_prefetch) misses++;
        size_t v = 0; bool inv = false;
        for (size_t w = 0; w < WAYS; ++w) if (!set[w].valid) { v = w; inv = true; break; }
        if (!inv) for (size_t w = 1; w < WAYS; ++w) if (set[w].lru > set[v].lru) v = w;
        uint8_t old = set[v].lru;
        set[v] = {true, is_prefetch, t, 0};
        for (size_t k = 0; k < WAYS; ++k) if (k != v && set[k].lru <= old && set[k].lru < WAYS - 1) set[k].lru++;
        return false;
    }
};

template<size_t L1_SETS, size_t L1_WAYS, size_t L2_SETS, size_t L2_WAYS, size_t ITLB_SETS, size_t ITLB_WAYS>
struct MemHierT {
    CacheSim<L1_SETS, L1_WAYS, 6>     l1i;
    CacheSim<L2_SETS, L2_WAYS, 6>     l2i;
    CacheSim<ITLB_SETS, ITLB_WAYS, 12> itlb;
    uint64_t stall_cycles = 0;

    void demand_fetch(uint64_t pc) {
        if (!itlb.access(pc, false)) stall_cycles += 20;
        if (!l1i.access(pc, false)) {
            if (l2i.access(pc, false)) stall_cycles += 10;
            else                       stall_cycles += 35;
        }
    }
    void prefetch_l1(uint64_t pc, bool do_itlb = true) {
        if (do_itlb) itlb.access(pc, true);
        l2i.access(pc, true);
        l1i.access(pc, true);
    }
    void prefetch_l2_only(uint64_t pc) {
        l2i.access(pc, true);
    }
};

using Mem32K = MemHierT<128, 4, 512, 8, 16, 4>;   // 32KiB 4w L1I, 256KiB 8w L2I, 64e 4w ITLB
using Mem64K = MemHierT<128, 8, 1024, 8, 32, 4>;  // 64KiB 8w Dual-Bank L1I, 512KiB 8w L2I, 128e 4w ITLB

// ============================================================================
// Gated Macro-Twig Shadow Prefetcher (10.219 KiB)
// ============================================================================
struct ShadowWalker {
    static constexpr size_t SHAPE_SETS = 512, SHAPE_WAYS = 4;
    static constexpr size_t DIRECT_SETS = 512, FORK_SETS = 128, SYN_WAYS = 2;
    static constexpr uint16_t INVALID_NODE = 0xFFFFU;

    struct ShapeE  { bool valid=false; uint16_t tag=0; uint8_t dom_mask=0, exit_type=0, lru=0; uint64_t start_pc=0; };
    struct DirectE { bool valid=false; uint16_t tag=0, next_id=0; };
    struct ForkE   { bool valid=false; uint16_t tag=0; uint16_t tgt[2]={}; };

    std::array<std::array<ShapeE, SHAPE_WAYS>, SHAPE_SETS> shape;
    std::array<std::array<DirectE, SYN_WAYS>, DIRECT_SETS> direct;
    std::array<std::array<ForkE, SYN_WAYS>, FORK_SETS>     fork;
    uint16_t prev_id = INVALID_NODE;
    uint8_t  prev_dm = 0, prev_et = 0;

    static inline uint16_t s_set(uint64_t pc) { return (uint16_t)(((pc>>2)^(pc>>11))&(SHAPE_SETS-1)); }
    static inline uint16_t s_tag(uint64_t pc) { return (uint16_t)(((pc>>11)^(pc>>21))&0x3FF); }

    uint16_t lookup_node(uint64_t pc, uint8_t &dm, uint8_t &et) const {
        uint16_t ss = s_set(pc), st = s_tag(pc);
        for (uint8_t w = 0; w < SHAPE_WAYS; ++w)
            if (shape[ss][w].valid && shape[ss][w].tag == st) {
                dm = shape[ss][w].dom_mask; et = shape[ss][w].exit_type;
                return (uint16_t)((ss << 2) | w);
            }
        return INVALID_NODE;
    }

    template<typename MemT>
    void run_prefetch(uint64_t start_pc, MemT &mem) const {
        uint8_t dm = 0, et = 0;
        uint16_t cur = lookup_node(start_pc, dm, et);
        if (cur == INVALID_NODE) return;
        for (int hop = 1; hop <= 8; ++hop) {
            uint64_t kh = mix64(((uint64_t)cur<<8)^((uint64_t)dm<<3)^(uint64_t)et);
            uint16_t ds = kh & (DIRECT_SETS-1), dt = (kh>>9)&0x3FF;
            uint16_t fs = kh & (FORK_SETS-1),   ft = (kh>>7)&0x3FF;
            uint16_t nxt = INVALID_NODE; bool is_fork = false;
            for (int w = 0; w < 2; ++w) if (direct[ds][w].valid && direct[ds][w].tag == dt) { nxt = direct[ds][w].next_id; break; }
            if (nxt == INVALID_NODE) {
                for (int w = 0; w < 2; ++w) if (fork[fs][w].valid && fork[fs][w].tag == ft) {
                    nxt = fork[fs][w].tgt[0]; is_fork = true;
                    uint16_t alt = fork[fs][w].tgt[1];
                    if (alt != INVALID_NODE && shape[alt>>2][alt&3].valid) mem.prefetch_l2_only(shape[alt>>2][alt&3].start_pc);
                    break;
                }
            }
            if (nxt == INVALID_NODE) break;
            const auto &ne = shape[nxt>>2][nxt&3];
            if (!ne.valid) break;
            if (hop <= 2 && !is_fork) {
                mem.prefetch_l1(ne.start_pc, true);
                mem.prefetch_l1(ne.start_pc + 64, false);
            } else if (hop == 3 && !is_fork) {
                mem.prefetch_l1(ne.start_pc, false);
            } else {
                mem.prefetch_l2_only(ne.start_pc);
            }
            cur = nxt; dm = ne.dom_mask; et = ne.exit_type;
        }
    }

    void train(uint64_t start_pc, uint8_t dm, uint8_t et) {
        uint16_t ss = s_set(start_pc), st = s_tag(start_pc);
        uint16_t cur = INVALID_NODE;
        auto &ways = shape[ss];
        for (uint8_t w = 0; w < SHAPE_WAYS; ++w) {
            if (ways[w].valid && ways[w].tag == st) {
                cur = (uint16_t)((ss << 2) | w);
                ways[w].dom_mask = dm; ways[w].exit_type = et; ways[w].start_pc = start_pc;
                uint8_t old = ways[w].lru;
                for (uint8_t k = 0; k < SHAPE_WAYS; ++k) { if (k == w) ways[k].lru = 0; else if (ways[k].lru < old) ways[k].lru++; }
                break;
            }
        }
        if (cur == INVALID_NODE) {
            uint8_t v = 0; bool inv = false;
            for (uint8_t w = 0; w < SHAPE_WAYS; ++w) if (!ways[w].valid) { v = w; inv = true; break; }
            if (!inv) for (uint8_t w = 1; w < SHAPE_WAYS; ++w) if (ways[w].lru > ways[v].lru) v = w;
            cur = (uint16_t)((ss << 2) | v);
            ways[v] = {true, st, dm, et, 0, start_pc};
            for (uint8_t k = 0; k < SHAPE_WAYS; ++k) if (k != v && ways[k].lru < 3) ways[k].lru++;
        }
        if (prev_id != INVALID_NODE) {
            uint64_t kh = mix64(((uint64_t)prev_id<<8)^((uint64_t)prev_dm<<3)^(uint64_t)prev_et);
            uint16_t ds = kh & (DIRECT_SETS-1), dt = (kh>>9)&0x3FF;
            uint16_t fs = kh & (FORK_SETS-1),   ft = (kh>>7)&0x3FF;
            bool d_hit = false;
            for (int w = 0; w < 2; ++w) {
                if (direct[ds][w].valid && direct[ds][w].tag == dt) {
                    d_hit = true;
                    if (direct[ds][w].next_id != cur) {
                        int vw = (!fork[fs][0].valid) ? 0 : ((!fork[fs][1].valid) ? 1 : 0);
                        fork[fs][vw] = {true, ft, {direct[ds][w].next_id, cur}};
                        direct[ds][w].valid = false;
                    }
                    break;
                }
            }
            if (!d_hit) {
                bool f_hit = false;
                for (int w = 0; w < 2; ++w) if (fork[fs][w].valid && fork[fs][w].tag == ft) { f_hit = true; break; }
                if (!f_hit) {
                    int vw = (!direct[ds][0].valid) ? 0 : ((!direct[ds][1].valid) ? 1 : 0);
                    direct[ds][vw] = {true, dt, cur};
                }
            }
        }
        prev_id = cur; prev_dm = dm; prev_et = et;
    }
};

// ============================================================================
// Decoded Trace Cache (256 sets x 4 ways = 1,024 stitched macro-traces)
// Keyed by (start_pc, dir_mask). Hit delivers entire 4-Taken trace in 1 cycle
// with 0 L1I/ITLB demand stall and 0 multi-line port contention!
// ============================================================================
template<size_t SETS, size_t WAYS>
struct TraceCacheT {
    struct Entry { bool valid = false; uint64_t tag = 0; uint8_t lru = 0; };
    std::array<std::array<Entry, WAYS>, SETS> tbl;
    uint64_t lookups = 0, hits = 0;

    static inline void idx_tag(uint64_t pc, uint8_t dm, size_t &s, uint64_t &t) {
        uint64_t h = mix64((pc >> 1) ^ ((uint64_t)dm << 48));
        s = (size_t)(h & (SETS - 1));
        t = h >> __builtin_ctzll(SETS);
    }

    bool lookup(uint64_t pc, uint8_t dm) {
        lookups++;
        size_t s; uint64_t t; idx_tag(pc, dm, s, t);
        auto &set = tbl[s];
        for (size_t w = 0; w < WAYS; ++w) {
            if (set[w].valid && set[w].tag == t) {
                hits++;
                uint8_t old = set[w].lru;
                for (size_t k = 0; k < WAYS; ++k) {
                    if (k == w) set[k].lru = 0;
                    else if (set[k].lru <= old && set[k].lru < WAYS - 1) set[k].lru++;
                }
                return true;
            }
        }
        return false;
    }

    void insert(uint64_t pc, uint8_t dm) {
        size_t s; uint64_t t; idx_tag(pc, dm, s, t);
        auto &set = tbl[s];
        for (size_t w = 0; w < WAYS; ++w) if (set[w].valid && set[w].tag == t) return;
        size_t v = 0; bool inv = false;
        for (size_t w = 0; w < WAYS; ++w) if (!set[w].valid) { v = w; inv = true; break; }
        if (!inv) for (size_t w = 1; w < WAYS; ++w) if (set[w].lru > set[v].lru) v = w;
        uint8_t old = set[v].lru;
        set[v] = {true, t, 0};
        for (size_t k = 0; k < WAYS; ++k) if (k != v && set[k].lru <= old && set[k].lru < WAYS - 1) set[k].lru++;
    }
};
using TraceCache    = TraceCacheT<256, 4>;
using TraceCache512 = TraceCacheT<128, 4>;

// ============================================================================
// Baseline 1K ITTAGE vs 4-Table Geometric Semantic-ITTAGE-8K (SPE CRCU + PPU)
// ============================================================================
struct Ittage1K {
    static constexpr size_t SETS = 256, WAYS = 4;
    struct E { bool valid=false; uint32_t tag=0; uint64_t target=0; uint8_t lru=0; };
    std::array<std::array<E, WAYS>, SETS> tbl;

    static inline uint32_t set_fn(uint64_t pc, uint64_t ph) { return (uint32_t)(((pc>>2)^(ph>>1)^(ph>>9))&(SETS-1)); }
    static inline uint32_t tag_fn(uint64_t pc, uint64_t ph) { return (uint32_t)(((pc>>10)^(ph>>3)^(ph>>15))&0xFFFFF); }

    bool predict(uint64_t pc, uint64_t ph, uint64_t &tgt) const {
        uint32_t s = set_fn(pc, ph), t = tag_fn(pc, ph);
        for (size_t w = 0; w < WAYS; ++w)
            if (tbl[s][w].valid && tbl[s][w].tag == t) { tgt = tbl[s][w].target; return true; }
        return false;
    }
    void update(uint64_t pc, uint64_t ph, uint64_t tgt) {
        uint32_t s = set_fn(pc, ph), t = tag_fn(pc, ph);
        int hit = -1;
        for (size_t w = 0; w < WAYS; ++w) if (tbl[s][w].valid && tbl[s][w].tag == t) { hit = (int)w; break; }
        size_t w = 0;
        if (hit >= 0) w = (size_t)hit;
        else {
            bool inv = false;
            for (size_t k = 0; k < WAYS; ++k) if (!tbl[s][k].valid) { w = k; inv = true; break; }
            if (!inv) for (size_t k = 1; k < WAYS; ++k) if (tbl[s][k].lru > tbl[s][w].lru) w = k;
        }
        uint8_t old = tbl[s][w].lru;
        tbl[s][w] = {true, t, tgt, 0};
        for (size_t k = 0; k < WAYS; ++k) if (k != w && tbl[s][k].lru <= old && tbl[s][k].lru < WAYS - 1) tbl[s][k].lru++;
    }
};

template<size_t SETS>
struct SemanticIttageT {
    // 4 geometric + semantic banks x SETS x 4 ways (SETS=512 -> 8K, SETS=256 -> 4K)
    static constexpr size_t BANKS = 4, WAYS = 4;
    struct E { bool valid=false; uint32_t tag=0; uint64_t target=0; uint8_t u=0, lru=0; };
    std::array<std::array<std::array<E, WAYS>, SETS>, BANKS> tbl;

    static inline void bank_hash(size_t b, uint64_t pc, uint64_t ph, uint64_t crcu, uint16_t ppu_fp, uint32_t &s, uint32_t &t) {
        uint64_t k = pc >> 1;
        if (b == 0)      k ^= (ph & 0xFFULL) << 11;
        else if (b == 1) k ^= ((ph & 0xFFFFFFULL) << 7) ^ ((uint64_t)ppu_fp << 31);
        else if (b == 2) k ^= ph ^ (crcu << 5);
        else             k ^= ph ^ (crcu << 13) ^ ((uint64_t)ppu_fp << 41) ^ (ph >> 17);
        uint64_t h = mix64(k ^ (b * 0x9e3779b97f4a7c15ULL));
        s = (uint32_t)(h & (SETS - 1));
        t = (uint32_t)((h >> __builtin_ctzll(SETS)) & 0xFFFFF);
    }

    int predict(uint64_t pc, uint64_t ph, uint64_t crcu, uint16_t ppu_fp, uint64_t &tgt) const {
        for (int b = (int)BANKS - 1; b >= 0; --b) {
            uint32_t s, t; bank_hash((size_t)b, pc, ph, crcu, ppu_fp, s, t);
            for (size_t w = 0; w < WAYS; ++w) {
                if (tbl[b][s][w].valid && tbl[b][s][w].tag == t) {
                    tgt = tbl[b][s][w].target;
                    return b;
                }
            }
        }
        return -1;
    }

    void update(uint64_t pc, uint64_t ph, uint64_t crcu, uint16_t ppu_fp, uint64_t actual_tgt) {
        uint64_t pred = 0;
        int prov = predict(pc, ph, crcu, ppu_fp, pred);
        bool ok = (prov >= 0 && pred == actual_tgt);

        auto insert_bank = [&](size_t b) {
            uint32_t s, t; bank_hash(b, pc, ph, crcu, ppu_fp, s, t);
            auto &set = tbl[b][s];
            int hit = -1;
            for (size_t w = 0; w < WAYS; ++w) if (set[w].valid && set[w].tag == t) { hit = (int)w; break; }
            size_t w = 0;
            if (hit >= 0) {
                w = (size_t)hit;
                if (set[w].target == actual_tgt) { if (set[w].u < 3) set[w].u++; }
                else { set[w].target = actual_tgt; set[w].u = 0; }
            } else {
                bool found = false;
                for (size_t k = 0; k < WAYS; ++k) if (!set[k].valid) { w = k; found = true; break; }
                if (!found) {
                    for (size_t k = 0; k < WAYS; ++k) if (set[k].u == 0) { w = k; found = true; break; }
                }
                if (!found) for (size_t k = 1; k < WAYS; ++k) if (set[k].lru > set[w].lru) w = k;
                set[w] = {true, t, actual_tgt, 1, 0};
            }
            uint8_t old = set[w].lru;
            for (size_t k = 0; k < WAYS; ++k) if (k == w) set[k].lru = 0; else if (set[k].lru <= old && set[k].lru < WAYS - 1) set[k].lru++;
        };

        if (prov >= 0) {
            insert_bank((size_t)prov);
            if (!ok) {
                for (size_t b = (size_t)prov + 1; b < BANKS; ++b) insert_bank(b);
            }
        } else {
            insert_bank(0);
            insert_bank(1);
            insert_bank(2);
        }
    }
};
using SemanticIttage8K = SemanticIttageT<512>;
using SemanticIttage4K = SemanticIttageT<256>;

// ============================================================================
// Parameterized FTB (supports up to 8 Cond slots and 8 Path-Indexed exits)
// ============================================================================
template<size_t EXITS>
struct FtbExitSlotT {
    bool     valid = false;
    uint8_t  dir_mask = 0;
    bool     is_ret = false;
    bool     is_ind = false;
    uint64_t next_pc = 0;
};

template<size_t EXITS>
struct FtbEntryT {
    bool     valid = false;
    uint32_t tag = 0;
    uint8_t  n_cond = 0, dom_mask = 0, lru = 0, exit_rr = 0;
    uint8_t  ctr[8] = {1,1,1,1,1,1,1,1};
    FtbExitSlotT<EXITS> exits[EXITS];

    bool lookup_exit(uint8_t dm, uint64_t &tgt, bool &ir, bool &ii) const {
        for (size_t i = 0; i < EXITS; ++i)
            if (exits[i].valid && exits[i].dir_mask == dm) {
                tgt = exits[i].next_pc; ir = exits[i].is_ret; ii = exits[i].is_ind; return true;
            }
        if (exits[0].valid) { tgt = exits[0].next_pc; ir = exits[0].is_ret; ii = exits[0].is_ind; }
        return false;
    }

    void update_exit(uint8_t dm, uint64_t tgt, bool ir, bool ii) {
        for (size_t i = 0; i < EXITS; ++i)
            if (exits[i].valid && exits[i].dir_mask == dm) {
                exits[i].next_pc = tgt; exits[i].is_ret = ir; exits[i].is_ind = ii; return;
            }
        for (size_t i = 0; i < EXITS; ++i)
            if (!exits[i].valid) { exits[i] = {true, dm, ir, ii, tgt}; return; }
        exits[exit_rr] = {true, dm, ir, ii, tgt};
        exit_rr = (uint8_t)((exit_rr + 1) % EXITS);
    }
};

template<size_t SETS, size_t WAYS, size_t EXITS>
struct FtbTableT {
    std::array<std::array<FtbEntryT<EXITS>, WAYS>, SETS> tbl;
    static constexpr uint32_t SET_BITS = __builtin_ctzll(SETS);

    static inline uint32_t set_fn(uint64_t pc) { return (uint32_t)(((pc>>2)^(pc>>(2+SET_BITS)))&(SETS-1)); }
    static inline uint32_t tag_fn(uint64_t pc) { return (uint32_t)(((pc>>(2+SET_BITS))^(pc>>(12+SET_BITS)))&0xFFFFF); }

    const FtbEntryT<EXITS>* lookup(uint64_t pc) const {
        uint32_t s = set_fn(pc), t = tag_fn(pc);
        for (size_t w = 0; w < WAYS; ++w)
            if (tbl[s][w].valid && tbl[s][w].tag == t) return &tbl[s][w];
        return nullptr;
    }

    void update(uint64_t pc, uint8_t n_cond, uint8_t actual_dm, uint64_t actual_next, bool ir, bool ii) {
        uint32_t s = set_fn(pc), t = tag_fn(pc);
        int hit = -1;
        for (size_t w = 0; w < WAYS; ++w) if (tbl[s][w].valid && tbl[s][w].tag == t) { hit = (int)w; break; }
        size_t w = 0;
        if (hit >= 0) w = (size_t)hit;
        else {
            bool inv = false;
            for (size_t k = 0; k < WAYS; ++k) if (!tbl[s][k].valid) { w = k; inv = true; break; }
            if (!inv) for (size_t k = 1; k < WAYS; ++k) if (tbl[s][k].lru > tbl[s][w].lru) w = k;
            tbl[s][w] = FtbEntryT<EXITS>{}; tbl[s][w].valid = true; tbl[s][w].tag = t;
            for (int i = 0; i < 8; ++i) tbl[s][w].ctr[i] = ((actual_dm >> i) & 1U) ? 2 : 1;
        }
        auto &e = tbl[s][w];
        e.n_cond = n_cond;
        uint8_t dm = 0;
        for (int i = 0; i < 8; ++i) {
            bool tk = ((actual_dm >> i) & 1U) != 0;
            if (tk) { if (e.ctr[i] < 3) e.ctr[i]++; } else { if (e.ctr[i] > 0) e.ctr[i]--; }
            if (e.ctr[i] >= 2) dm |= (uint8_t)(1U << i);
        }
        e.dom_mask = dm;
        e.update_exit(actual_dm, actual_next, ir, ii);
        uint8_t old = e.lru;
        for (size_t k = 0; k < WAYS; ++k) {
            if (k == w) tbl[s][k].lru = 0;
            else if (tbl[s][k].lru <= old && tbl[s][k].lru < WAYS - 1) tbl[s][k].lru++;
        }
    }
};

// ============================================================================

// ============================================================================
// 3.500 KiB Single-Cycle S1 Mini-TAGE (2 Tagged Banks x 512 entries x 6 slots)
// Total SRAM: 2 * 512 * (9b tag + 6*3b ctr + 1b u) = 28,672 bits = 3.500 KiB
// Runs strictly in parallel with uFTB-512 in S1 (<= 220 ps @ 3.0 GHz N4/N5).
// ============================================================================
struct S1MiniTage {
    static constexpr size_t SETS = 512;
    struct Entry {
        bool     valid = false;
        uint16_t tag = 0;        // 9-bit tag
        uint8_t  u = 0;          // 1-bit usefulness
        uint8_t  ctr[6] = {3,3,3,3,3,3}; // 3-bit saturating counter [0..7], >=4 taken
    };
    std::array<Entry, SETS> t1, t2; // T1: L=10b GHR, T2: L=28b GHR
    uint64_t ghr = 0;

    static inline void hash_t1(uint64_t pc, uint64_t g, uint32_t &idx, uint16_t &tag) {
        uint64_t g10 = g & 0x3FFULL;
        uint64_t h = mix64((pc >> 1) ^ (g10 << 13) ^ (g10 << 3));
        idx = (uint32_t)(h & (SETS - 1));
        tag = (uint16_t)((h >> 9) & 0x1FFU);
    }
    static inline void hash_t2(uint64_t pc, uint64_t g, uint32_t &idx, uint16_t &tag) {
        uint64_t g28 = g & 0xFFFFFFFULL;
        uint64_t h = mix64((pc >> 1) ^ (g28 << 7) ^ (g28 >> 9) ^ 0x9e3779b97f4a7c15ULL);
        idx = (uint32_t)(h & (SETS - 1));
        tag = (uint16_t)((h >> 9) & 0x1FFU);
    }

    // Returns provider: 2=T2, 1=T1, 0=Base(uFTB)
    int predict(uint64_t pc, uint8_t base_dm, uint8_t &out_dm, uint8_t &alt_dm) const {
        uint32_t i1, i2; uint16_t g1, g2;
        hash_t1(pc, ghr, i1, g1);
        hash_t2(pc, ghr, i2, g2);
        bool h1 = t1[i1].valid && t1[i1].tag == g1;
        bool h2 = t2[i2].valid && t2[i2].tag == g2;

        auto read_dm = [](const Entry &e) -> uint8_t {
            uint8_t dm = 0;
            for (int s = 0; s < 6; ++s) if (e.ctr[s] >= 4) dm |= (uint8_t)(1U << s);
            return dm;
        };

        if (h2) {
            out_dm = read_dm(t2[i2]);
            alt_dm = h1 ? read_dm(t1[i1]) : base_dm;
            return 2;
        }
        if (h1) {
            out_dm = read_dm(t1[i1]);
            alt_dm = base_dm;
            return 1;
        }
        out_dm = base_dm;
        alt_dm = base_dm;
        return 0;
    }

    void update(uint64_t pc, uint8_t n_cond, uint8_t actual_dm, uint8_t base_dm) {
        if (n_cond == 0) return;
        uint8_t mask = (uint8_t)((1U << n_cond) - 1U);
        uint8_t pred_dm = 0, alt_dm = 0;
        int prov = predict(pc, base_dm, pred_dm, alt_dm);
        bool ok = ((pred_dm & mask) == (actual_dm & mask));
        bool alt_diff = ((pred_dm & mask) != (alt_dm & mask));

        uint32_t i1, i2; uint16_t g1, g2;
        hash_t1(pc, ghr, i1, g1);
        hash_t2(pc, ghr, i2, g2);

        auto upd_entry = [&](Entry &e) {
            for (int s = 0; s < n_cond; ++s) {
                bool tk = ((actual_dm >> s) & 1U) != 0;
                if (tk) { if (e.ctr[s] < 7) e.ctr[s]++; }
                else    { if (e.ctr[s] > 0) e.ctr[s]--; }
            }
            if (alt_diff) e.u = ok ? 1 : 0;
        };

        auto alloc_entry = [&](Entry &e, uint16_t tag) {
            if (!e.valid || e.u == 0) {
                e.valid = true; e.tag = tag; e.u = 0;
                for (int s = 0; s < 6; ++s) {
                    bool tk = (s < n_cond) ? (((actual_dm >> s) & 1U) != 0) : false;
                    e.ctr[s] = tk ? 4 : 3;
                }
                return true;
            }
            e.u = 0;
            return false;
        };

        if (prov == 2) upd_entry(t2[i2]);
        else if (prov == 1) upd_entry(t1[i1]);

        if (!ok) {
            if (prov == 0) {
                if (!alloc_entry(t1[i1], g1)) alloc_entry(t2[i2], g2);
            } else if (prov == 1) {
                alloc_entry(t2[i2], g2);
            }
        }
        // Shift global history by each conditional branch in the macro-block
        for (int s = 0; s < n_cond; ++s) {
            ghr = (ghr << 1) | ((actual_dm >> s) & 1ULL);
        }
    }
};

// Per-Rung Metric Accumulator
// ============================================================================
struct RungStats {
    uint64_t blocks = 0, insns = 0, unique_lines_sum = 0;
    uint64_t bub_s2 = 0, bub_s3 = 0;
    uint64_t be_flush_cond = 0, be_flush_tgt = 0;
    uint64_t ret_cnt = 0, ret_misp = 0;
    uint64_t ind_cnt = 0, ind_misp = 0;
    uint64_t port_stall_cyc = 0;
    uint64_t tc_hits = 0, tc_lookups = 0;

    void print_row(FILE *fp, const char *name, double total_ins, uint64_t mem_stall, uint64_t l1_miss, uint64_t itlb_miss) const {
        double k = total_ins / 1000.0;
        double avg_blk = blocks ? (double)insns / blocks : 0.0;
        double pure_fe_cyc = (double)blocks + (double)bub_s2 + (double)bub_s3;
        double pure_fe_bw  = total_ins / (pure_fe_cyc > 0 ? pure_fe_cyc : 1.0);
        uint64_t flushes   = be_flush_cond + be_flush_tgt;
        double cyc_14      = pure_fe_cyc + 14.0 * (double)flushes;
        double ipc_14      = total_ins / (cyc_14 > 0 ? cyc_14 : 1.0);
        double ipc_e2e     = total_ins / (cyc_14 + (double)mem_stall);
        double ipc_e2e_pt  = total_ins / (cyc_14 + (double)mem_stall + (double)port_stall_cyc);
        double tc_pct      = tc_lookups ? 100.0 * (double)tc_hits / tc_lookups : 0.0;
        fprintf(fp, "  %-36s | %5.2f | %5.2f | %5.2f | %5.2f | %5.2f | %6.4f | %6.4f | %5.2f | %5.1f%%\n",
                name, avg_blk, pure_fe_bw, ipc_14, ipc_e2e, ipc_e2e_pt,
                ret_misp / k, ind_misp / k, l1_miss / k, tc_pct);
    }
};

// ============================================================================
// Block Framer Instance (runs independently for 2-Taken, 3-Taken, 4-Taken)
// ============================================================================
template<uint8_t MAX_T, uint8_t MAX_C, uint32_t MAX_I, int64_t FAR_T, bool SEAL_RET, size_t EXITS, bool ENABLE_EXTREME, bool ENABLE_3G = false>
struct Framer {
    // Hardware tables
    FtbTableT<64,   4, EXITS> uftb256;
    FtbTableT<1024, 4, EXITS> mftb4k;
    FtbTableT<4096, 4, EXITS> mftb16k;   // used when ENABLE_EXTREME
    Ittage1K                  ittg1k;
    SemanticIttage8K          sittg8k;   // used when ENABLE_EXTREME

    // MTP-3T-TC-3G (3.0 GHz Compromise) hardware tables (used when ENABLE_3G)
    FtbTableT<256,  2, EXITS> uftb512;   // 512-entry 2-way uFTB
    FtbTableT<2048, 4, EXITS> mftb8k;    // 8192-entry 4-way MainFTB
    SemanticIttage4K          sittg4k;   // 4096-entry Semantic-ITTAGE-4K
    TraceCache512             tc512;     // 512-entry Decoded Trace Cache
    Mem32K                    mem32_3g;  // 32KiB 4w 1-Bank L1I + 256K L2I + 64e ITLB
    S1MiniTage                s1_mtage;  // 3.5 KiB Single-Cycle S1 Mini-TAGE (for 3G+)

    std::array<uint64_t, 32> ras = {};
    uint32_t ras_sp = 0;
    uint64_t path_hist = 0;

    // Memory hierarchies & Trace Cache
    Mem32K       mem32;          // 32KiB 4w L1I + Shadow Prefetcher (Rungs 0/1/2/3/4)
    Mem32K       mem32_tc;       // Rung 5: 32KiB L1I + Trace Cache (1024-trace)
    Mem64K       mem64_tc;       // Rung 6: 64KiB 8w Dual-Bank L1I + 512K L2I + 128e ITLB + Trace Cache
    ShadowWalker walker;
    TraceCache   tc5;
    TraceCache   tc6;

    // Active block state
    bool     active = false;
    uint64_t start_pc = 0;
    uint32_t insns = 0;
    uint8_t  taken_cnt = 0, n_cond = 0;
    uint8_t  actual_dm = 0, s4_dm = 0;
    bool     ends_ret = false, ends_ind = false;
    uint8_t  ind_rs1 = 0xFF;
    uint64_t last_ret_ras_pred = 0;
    uint64_t block_lines[16] = {};
    uint32_t n_unique_lines = 0;

    // Cached start-of-block predictions
    const FtbEntryT<EXITS> *s1_e = nullptr, *s2_e = nullptr, *s2_16k_e = nullptr;
    const FtbEntryT<EXITS> *s1_512_e = nullptr, *s2_8k_e = nullptr;
    uint64_t ras_top_start = 0;
    bool     ittg1k_hit = false; uint64_t ittg1k_pc = 0;
    bool     sittg8k_hit = false; uint64_t sittg8k_pc = 0;
    uint64_t snap_ph = 0, snap_crcu = 0;

    // Ahead-Shadow Buffer (ASB) 1R1W SRAM FSM state & telemetry (ENABLE_3G)
    uint8_t  asb_fb_rem = 0;
    uint64_t asb_armed_blks = 0, asb_fb_blks = 0;
    uint64_t g3_s1_hit_blks = 0, g3_s2_ov_blks = 0;
    uint64_t g3_s3_ov_1c_blks = 0, g3_s3_ov_2c_blks = 0;
    uint64_t g3_tc_hit_flushes = 0;

    // 3G+ (with 3.5 KiB S1 Mini-TAGE) ASB FSM state & telemetry
    uint8_t  asb_p_fb_rem = 0;
    uint64_t asb_p_armed_blks = 0, asb_p_fb_blks = 0;
    uint64_t g3p_mtage_hit_blks = 0, g3p_s2_ov_blks = 0;
    uint64_t g3p_s3_ov_1c_blks = 0, g3p_s3_ov_2c_blks = 0;
    uint64_t g3p_tc_hit_flushes = 0;
    int      s1_mtage_prov_snap = 0;
    uint8_t  s1_mtage_dm_snap = 0;

    // Rung stats
    RungStats st_base;    // Rung 0 (2T), Rung 1 (3T), Rung 2 (4T)
    RungStats st_3g;      // MTP-3T-TC-3G (without S1 Mini-TAGE)
    RungStats st_3gp;     // MTP-3T-TC-3G+ (+3.5 KiB S1 Mini-TAGE)
    RungStats st_r3;      // 4T + Strong S1 / Ahead-S3 (0 bubbles)
    RungStats st_r4;      // 4T + Strong S1/Ahead-S3 + Semantic-ITTAGE-8K + FTB-16K + RET-fix
    RungStats st_r5;      // Rung 4 + Trace Cache (1024-trace) on 32K L1I
    RungStats st_r6;      // Rung 5 + 64K 8w Dual-Bank L1I + 512K L2I + 128e ITLB

    void ras_push(uint64_t p) { ras_sp = (ras_sp + 1) & 31U; ras[ras_sp] = p; }
    uint64_t ras_top() const  { return ras[ras_sp]; }
    uint64_t ras_pop()        { uint64_t v = ras[ras_sp]; ras_sp = (ras_sp + 31U) & 31U; return v; }

    void record_line(uint64_t pc) {
        uint64_t cl = pc >> 6;
        for (uint32_t i = 0; i < n_unique_lines; ++i) if (block_lines[i] == cl) return;
        if (n_unique_lines < 16) block_lines[n_unique_lines++] = cl;
    }

    void start_block(uint64_t spc) {
        active = true; start_pc = spc; insns = 0; taken_cnt = 0; n_cond = 0;
        actual_dm = 0; s4_dm = 0; ends_ret = false; ends_ind = false; ind_rs1 = 0xFF;
        n_unique_lines = 0; record_line(spc);
        ras_top_start = ras_top();
        last_ret_ras_pred = ras_top_start;
        snap_ph = path_hist;
        snap_crcu = sem_crcu_hist ^ ((uint64_t)sem_crcu_stk[sem_crcu_sp] << 28);

        s1_e = uftb256.lookup(spc);
        s2_e = mftb4k.lookup(spc);
        ittg1k_hit = ittg1k.predict(spc, snap_ph, ittg1k_pc);

        if constexpr (ENABLE_EXTREME) {
            s2_16k_e = mftb16k.lookup(spc);
        }
        if constexpr (ENABLE_3G) {
            s1_512_e = uftb512.lookup(spc);
            s2_8k_e  = mftb8k.lookup(spc);
            uint8_t base_dm = s1_512_e ? s1_512_e->dom_mask : 0;
            uint8_t alt_dm = 0;
            s1_mtage_prov_snap = s1_mtage.predict(spc, base_dm, s1_mtage_dm_snap, alt_dm);
        }

        // Prefetching for base 32K hierarchy
        uint64_t pf_tgt = spc + 24;
        if (s2_e) { bool ir=false, ii=false; s2_e->lookup_exit(s2_e->dom_mask, pf_tgt, ir, ii); if (ir) pf_tgt = ras_top_start; }
        mem32.prefetch_l1(pf_tgt, true);
        mem32.prefetch_l1(spc + 64, false);
        walker.run_prefetch(spc, mem32);

        if constexpr (ENABLE_3G) {
            uint64_t pf_3g = pf_tgt;
            if (s2_8k_e) { bool ir=false, ii=false; s2_8k_e->lookup_exit(s2_8k_e->dom_mask, pf_3g, ir, ii); if (ir) pf_3g = ras_top_start; }
            mem32_3g.prefetch_l1(pf_3g, true);
            mem32_3g.prefetch_l1(spc + 64, false);
            walker.run_prefetch(spc, mem32_3g);
        }

        if constexpr (ENABLE_EXTREME) {
            mem32_tc.prefetch_l1(pf_tgt, true);
            mem32_tc.prefetch_l1(spc + 64, false);
            walker.run_prefetch(spc, mem32_tc);

            mem64_tc.prefetch_l1(pf_tgt, true);
            mem64_tc.prefetch_l1(spc + 64, false);
            mem64_tc.prefetch_l1(spc + 128, false);
            walker.run_prefetch(spc, mem64_tc);
        }
    }

    void on_branch(BrKind kind, uint64_t br_pc, uint64_t ft_pc, uint64_t next_pc,
                   bool taken, bool s4_pred, uint8_t rs1) {
        if (kind == BR_COND) {
            ends_ret = false;
            ends_ind = false;
            if (n_cond < MAX_C) {
                if (taken)   actual_dm |= (uint8_t)(1U << n_cond);
                if (s4_pred) s4_dm     |= (uint8_t)(1U << n_cond);
                n_cond++;
            }
            if (taken) taken_cnt++;
        } else {
            taken_cnt++;
            bool is_call = (kind == BR_CALL_DIR || kind == BR_CALL_IND);
            bool is_ret  = (kind == BR_RET);
            ends_ret = is_ret;
            ends_ind = (kind == BR_UNCOND_IND || kind == BR_CALL_IND);
            if (is_call) ras_push(ft_pc);
            if (is_ret)  last_ret_ras_pred = ras_pop();
            if (ends_ind) ind_rs1 = rs1;
        }

        int64_t delta = (int64_t)(next_pc - br_pc);
        bool is_ind = (kind == BR_UNCOND_IND || kind == BR_CALL_IND);
        bool is_ret = (kind == BR_RET);
        bool is_far = taken && (llabs(delta) >= FAR_T);

        if (is_ind || (SEAL_RET && is_ret))           seal(3, next_pc);
        else if (is_far)                              seal(2, next_pc);
        else if (taken_cnt >= MAX_T)                  seal(1, next_pc);
        else if (n_cond >= MAX_C || insns >= MAX_I)   seal(0, next_pc);
    }

    void seal(uint8_t et, uint64_t actual_next_pc) {
        if (!active) return;

        // 1. Evaluate Rung Base (Rung 0 for 2T, Rung 1 for 3T, Rung 2 for 4T)
        uint8_t  s1_dm = s1_e ? s1_e->dom_mask : 0;
        uint64_t s1_tgt = start_pc + 24;
        if (s1_e) { bool ir=false, ii=false; s1_e->lookup_exit(s1_dm, s1_tgt, ir, ii); if (ir) s1_tgt = last_ret_ras_pred; }

        uint8_t  s2_dm = s2_e ? s2_e->dom_mask : 0;
        uint64_t s2_tgt = start_pc + 24;
        if (s2_e) { bool ir=false, ii=false; s2_e->lookup_exit(s2_dm, s2_tgt, ir, ii); if (ir) s2_tgt = last_ret_ras_pred; }

        bool s2_ov = (s2_e != nullptr) && (!s1_e || s2_dm != s1_dm || s2_tgt != s1_tgt);
        uint8_t  a2_dm  = s2_ov ? s2_dm  : s1_dm;
        uint64_t a2_tgt = s2_ov ? s2_tgt : s1_tgt;

        uint64_t s4_tgt = a2_tgt;
        if (s2_e) {
            uint64_t t = a2_tgt; bool ir=false, ii=false;
            s2_e->lookup_exit(s4_dm, t, ir, ii);
            if (ir) s4_tgt = last_ret_ras_pred;
            else if (ii && ittg1k_hit) s4_tgt = ittg1k_pc;
            else s4_tgt = t;
        }
        bool s3_ov = (n_cond > 0 && s4_dm != a2_dm) || (s4_tgt != a2_tgt);

        bool dir_ok = (s4_dm == actual_dm);
        bool tgt_ok = (taken_cnt == 0) ? true : (s4_tgt == actual_next_pc);

        // Demand fetch all unique 64B cache lines touched by this block into base 32K L1I
        for (uint32_t i = 0; i < n_unique_lines; ++i) mem32.demand_fetch(block_lines[i] << 6);

        st_base.blocks++; st_base.insns += insns; st_base.unique_lines_sum += n_unique_lines;
        if (s3_ov) st_base.bub_s3 += 2; else if (s2_ov) st_base.bub_s2 += 1;
        if (!dir_ok) st_base.be_flush_cond++; else if (!tgt_ok) st_base.be_flush_tgt++;
        if (ends_ret) { st_base.ret_cnt++; if (s4_tgt != actual_next_pc) st_base.ret_misp++; }
        if (ends_ind) { st_base.ind_cnt++; if (s4_tgt != actual_next_pc) st_base.ind_misp++; }
        if (n_unique_lines > 1) st_base.port_stall_cyc += (n_unique_lines - 1);

        // 1b. If ENABLE_3G (Framer B = 3-Taken), evaluate MTP-3T-TC-3G (3.0 GHz Compromise) with ASB FSM!
        if constexpr (ENABLE_3G) {
            uint8_t  g3_s1_dm = s1_512_e ? s1_512_e->dom_mask : 0;
            uint64_t g3_s1_tgt = start_pc + 24;
            if (s1_512_e) { bool ir=false, ii=false; s1_512_e->lookup_exit(g3_s1_dm, g3_s1_tgt, ir, ii); if (ir) g3_s1_tgt = last_ret_ras_pred; }

            uint8_t  g3_s2_dm = s2_8k_e ? s2_8k_e->dom_mask : 0;
            uint64_t g3_s2_tgt = start_pc + 24;
            if (s2_8k_e) { bool ir=false, ii=false; s2_8k_e->lookup_exit(g3_s2_dm, g3_s2_tgt, ir, ii); if (ir) g3_s2_tgt = last_ret_ras_pred; }

            bool g3_s2_ov = (s2_8k_e != nullptr) && (!s1_512_e || g3_s2_dm != g3_s1_dm || g3_s2_tgt != g3_s1_tgt);
            uint8_t  g3_a2_dm  = g3_s2_ov ? g3_s2_dm  : g3_s1_dm;
            uint64_t g3_a2_tgt = g3_s2_ov ? g3_s2_tgt : g3_s1_tgt;

            uint16_t ppu_fp = (ind_rs1 < 32) ? sem_reg_fp[ind_rs1] : 0;
            uint64_t s4k_pc = 0;
            int s4k_prov = sittg4k.predict(start_pc, snap_ph, snap_crcu, ppu_fp, s4k_pc);

            uint64_t g3_tgt = g3_a2_tgt;
            if (s2_8k_e) {
                uint64_t t = g3_a2_tgt; bool ir=false, ii=false;
                s2_8k_e->lookup_exit(s4_dm, t, ir, ii);
                if (ir) g3_tgt = last_ret_ras_pred;
                else if (ii && s4k_prov >= 0) g3_tgt = s4k_pc;
                else g3_tgt = t;
            }
            if (ends_ret && (!s2_8k_e)) g3_tgt = last_ret_ras_pred;
            if (ends_ind && (!s2_8k_e) && s4k_prov >= 0) g3_tgt = s4k_pc;

            bool g3_s3_ov  = (n_cond > 0 && s4_dm != g3_a2_dm) || (g3_tgt != g3_a2_tgt);
            bool g3_tgt_ok = (taken_cnt == 0) ? true : (g3_tgt == actual_next_pc);

            bool armed = (asb_fb_rem == 0);
            if (armed) asb_armed_blks++; else asb_fb_blks++;
            if (s1_512_e != nullptr) g3_s1_hit_blks++;

            st_3g.blocks++; st_3g.insns += insns; st_3g.unique_lines_sum += n_unique_lines;
            if (g3_s3_ov) {
                if (armed) { st_3g.bub_s3 += 1; g3_s3_ov_1c_blks++; }
                else       { st_3g.bub_s3 += 2; g3_s3_ov_2c_blks++; }
            } else if (g3_s2_ov) {
                st_3g.bub_s2 += 1; g3_s2_ov_blks++;
            }

            bool be_flush = false;
            if (!dir_ok) { st_3g.be_flush_cond++; be_flush = true; }
            else if (!g3_tgt_ok) { st_3g.be_flush_tgt++; be_flush = true; }
            if (ends_ret) { st_3g.ret_cnt++; if (g3_tgt != actual_next_pc) st_3g.ret_misp++; }
            if (ends_ind) { st_3g.ind_cnt++; if (g3_tgt != actual_next_pc) st_3g.ind_misp++; }

            st_3g.tc_lookups++;
            bool tc512_hit = tc512.lookup(start_pc, s4_dm);
            if (tc512_hit) {
                st_3g.tc_hits++;
                if (be_flush) g3_tc_hit_flushes++;
            } else {
                for (uint32_t i = 0; i < n_unique_lines; ++i) mem32_3g.demand_fetch(block_lines[i] << 6);
                if (n_unique_lines > 1) st_3g.port_stall_cyc += (n_unique_lines - 1);
            }
            tc512.insert(start_pc, actual_dm);

            // Strict 1R1W SRAM ASB Auto-Rearm FSM:
            // Any S2/S3/Backend redirect poisons the in-flight ahead read -> 2-block fallback window (target + 1 follower)
            if (be_flush || g3_s3_ov || g3_s2_ov) asb_fb_rem = 2;
            else if (asb_fb_rem > 0) asb_fb_rem--;

            // --- Evaluate 3G+: MTP-3T-TC-3G + 3.5 KiB Single-Cycle S1 Mini-TAGE ---
            uint8_t cmask = (n_cond > 0) ? (uint8_t)((1U << n_cond) - 1U) : 0;
            uint8_t gp_s1_dm = (s1_mtage_prov_snap > 0) ? (s1_mtage_dm_snap & cmask) : g3_s1_dm;
            uint64_t gp_s1_tgt = start_pc + 24;
            if (s1_512_e) { bool ir=false, ii=false; s1_512_e->lookup_exit(gp_s1_dm, gp_s1_tgt, ir, ii); if (ir) gp_s1_tgt = last_ret_ras_pred; }

            // S2 MainFTB-8K preserves S1 Mini-TAGE direction if T1/T2 hit (only overrides structure/target or when T1/T2 missed)
            uint8_t gp_s2_dm = (s1_mtage_prov_snap > 0) ? (s1_mtage_dm_snap & cmask) : g3_s2_dm;
            uint64_t gp_s2_tgt = start_pc + 24;
            if (s2_8k_e) { bool ir=false, ii=false; s2_8k_e->lookup_exit(gp_s2_dm, gp_s2_tgt, ir, ii); if (ir) gp_s2_tgt = last_ret_ras_pred; }

            bool gp_s2_ov = (s2_8k_e != nullptr) && (!s1_512_e || gp_s2_dm != gp_s1_dm || gp_s2_tgt != gp_s1_tgt);
            uint8_t  gp_a2_dm  = gp_s2_ov ? gp_s2_dm  : gp_s1_dm;
            uint64_t gp_a2_tgt = gp_s2_ov ? gp_s2_tgt : gp_s1_tgt;

            bool gp_s3_ov = (n_cond > 0 && s4_dm != gp_a2_dm) || (g3_tgt != gp_a2_tgt);

            bool armed_p = (asb_p_fb_rem == 0);
            if (armed_p) asb_p_armed_blks++; else asb_p_fb_blks++;
            if (s1_mtage_prov_snap > 0) g3p_mtage_hit_blks++;

            st_3gp.blocks++; st_3gp.insns += insns; st_3gp.unique_lines_sum += n_unique_lines;
            if (gp_s3_ov) {
                if (armed_p) { st_3gp.bub_s3 += 1; g3p_s3_ov_1c_blks++; }
                else         { st_3gp.bub_s3 += 2; g3p_s3_ov_2c_blks++; }
            } else if (gp_s2_ov) {
                st_3gp.bub_s2 += 1; g3p_s2_ov_blks++;
            }
            if (!dir_ok) st_3gp.be_flush_cond++; else if (!g3_tgt_ok) st_3gp.be_flush_tgt++;
            if (ends_ret) { st_3gp.ret_cnt++; if (g3_tgt != actual_next_pc) st_3gp.ret_misp++; }
            if (ends_ind) { st_3gp.ind_cnt++; if (g3_tgt != actual_next_pc) st_3gp.ind_misp++; }
            st_3gp.tc_lookups++;
            if (tc512_hit) {
                st_3gp.tc_hits++;
                if (be_flush) g3p_tc_hit_flushes++;
            } else {
                if (n_unique_lines > 1) st_3gp.port_stall_cyc += (n_unique_lines - 1);
            }

            if (be_flush || gp_s3_ov || gp_s2_ov) asb_p_fb_rem = 2;
            else if (asb_p_fb_rem > 0) asb_p_fb_rem--;

            // Train S1 Mini-TAGE + FTBs + SemITTAGE-4K
            s1_mtage.update(start_pc, n_cond, actual_dm, g3_s1_dm);
            if (taken_cnt > 0 || n_cond > 0) {
                uftb512.update(start_pc, n_cond, actual_dm, actual_next_pc, ends_ret, ends_ind);
                mftb8k.update(start_pc, n_cond, actual_dm, actual_next_pc, ends_ret, ends_ind);
            }
            if (ends_ind) sittg4k.update(start_pc, snap_ph, snap_crcu, ppu_fp, actual_next_pc);
        }

        // 2. If ENABLE_EXTREME (Framer C = 4-Taken), evaluate Rungs 3, 4, 5, 6 in lockstep!
        if constexpr (ENABLE_EXTREME) {
            // --- Rung 3: 4-Taken + Strong S1 (1c MainFTB) + Ahead-Pipelined S3 (0 bubbles!) ---
            st_r3.blocks++; st_r3.insns += insns; st_r3.unique_lines_sum += n_unique_lines;
            // Strong S1 + Ahead-S3 eliminates S2 (+1c) and S3 (+2c) override bubbles
            if (!dir_ok) st_r3.be_flush_cond++; else if (!tgt_ok) st_r3.be_flush_tgt++;
            if (ends_ret) { st_r3.ret_cnt++; if (s4_tgt != actual_next_pc) st_r3.ret_misp++; }
            if (ends_ind) { st_r3.ind_cnt++; if (s4_tgt != actual_next_pc) st_r3.ind_misp++; }
            if (n_unique_lines > 1) st_r3.port_stall_cyc += (n_unique_lines - 1);

            // --- Rung 4: + Semantic-ITTAGE-8K + FTB-16K + Pre-Decode RET-RAS Fix ---
            uint16_t ppu_fp = (ind_rs1 < 32) ? sem_reg_fp[ind_rs1] : 0;
            uint64_t s8_pc = 0;
            int s8_prov = sittg8k.predict(start_pc, snap_ph, snap_crcu, ppu_fp, s8_pc);
            uint64_t r4_tgt = start_pc + 24;
            if (s2_16k_e) {
                uint64_t t = start_pc + 24; bool ir=false, ii=false;
                s2_16k_e->lookup_exit(s4_dm, t, ir, ii);
                if (ir) r4_tgt = last_ret_ras_pred;
                else if (ii && s8_prov >= 0) r4_tgt = s8_pc;
                else r4_tgt = t;
            }
            // Pre-decode/FTB-miss RET recovery: even on cold FTB miss, if block ends in RET, RAS supplies target
            if (ends_ret && (!s2_16k_e)) r4_tgt = last_ret_ras_pred;
            if (ends_ind && (!s2_16k_e) && s8_prov >= 0) r4_tgt = s8_pc;

            bool r4_tgt_ok = (taken_cnt == 0) ? true : (r4_tgt == actual_next_pc);
            st_r4.blocks++; st_r4.insns += insns; st_r4.unique_lines_sum += n_unique_lines;
            if (!dir_ok) st_r4.be_flush_cond++; else if (!r4_tgt_ok) st_r4.be_flush_tgt++;
            if (ends_ret) { st_r4.ret_cnt++; if (r4_tgt != actual_next_pc) st_r4.ret_misp++; }
            if (ends_ind) { st_r4.ind_cnt++; if (r4_tgt != actual_next_pc) st_r4.ind_misp++; }
            if (n_unique_lines > 1) st_r4.port_stall_cyc += (n_unique_lines - 1);

            // --- Rung 5: Rung 4 + Decoded Trace Cache (1024-Trace, 32K 1-Bank L1I) ---
            st_r5.blocks++; st_r5.insns += insns; st_r5.unique_lines_sum += n_unique_lines;
            if (!dir_ok) st_r5.be_flush_cond++; else if (!r4_tgt_ok) st_r5.be_flush_tgt++;
            if (ends_ret) { st_r5.ret_cnt++; if (r4_tgt != actual_next_pc) st_r5.ret_misp++; }
            if (ends_ind) { st_r5.ind_cnt++; if (r4_tgt != actual_next_pc) st_r5.ind_misp++; }
            st_r5.tc_lookups++;
            bool tc5_hit = tc5.lookup(start_pc, s4_dm);
            if (tc5_hit) {
                st_r5.tc_hits++;
                // Trace Cache hit bypasses L1I/ITLB and delivers all segments in 1 cycle!
            } else {
                for (uint32_t i = 0; i < n_unique_lines; ++i) mem32_tc.demand_fetch(block_lines[i] << 6);
                if (n_unique_lines > 1) st_r5.port_stall_cyc += (n_unique_lines - 1);
            }
            tc5.insert(start_pc, actual_dm);

            // --- Rung 6: Rung 5 + 64KiB 8-way Dual-Bank L1I (2 lines/cyc) + 512K L2I + 128e ITLB ---
            st_r6.blocks++; st_r6.insns += insns; st_r6.unique_lines_sum += n_unique_lines;
            if (!dir_ok) st_r6.be_flush_cond++; else if (!r4_tgt_ok) st_r6.be_flush_tgt++;
            if (ends_ret) { st_r6.ret_cnt++; if (r4_tgt != actual_next_pc) st_r6.ret_misp++; }
            if (ends_ind) { st_r6.ind_cnt++; if (r4_tgt != actual_next_pc) st_r6.ind_misp++; }
            st_r6.tc_lookups++;
            bool tc6_hit = tc6.lookup(start_pc, s4_dm);
            if (tc6_hit) {
                st_r6.tc_hits++;
            } else {
                for (uint32_t i = 0; i < n_unique_lines; ++i) mem64_tc.demand_fetch(block_lines[i] << 6);
                // Dual-Bank L1I fetches 2 disjoint 64B lines per cycle!
                if (n_unique_lines > 2) st_r6.port_stall_cyc += ((n_unique_lines + 1) / 2 - 1);
            }
            tc6.insert(start_pc, actual_dm);

            // Train Rung 4+ structures
            if (taken_cnt > 0 || n_cond > 0) mftb16k.update(start_pc, n_cond, actual_dm, actual_next_pc, ends_ret, ends_ind);
            if (ends_ind) sittg8k.update(start_pc, snap_ph, snap_crcu, ppu_fp, actual_next_pc);
        }

        // Train base FTB / ITTAGE / Shadow Walker
        if (taken_cnt > 0 || n_cond > 0) {
            uftb256.update(start_pc, n_cond, actual_dm, actual_next_pc, ends_ret, ends_ind);
            mftb4k.update(start_pc, n_cond, actual_dm, actual_next_pc, ends_ret, ends_ind);
            walker.train(start_pc, actual_dm, et);
        }
        if (ends_ind) ittg1k.update(start_pc, snap_ph, actual_next_pc);
        path_hist = (path_hist << 2) ^ ((start_pc >> 2) & 0x3FULL);
        active = false;
    }
};

// 3 parallel framers:
//   f2t: Baseline 2-Taken (RET-Sealed, 4 exits)
//   f3t: 3-Taken (Unsealed RET, 6 Cond, 32 insns, 6 exits)
//   f4t: 4-Taken (Unsealed RET, 8 Cond, 40 insns, 8 exits) + Extreme Rungs 3..6
static Framer<2, 4, 24, 2048, true,  4, false, false> *f2t = nullptr;
static Framer<3, 6, 32, 4096, false, 6, false, true>  *f3t = nullptr;
static Framer<4, 8, 40, 4096, false, 8, true,  false> *f4t = nullptr;

static inline void drain_ppu_queue(uint64_t id) {
    while (!ppu_delay_q.empty() && ppu_delay_q.front().ready_blk <= id) {
        for (const auto &op : *ppu_delay_q.front().ops) {
            ns_sem_mtp::cbp2016_tage_sc_l.PushRegProd(op.pc, op.rd, op.rs1, op.rs2, op.is_load, op.prod_kind, op.is_cmp_op);
            if (op.rd > 0 && op.rd < 32) {
                sem_reg_fp[op.rd] = (uint16_t)(((op.pc >> 2) & 0x1FFU) | ((uint16_t)op.prod_kind << 9) | (op.is_load ? 0x800U : 0U));
            }
        }
        ppu_delay_q.pop_front();
    }
}

static void cb_entry_hit(unsigned int, void *) { seen_entry = true; }

static void cb_tb_exec(unsigned int, void *userdata) {
    const TbMeta *m = (const TbMeta *)userdata;
    if ((entry_pc && !seen_entry) || !m->user_tb) {
        if (f2t->active) f2t->seal(4, m->start_pc);
        if (f3t->active) f3t->seal(4, m->start_pc);
        if (f4t->active) f4t->seal(4, m->start_pc);
        prev_valid = false;
        return;
    }
    if (limit_insns && pure_insns >= limit_insns) return;

    if (prev_valid) {
        uint64_t next_pc = m->start_pc;
        bool taken = (prev_br_kind == BR_COND) ? (next_pc != prev_fallthrough) : true;
        bool s4_pred = true;
        total_br++;

        if (prev_br_kind == BR_COND) {
            cond_br++;
            ns_sem_mtp::cbp2016_tage_sc_l.SetCondRegs(prev_rs1, prev_rs2);
            s4_pred = ns_sem_mtp::cbp2016_tage_sc_l.predict_using_given_hist(
                0, 0, prev_br_pc, ns_sem_mtp::cbp2016_tage_sc_l.active_hist, true);
            if (s4_pred != taken) s4_cond_misp++;
            ns_sem_mtp::cbp2016_tage_sc_l.update(prev_br_pc, taken, s4_pred, next_pc, ns_sem_mtp::cbp2016_tage_sc_l.active_hist);
            ns_sem_mtp::cbp2016_tage_sc_l.HistoryUpdate(prev_br_pc, 1, s4_pred, taken, next_pc);
        } else {
            int bt = (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND || prev_br_kind == BR_RET) ? 2 : 0;
            ns_sem_mtp::cbp2016_tage_sc_l.TrackOtherInst(prev_br_pc, bt, true, true, next_pc);
            bool is_call = (prev_br_kind == BR_CALL_DIR || prev_br_kind == BR_CALL_IND);
            bool is_ret  = (prev_br_kind == BR_RET);
            if (is_call) {
                sem_crcu_sp = (sem_crcu_sp + 1) & 7U;
                sem_crcu_stk[sem_crcu_sp] = (uint16_t)((prev_fallthrough >> 2) & 0xFFFU);
                sem_crcu_hist = ((sem_crcu_hist << 3) ^ ((prev_br_pc >> 2) & 0x7FU)) & 0xFFFFFFFULL;
            } else if (is_ret) {
                sem_crcu_sp = (sem_crcu_sp + 7U) & 7U;
                sem_crcu_hist = ((sem_crcu_hist << 2) ^ 0x3ULL) & 0xFFFFFFFULL;
            }
            if (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND)
                ns_sem_mtp::cbp2016_tage_sc_l.TrackIndTarget(next_pc);
            if (is_call || is_ret)
                ns_sem_mtp::cbp2016_tage_sc_l.TrackCallRet(is_call, is_ret, prev_br_pc, prev_fallthrough);
        }

        f2t->on_branch(prev_br_kind, prev_br_pc, prev_fallthrough, next_pc, taken, s4_pred, prev_rs1);
        f3t->on_branch(prev_br_kind, prev_br_pc, prev_fallthrough, next_pc, taken, s4_pred, prev_rs1);
        f4t->on_branch(prev_br_kind, prev_br_pc, prev_fallthrough, next_pc, taken, s4_pred, prev_rs1);
        drain_ppu_queue(f2t->st_base.blocks);
    }

    if (!f2t->active) f2t->start_block(m->start_pc); else f2t->record_line(m->start_pc);
    if (!f3t->active) f3t->start_block(m->start_pc); else f3t->record_line(m->start_pc);
    if (!f4t->active) f4t->start_block(m->start_pc); else f4t->record_line(m->start_pc);

    if (!m->ops.empty()) {
        if (ppu_lag == 0) {
            for (const auto &op : m->ops) {
                ns_sem_mtp::cbp2016_tage_sc_l.PushRegProd(op.pc, op.rd, op.rs1, op.rs2, op.is_load, op.prod_kind, op.is_cmp_op);
                if (op.rd > 0 && op.rd < 32)
                    sem_reg_fp[op.rd] = (uint16_t)(((op.pc >> 2) & 0x1FFU) | ((uint16_t)op.prod_kind << 9) | (op.is_load ? 0x800U : 0U));
            }
        } else {
            ppu_delay_q.push_back({f2t->st_base.blocks + ppu_lag, &m->ops});
        }
    }

    pure_insns += m->n_insns;
    f2t->insns += m->n_insns;
    f3t->insns += m->n_insns;
    f4t->insns += m->n_insns;

    if (m->br_kind != BR_NONE) {
        prev_valid = true; prev_br_pc = m->br_pc; prev_fallthrough = m->fallthrough_pc;
        prev_br_kind = m->br_kind; prev_rs1 = m->br_rs1; prev_rs2 = m->br_rs2;
    } else {
        prev_valid = false;
        uint64_t next_seq = m->start_pc + m->n_insns * 4;
        if (f2t->insns >= 24) f2t->seal(0, next_seq);
        if (f3t->insns >= 32) f3t->seal(0, next_seq);
        if (f4t->insns >= 40) f4t->seal(0, next_seq);
    }
}

static void vcpu_tb_trans(struct qemu_plugin_tb *tb, void *) {
    size_t n = qemu_plugin_tb_n_insns(tb);
    uint64_t tb_pc = qemu_plugin_tb_vaddr(tb);
    bool user_tb = is_user_pc(tb_pc);
    BrKind last_kind = BR_NONE; uint64_t last_br_pc = 0, last_ft = 0; uint8_t last_rs1 = 0xFF, last_rs2 = 0xFF;

    TbMeta *m = new TbMeta(); m->start_pc = tb_pc; m->n_insns = (uint32_t)n; m->user_tb = user_tb;
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t ipc = qemu_plugin_insn_vaddr(insn);
        if (entry_pc && ipc == entry_pc) qemu_plugin_register_vcpu_insn_exec_cb(insn, cb_entry_hit, QEMU_PLUGIN_CB_NO_REGS, nullptr);
        if (user_tb) {
            size_t sz = qemu_plugin_insn_size(insn);
            if (sz == 2 || sz == 4) {
                uint8_t buf[4] = {0};
                if (qemu_plugin_insn_data(insn, buf, sz) == sz) {
                    BrKind k; uint8_t r1, r2; ProdOp pop; bool has_p;
                    decode_rv64_insn(buf, sz, ipc, k, r1, r2, pop, has_p);
                    if (has_p) m->ops.push_back(pop);
                    if (i + 1 == n && k != BR_NONE) { last_kind = k; last_br_pc = ipc; last_ft = ipc + sz; last_rs1 = r1; last_rs2 = r2; }
                }
            }
        }
    }
    m->br_pc = last_br_pc; m->fallthrough_pc = last_ft; m->br_kind = last_kind; m->br_rs1 = last_rs1; m->br_rs2 = last_rs2;
    g_mutex_lock(&meta_lock); g_ptr_array_add(tb_meta_pool, m); g_mutex_unlock(&meta_lock);
    qemu_plugin_register_vcpu_tb_exec_cb(tb, cb_tb_exec, QEMU_PLUGIN_CB_NO_REGS, m);
}

static void free_tb_meta(gpointer p) { delete (TbMeta *)p; }

static void plugin_exit(void *) {
    if (f2t->active) f2t->seal(4, 0);
    if (f3t->active) f3t->seal(4, 0);
    if (f4t->active) f4t->seal(4, 0);

    double ins = (double)(pure_insns ? pure_insns : 1);
    FILE *fp = out_path ? fopen(out_path, "w") : stdout;
    if (!fp) fp = stdout;

    fprintf(fp, "\n=========================================================================================================================\n");
    fprintf(fp, "  SEMANTAGE-MTP-192 Timing-Unconstrained Extreme Frontend Ablation Ladder (ppu_lag=%u)\n", ppu_lag);
    fprintf(fp, "  Pure User Insns: %llu | CondBr: %llu | CondBr MPKI: %.4f\n",
            (unsigned long long)pure_insns, (unsigned long long)cond_br, 1000.0 * s4_cond_misp / ins);
    fprintf(fp, "=========================================================================================================================\n");
    fprintf(fp, "  Rung Configuration                   | In/Bk | FE-BW | 14cIP | E2E   | E2E-P | RetMPK | IndMPK | L1MPK | TC-Hit\n");
    fprintf(fp, "-------------------------------------------------------------------------------------------------------------------------\n");
    f2t->st_base.print_row(fp, "R0: Baseline 2T (3GHz, 32K L1I)",      ins, f2t->mem32.stall_cycles,    f2t->mem32.l1i.misses,    f2t->mem32.itlb.misses);
    f3t->st_base.print_row(fp, "R1: + 3-Taken (Unsealed RET, 6C)",     ins, f3t->mem32.stall_cycles,    f3t->mem32.l1i.misses,    f3t->mem32.itlb.misses);
    f4t->st_base.print_row(fp, "R2: + 4-Taken (Unsealed RET, 8C)",     ins, f4t->mem32.stall_cycles,    f4t->mem32.l1i.misses,    f4t->mem32.itlb.misses);
    f4t->st_r3.print_row(  fp, "R3: + Strong S1 + Ahead-S3 (0-Bub)",   ins, f4t->mem32.stall_cycles,    f4t->mem32.l1i.misses,    f4t->mem32.itlb.misses);
    f4t->st_r4.print_row(  fp, "R4: + SemITTAGE-8K + FTB-16K + RET",   ins, f4t->mem32.stall_cycles,    f4t->mem32.l1i.misses,    f4t->mem32.itlb.misses);
    f4t->st_r5.print_row(  fp, "R5: + TraceCache-1K (32K 1-Bank L1I)", ins, f4t->mem32_tc.stall_cycles, f4t->mem32_tc.l1i.misses, f4t->mem32_tc.itlb.misses);
    f4t->st_r6.print_row(  fp, "R6: + 64K 8w Dual-Bank L1I + 512K L2", ins, f4t->mem64_tc.stall_cycles, f4t->mem64_tc.l1i.misses, f4t->mem64_tc.itlb.misses);
    fprintf(fp, "-------------------------------------------------------------------------------------------------------------------------\n");
    f3t->st_3g.print_row(  fp, "3G:  MTP-3T-TC-3G  (Base S1 uFTB512)", ins, f3t->mem32_3g.stall_cycles, f3t->mem32_3g.l1i.misses, f3t->mem32_3g.itlb.misses);
    f3t->st_3gp.print_row( fp, "3G+: MTP-3T-TC-3G+ (+3.5K S1 mTAGE)",  ins, f3t->mem32_3g.stall_cycles, f3t->mem32_3g.l1i.misses, f3t->mem32_3g.itlb.misses);
    fprintf(fp, "=========================================================================================================================\n");
    {
        double b3 = f3t->st_3g.blocks ? (double)f3t->st_3g.blocks : 1.0;
        double armed_pct = 100.0 * (double)f3t->asb_armed_blks / b3;
        double fb_pct    = 100.0 * (double)f3t->asb_fb_blks / b3;
        double s1_hit_pct = 100.0 * (double)f3t->g3_s1_hit_blks / b3;
        double s2_ov_pct  = 100.0 * (double)f3t->g3_s2_ov_blks / b3;
        double s3_1c_pct  = 100.0 * (double)f3t->g3_s3_ov_1c_blks / b3;
        double s3_2c_pct  = 100.0 * (double)f3t->g3_s3_ov_2c_blks / b3;
        double avg_bub_3g = (double)(f3t->st_3g.bub_s2 + f3t->st_3g.bub_s3) / b3;
        double avg_bub_r1 = (double)(f3t->st_base.bub_s2 + f3t->st_base.bub_s3) / (f3t->st_base.blocks ? (double)f3t->st_base.blocks : 1.0);
        uint64_t fl3g = f3t->st_3g.be_flush_cond + f3t->st_3g.be_flush_tgt;
        double pure_cyc_3g = (double)f3t->st_3g.blocks + (double)f3t->st_3g.bub_s2 + (double)f3t->st_3g.bub_s3;
        // 12c shortened backend flush penalty on TC-hit redirects (saves 2 cycles by bypassing L1I+Decode)
        double cyc_12_e2ep = pure_cyc_3g + 14.0 * (double)fl3g - 2.0 * (double)f3t->g3_tc_hit_flushes
                             + (double)f3t->mem32_3g.stall_cycles + (double)f3t->st_3g.port_stall_cyc;
        double ipc_12_e2ep = ins / (cyc_12_e2ep > 0 ? cyc_12_e2ep : 1.0);
        fprintf(fp, "  MTP-3T-TC-3G ASB & 3.0GHz Telemetry (strict 1R1W SRAM):\n");
        fprintf(fp, "    uFTB-512 Hit: %.2f%% | ASB Armed: %.2f%% | ASB Fallback (2-blk): %.2f%%\n",
                s1_hit_pct, armed_pct, fb_pct);
        fprintf(fp, "    Overrides: S2=%.2f%% | Ahead-S3(1c)=%.2f%% | Fallback-S3(2c)=%.2f%% | AvgBub/Blk: %.3f (vs R1 %.3f)\n",
                s2_ov_pct, s3_1c_pct, s3_2c_pct, avg_bub_3g, avg_bub_r1);
        fprintf(fp, "    Backend Flushes (Cond/Tgt): %llu/%llu | E2E-P (12c TC-shortened): %.2f IPC\n",
                (unsigned long long)f3t->st_3g.be_flush_cond, (unsigned long long)f3t->st_3g.be_flush_tgt, ipc_12_e2ep);

        double bp = f3t->st_3gp.blocks ? (double)f3t->st_3gp.blocks : 1.0;
        double p_armed = 100.0 * (double)f3t->asb_p_armed_blks / bp;
        double p_fb    = 100.0 * (double)f3t->asb_p_fb_blks / bp;
        double p_mtage = 100.0 * (double)f3t->g3p_mtage_hit_blks / bp;
        double p_s2    = 100.0 * (double)f3t->g3p_s2_ov_blks / bp;
        double p_s3_1c = 100.0 * (double)f3t->g3p_s3_ov_1c_blks / bp;
        double p_s3_2c = 100.0 * (double)f3t->g3p_s3_ov_2c_blks / bp;
        double p_bub   = (double)(f3t->st_3gp.bub_s2 + f3t->st_3gp.bub_s3) / bp;
        uint64_t fl3gp = f3t->st_3gp.be_flush_cond + f3t->st_3gp.be_flush_tgt;
        double pure_cyc_3gp = (double)f3t->st_3gp.blocks + (double)f3t->st_3gp.bub_s2 + (double)f3t->st_3gp.bub_s3;
        double cyc_12_3gp = pure_cyc_3gp + 14.0 * (double)fl3gp - 2.0 * (double)f3t->g3p_tc_hit_flushes
                            + (double)f3t->mem32_3g.stall_cycles + (double)f3t->st_3gp.port_stall_cyc;
        double ipc_12_3gp = ins / (cyc_12_3gp > 0 ? cyc_12_3gp : 1.0);
        fprintf(fp, "  MTP-3T-TC-3G+ (+3.5 KiB S1 Mini-TAGE) Telemetry (strict 1R1W SRAM):\n");
        fprintf(fp, "    S1 Mini-TAGE Hit: %.2f%% | ASB Armed: %.2f%% | ASB Fallback (2-blk): %.2f%%\n",
                p_mtage, p_armed, p_fb);
        fprintf(fp, "    Overrides: S2=%.2f%% | Ahead-S3(1c)=%.2f%% | Fallback-S3(2c)=%.2f%% | AvgBub/Blk: %.3f (vs 3G %.3f)\n",
                p_s2, p_s3_1c, p_s3_2c, p_bub, avg_bub_3g);
        fprintf(fp, "    E2E-P (12c TC-shortened): %.2f IPC\n", ipc_12_3gp);
    }
    fprintf(fp, "  Avg Unique 64B Lines/Blk: 2T=%.2f | 3T=%.2f | 4T=%.2f\n",
            f2t->st_base.blocks ? (double)f2t->st_base.unique_lines_sum / f2t->st_base.blocks : 0.0,
            f3t->st_base.blocks ? (double)f3t->st_base.unique_lines_sum / f3t->st_base.blocks : 0.0,
            f4t->st_base.blocks ? (double)f4t->st_base.unique_lines_sum / f4t->st_base.blocks : 0.0);
    fprintf(fp, "  Backend Flushes (Cond / Tgt): R0=%llu/%llu | R2=%llu/%llu | R4=%llu/%llu\n",
            (unsigned long long)f2t->st_base.be_flush_cond, (unsigned long long)f2t->st_base.be_flush_tgt,
            (unsigned long long)f4t->st_base.be_flush_cond, (unsigned long long)f4t->st_base.be_flush_tgt,
            (unsigned long long)f4t->st_r4.be_flush_cond,   (unsigned long long)f4t->st_r4.be_flush_tgt);
    fprintf(fp, "=========================================================================================================================\n");

    if (fp != stdout) fclose(fp);
    g_free(out_path);
    if (tb_meta_pool) g_ptr_array_free(tb_meta_pool, TRUE);
    delete f2t; delete f3t; delete f4t;
}

QEMU_PLUGIN_EXPORT
int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *, int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) tok = g_strsplit(argv[i], "=", 2);
        if (g_strcmp0(tok[0], "entry") == 0 && tok[1]) entry_pc = g_ascii_strtoull(tok[1], nullptr, 0);
        else if (g_strcmp0(tok[0], "out") == 0 && tok[1]) { g_free(out_path); out_path = g_strdup(tok[1]); }
        else if (g_strcmp0(tok[0], "limit") == 0 && tok[1]) limit_insns = g_ascii_strtoull(tok[1], nullptr, 0);
        else if (g_strcmp0(tok[0], "ppu_lag") == 0 && tok[1]) ppu_lag = (uint32_t)g_ascii_strtoull(tok[1], nullptr, 0);
        else { fprintf(stderr, "qemu_plugin_semantage_extreme_fe: unknown option '%s'\n", argv[i]); return -1; }
    }
    ns_sem_mtp::cbp2016_tage_sc_l.setup();
    f2t = new Framer<2, 4, 24, 2048, true,  4, false, false>();
    f3t = new Framer<3, 6, 32, 4096, false, 6, false, true>();
    f4t = new Framer<4, 8, 40, 4096, false, 8, true,  false>();
    g_mutex_init(&meta_lock);
    tb_meta_pool = g_ptr_array_new_with_free_func(free_tb_meta);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans, nullptr);
    qemu_plugin_register_atexit_cb(id, plugin_exit, nullptr);
    return 0;
}
