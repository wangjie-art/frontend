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
#include <unordered_map>
#include <iostream>
#include <vector>

extern "C" {
#include <qemu-plugin.h>
}

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

namespace ns_sem_mtp {
#undef _TAGE_PREDICTOR_H_
#include "semantage_mtp_192.h"
}

enum BrKind : int8_t {
    BR_NONE = -1, BR_COND = 0, BR_UNCOND_DIR = 1, BR_UNCOND_IND = 2,
    BR_CALL_DIR = 3, BR_CALL_IND = 4, BR_RET = 5
};

enum ProdKind : uint8_t { PROD_ALU_IMM = 0, PROD_ALU_2REG = 1, PROD_SLOW_FP = 2, PROD_LOAD = 3 };

struct ProdOp {
    uint64_t pc; uint8_t rd, rs1, rs2; bool is_load; uint8_t prod_kind; bool is_cmp_op;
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
static uint32_t  ppu_lag = 3; // Default 3.0 GHz decoupled frontend lag = 3 macro-blocks
static bool      seen_entry = false;

static bool      prev_valid = false;
static uint64_t  prev_br_pc = 0, prev_fallthrough = 0;
static BrKind    prev_br_kind = BR_NONE;
static uint8_t   prev_rs1 = 0xFF, prev_rs2 = 0xFF;

static uint64_t  pure_insns = 0, total_br = 0, cond_br = 0;
static uint64_t  s3_cond_misp = 0, s4_cond_misp = 0;

struct DelayedOps { uint64_t ready_blk; const std::vector<ProdOp> *ops; };
static std::deque<DelayedOps> ppu_delay_q;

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
                    if (bit12 == 1) { kind = BR_CALL_IND; return; }
                    kind = (rd == 1 || rd == 5) ? BR_RET : BR_UNCOND_IND; return;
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
            if (!rdl && rs1l) kind = BR_RET; else kind = rdl ? BR_CALL_IND : BR_UNCOND_IND;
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

// ============================================================================
// Set-Associative Cache / ITLB Model (tracks Demand Misses + Prefetch Usefulness)
// ============================================================================
template<size_t SETS, size_t WAYS, uint32_t SHIFT>
struct CacheSim {
    struct Line { bool valid=false; bool prefetched=false; uint64_t tag=0; uint8_t lru=0; };
    std::array<std::array<Line, WAYS>, SETS> arr;
    uint64_t accesses = 0, misses = 0, pf_issued = 0, pf_useful = 0;

    bool access(uint64_t addr, bool is_prefetch) {
        uint64_t blk = addr >> SHIFT;
        size_t s = (size_t)(blk & (SETS - 1));
        uint64_t t = blk >> __builtin_ctzll(SETS);
        auto &set = arr[s];
        if (!is_prefetch) accesses++;
        else pf_issued++;

        for (size_t w = 0; w < WAYS; ++w) {
            if (set[w].valid && set[w].tag == t) {
                if (!is_prefetch && set[w].prefetched) { pf_useful++; set[w].prefetched = false; }
                uint8_t old = set[w].lru;
                for (size_t k = 0; k < WAYS; ++k) { if (k == w) set[k].lru = 0; else if (set[k].lru <= old && set[k].lru < WAYS-1) set[k].lru++; }
                return true;
            }
        }
        if (!is_prefetch) misses++;
        size_t v = 0; bool inv = false;
        for (size_t w = 0; w < WAYS; ++w) if (!set[w].valid) { v = w; inv = true; break; }
        if (!inv) for (size_t w = 1; w < WAYS; ++w) if (set[w].lru > set[v].lru) v = w;
        uint8_t old = set[v].lru;
        set[v] = {true, is_prefetch, t, 0};
        for (size_t k = 0; k < WAYS; ++k) if (k != v && set[k].lru <= old && set[k].lru < WAYS-1) set[k].lru++;
        return false;
    }
};

struct MemHierarchy {
    // 32 KiB 4-way L1I (64B line: 128 sets x 4 ways), 256 KiB 8-way L2I (512 sets x 8 ways), 64-entry 4-way ITLB (4KB page)
    CacheSim<128, 4, 6>  l1i;
    CacheSim<512, 8, 6>  l2i;
    CacheSim<16,  4, 12> itlb;
    uint64_t stall_cycles = 0;

    void demand_fetch(uint64_t pc) {
        if (!itlb.access(pc, false)) stall_cycles += 20;
        if (!l1i.access(pc, false)) {
            if (l2i.access(pc, false)) stall_cycles += 10; // L1I miss, L2I hit
            else                       stall_cycles += 35; // L2I miss
        }
    }
    void prefetch_l1(uint64_t pc) {
        itlb.access(pc, true);
        l2i.access(pc, true);
        l1i.access(pc, true);
    }
    void prefetch_l2_only(uint64_t pc) {
        itlb.access(pc, true);
        l2i.access(pc, true);
    }
};

// ============================================================================
// Route-B Macro-Twig Shadow Prefetcher (10.219 KiB Direct + LeanFork Walker)
// ============================================================================
namespace shadow_twig {
static constexpr size_t SHAPE_SETS = 512, SHAPE_WAYS = 4;
static constexpr size_t DIRECT_SETS = 512, FORK_SETS = 128, SYN_WAYS = 2;
static constexpr uint16_t INVALID_NODE = 0xFFFFU;

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

struct ShapeE { bool valid=false; uint16_t tag=0; uint8_t dom_mask=0, exit_type=0, lru=0; uint64_t start_pc=0; };
struct DirectE { bool valid=false; uint16_t tag=0, next_id=0; uint8_t u=0; };
struct ForkE   { bool valid=false; uint16_t tag=0; uint16_t tgt[2]={}; uint8_t u=0; };

struct ShadowWalker {
    std::array<std::array<ShapeE, SHAPE_WAYS>, SHAPE_SETS> shape;
    std::array<std::array<DirectE, SYN_WAYS>, DIRECT_SETS> direct;
    std::array<std::array<ForkE, SYN_WAYS>, FORK_SETS> fork;

    uint16_t prev_id = INVALID_NODE;
    uint8_t  prev_dm = 0, prev_et = 0;
    uint64_t walk_issued = 0, walk_hops_sum = 0;

    static inline uint16_t s_set(uint64_t pc) { return (uint16_t)(((pc>>2)^(pc>>11))&(SHAPE_SETS-1)); }
    static inline uint16_t s_tag(uint64_t pc) { return (uint16_t)(((pc>>11)^(pc>>21))&0x3FF); }

    uint16_t lookup_node(uint64_t pc, uint8_t &dm, uint8_t &et) const {
        uint16_t ss = s_set(pc), st = s_tag(pc);
        for (uint8_t w = 0; w < SHAPE_WAYS; ++w) {
            if (shape[ss][w].valid && shape[ss][w].tag == st) {
                dm = shape[ss][w].dom_mask; et = shape[ss][w].exit_type;
                return (uint16_t)((ss << 2) | w);
            }
        }
        return INVALID_NODE;
    }

    // Tiered Shadow Run-Ahead Walk (Hops 1..3 -> L1I+L2I+ITLB; Hops 4..8 -> L2I+ITLB only)
    void run_shadow_prefetch(uint64_t start_pc, MemHierarchy &mem) {
        uint8_t dm = 0, et = 0;
        uint16_t cur = lookup_node(start_pc, dm, et);
        if (cur == INVALID_NODE) return;
        walk_issued++;
        for (int hop = 1; hop <= 8; ++hop) {
            uint64_t kh = mix64(((uint64_t)cur<<8)^((uint64_t)dm<<3)^(uint64_t)et);
            uint16_t ds = kh & (DIRECT_SETS-1), dt = (kh>>9)&0x3FF;
            uint16_t fs = kh & (FORK_SETS-1),   ft = (kh>>7)&0x3FF;
            uint16_t nxt = INVALID_NODE;
            bool is_fork = false;
            for (int w = 0; w < 2; ++w) if (direct[ds][w].valid && direct[ds][w].tag == dt) { nxt = direct[ds][w].next_id; break; }
            if (nxt == INVALID_NODE) {
                for (int w = 0; w < 2; ++w) if (fork[fs][w].valid && fork[fs][w].tag == ft) {
                    nxt = fork[fs][w].tgt[0]; is_fork = true;
                    // For fork in deep horizon, also warm secondary target into L2I!
                    uint16_t alt = fork[fs][w].tgt[1];
                    if (alt != INVALID_NODE) {
                        const auto &ae = shape[alt >> 2][alt & 3];
                        if (ae.valid) mem.prefetch_l2_only(ae.start_pc);
                    }
                    break;
                }
            }
            if (nxt == INVALID_NODE) break;
            const auto &ne = shape[nxt >> 2][nxt & 3];
            if (!ne.valid) break;
            walk_hops_sum++;
            // Tiered Confidence Policy (from Lookahead FTQ spec!)
            if (hop <= 3 && !is_fork) {
                mem.prefetch_l1(ne.start_pc);
                mem.prefetch_l1(ne.start_pc + 64); // Next line of macro-block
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
                        // Promote to Fork
                        int vw = (!fork[fs][0].valid) ? 0 : ((!fork[fs][1].valid) ? 1 : 0);
                        fork[fs][vw] = {true, ft, {direct[ds][w].next_id, cur}, 1};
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
                    direct[ds][vw] = {true, dt, cur, 1};
                }
            }
        }
        prev_id = cur; prev_dm = dm; prev_et = et;
    }
};
} // namespace shadow_twig

// ============================================================================
// Full 3.0 GHz Frontend (uFTB-256 -> MainFTB-4K+RAS-32 -> 37B-TAGE+SPE + Lookahead FTQ)
// ============================================================================
namespace fe3g {
static constexpr uint8_t  MAX_TAKEN = 2, MAX_COND = 4;
static constexpr uint32_t MAX_INSNS = 24;
static constexpr int64_t  FAR_THRESH = 2048;
static constexpr size_t UFTB_SETS = 64,   UFTB_WAYS = 4;
static constexpr size_t MFTB_SETS = 1024, MFTB_WAYS = 4;
static constexpr size_t ITTG_SETS = 256,  ITTG_WAYS = 4;
static constexpr size_t RAS_SIZE  = 32,   FTB_EXITS = 4;
enum ExitType : uint8_t { EXIT_SPAN_OR_COND=0, EXIT_2TAKEN=1, EXIT_ANCHOR_FAR=2, EXIT_IND_OR_RET=3, EXIT_OTHER=4 };

struct FtbExitSlot { bool valid=false; uint8_t dir_mask=0; bool is_ret=false, is_ind=false; uint64_t next_pc=0; };
struct FtbEntry {
    bool valid=false; uint32_t tag=0; uint8_t n_cond=0, dom_mask=0, ctr[4]={1,1,1,1}, lru=0, exit_rr=0;
    FtbExitSlot exits[FTB_EXITS];
    bool lookup_exit(uint8_t dm, uint64_t &tgt, bool &ir, bool &ii) const {
        for (size_t i=0;i<FTB_EXITS;++i) if (exits[i].valid && exits[i].dir_mask==dm) { tgt=exits[i].next_pc; ir=exits[i].is_ret; ii=exits[i].is_ind; return true; }
        if (exits[0].valid) { tgt=exits[0].next_pc; ir=exits[0].is_ret; ii=exits[0].is_ind; return false; }
        return false;
    }
    void update_exit(uint8_t dm, uint64_t tgt, bool ir, bool ii) {
        for (size_t i=0;i<FTB_EXITS;++i) if (exits[i].valid && exits[i].dir_mask==dm) { exits[i].next_pc=tgt; exits[i].is_ret=ir; exits[i].is_ind=ii; return; }
        for (size_t i=0;i<FTB_EXITS;++i) if (!exits[i].valid) { exits[i]={true,dm,ir,ii,tgt}; return; }
        exits[exit_rr]={true,dm,ir,ii,tgt}; exit_rr=(uint8_t)((exit_rr+1)&(FTB_EXITS-1));
    }
};
struct IttageEntry { bool valid=false; uint32_t tag=0; uint64_t target=0; uint8_t lru=0; };

struct BlockState {
    bool active=false; uint64_t start_pc=0; uint32_t insns=0;
    uint8_t taken_cnt=0, n_cond=0, actual_dir_mask=0, s3_dir_mask=0, s4_dir_mask=0, exit_type=0;
    uint32_t insns_before_slot[4] = {};
    bool ends_ret=false, ends_ind=false; uint64_t actual_next_pc=0;
    bool s1_hit=false; uint8_t s1_dir_mask=0; uint64_t s1_next_pc=0;
    bool s2_hit=false; uint8_t s2_dir_mask=0; uint64_t s2_next_pc=0; const FtbEntry *s2_entry=nullptr;
    uint64_t ras_pred_pc=0; bool ittg_hit=false; uint64_t ittg_pred_pc=0;
    void reset(uint64_t pc) {
        active=true; start_pc=pc; insns=0; taken_cnt=0; n_cond=0; actual_dir_mask=0; s3_dir_mask=0; s4_dir_mask=0; exit_type=0;
        for (int i=0;i<4;++i) insns_before_slot[i]=0;
        ends_ret=false; ends_ind=false; actual_next_pc=0;
        s1_hit=false; s1_dir_mask=0; s1_next_pc=0; s2_hit=false; s2_dir_mask=0; s2_next_pc=0; s2_entry=nullptr;
        ras_pred_pc=0; ittg_hit=false; ittg_pred_pc=0;
    }
};

struct FullFrontend {
    std::array<std::array<FtbEntry, UFTB_WAYS>, UFTB_SETS> uftb;
    std::array<std::array<FtbEntry, MFTB_WAYS>, MFTB_SETS> mftb;
    std::array<std::array<IttageEntry, ITTG_WAYS>, ITTG_SETS> ittg;
    std::array<uint64_t, RAS_SIZE> ras = {}; uint32_t ras_sp = 0; uint64_t path_hist = 0;

    // 3 Parallel Memory Hierarchies for Exact A/B/C Comparison
    MemHierarchy mem_demand;   // Mode A: Demand only
    MemHierarchy mem_fdip;     // Mode B: Regular FTQ + FDIP (next-block prefetch)
    MemHierarchy mem_shadow;   // Mode C: Lookahead FTQ + Macro-Twig Shadow Prefetcher
    shadow_twig::ShadowWalker walker;

    uint64_t total_blocks=0, sum_insns=0;
    uint64_t fe_bubbles_s2=0, fe_bubbles_s3=0, be_flushes=0;
    uint64_t partial_rollback_blks=0, saved_insns_partial=0;

    static inline uint32_t u_set(uint64_t pc) { return (uint32_t)(((pc>>2)^(pc>>8))&(UFTB_SETS-1)); }
    static inline uint32_t u_tag(uint64_t pc) { return (uint32_t)(((pc>>8)^(pc>>18))&0xFFFFF); }
    static inline uint32_t m_set(uint64_t pc) { return (uint32_t)(((pc>>2)^(pc>>12))&(MFTB_SETS-1)); }
    static inline uint32_t m_tag(uint64_t pc) { return (uint32_t)(((pc>>12)^(pc>>24))&0xFFFFF); }
    static inline uint32_t i_set(uint64_t pc, uint64_t ph) { return (uint32_t)(((pc>>2)^(ph>>1)^(ph>>9))&(ITTG_SETS-1)); }
    static inline uint32_t i_tag(uint64_t pc, uint64_t ph) { return (uint32_t)(((pc>>10)^(ph>>3)^(ph>>15))&0xFFFFF); }

    void ras_push(uint64_t p) { ras_sp=(ras_sp+1)&(RAS_SIZE-1); ras[ras_sp]=p; }
    uint64_t ras_top() const { return ras[ras_sp]; }
    uint64_t ras_pop() { uint64_t v=ras[ras_sp]; ras_sp=(ras_sp+RAS_SIZE-1)&(RAS_SIZE-1); return v; }

    void start_fetch(BlockState &b, uint64_t start_pc) {
        b.reset(start_pc);
        b.ras_pred_pc = ras_top();

        // Demand fetch into all 3 memory hierarchies
        mem_demand.demand_fetch(start_pc);
        mem_fdip.demand_fetch(start_pc);
        mem_shadow.demand_fetch(start_pc);

        uint32_t us = u_set(start_pc), ut = u_tag(start_pc);
        for (size_t w=0;w<UFTB_WAYS;++w) if (uftb[us][w].valid && uftb[us][w].tag==ut) {
            b.s1_hit=true; b.s1_dir_mask=uftb[us][w].dom_mask;
            uint64_t tgt=start_pc+24; bool ir=false,ii=false; uftb[us][w].lookup_exit(b.s1_dir_mask,tgt,ir,ii);
            b.s1_next_pc = ir ? b.ras_pred_pc : tgt; break;
        }
        if (!b.s1_hit) { b.s1_dir_mask=0; b.s1_next_pc=start_pc+24; }

        uint32_t ms = m_set(start_pc), mt = m_tag(start_pc);
        for (size_t w=0;w<MFTB_WAYS;++w) if (mftb[ms][w].valid && mftb[ms][w].tag==mt) {
            b.s2_hit=true; b.s2_dir_mask=mftb[ms][w].dom_mask; b.s2_entry=&mftb[ms][w];
            uint64_t tgt=start_pc+24; bool ir=false,ii=false; mftb[ms][w].lookup_exit(b.s2_dir_mask,tgt,ir,ii);
            b.s2_next_pc = ir ? b.ras_pred_pc : tgt; break;
        }
        if (!b.s2_hit) { b.s2_dir_mask=0; b.s2_next_pc=start_pc+24; }

        uint32_t is = i_set(start_pc, path_hist), it = i_tag(start_pc, path_hist);
        for (size_t w=0;w<ITTG_WAYS;++w) if (ittg[is][w].valid && ittg[is][w].tag==it) { b.ittg_hit=true; b.ittg_pred_pc=ittg[is][w].target; break; }

        // Mode B (Regular FDIP): prefetches predicted next block target + sequential line
        uint64_t fdip_tgt = b.s2_hit ? b.s2_next_pc : b.s1_next_pc;
        mem_fdip.prefetch_l1(fdip_tgt);
        mem_fdip.prefetch_l1(start_pc + 64);

        // Mode C (Lookahead FTQ + Macro-Twig Shadow Prefetcher):
        mem_shadow.prefetch_l1(fdip_tgt);
        mem_shadow.prefetch_l1(start_pc + 64);
        walker.run_shadow_prefetch(start_pc, mem_shadow);
    }

    template<size_t SETS, size_t WAYS>
    void update_ftb(std::array<std::array<FtbEntry, WAYS>, SETS> &tbl, uint32_t s, uint32_t t, const BlockState &b) {
        int hit=-1; for (size_t w=0;w<WAYS;++w) if (tbl[s][w].valid && tbl[s][w].tag==t) { hit=(int)w; break; }
        size_t w=0;
        if (hit>=0) w=(size_t)hit;
        else {
            bool inv=false; for (size_t k=0;k<WAYS;++k) if (!tbl[s][k].valid) { w=k; inv=true; break; }
            if (!inv) for (size_t k=1;k<WAYS;++k) if (tbl[s][k].lru>tbl[s][w].lru) w=k;
            tbl[s][w]=FtbEntry{}; tbl[s][w].valid=true; tbl[s][w].tag=t;
            for (int i=0;i<4;++i) tbl[s][w].ctr[i]=((b.actual_dir_mask>>i)&1U)?2:1;
        }
        auto &e=tbl[s][w]; e.n_cond=b.n_cond; uint8_t dm=0;
        for (int i=0;i<4;++i) {
            bool tk=((b.actual_dir_mask>>i)&1U)!=0;
            if (tk) { if (e.ctr[i]<3) e.ctr[i]++; } else { if (e.ctr[i]>0) e.ctr[i]--; }
            if (e.ctr[i]>=2) dm|=(uint8_t)(1U<<i);
        }
        e.dom_mask=dm; e.update_exit(b.actual_dir_mask, b.actual_next_pc, b.ends_ret, b.ends_ind);
        uint8_t old=e.lru; for (size_t k=0;k<WAYS;++k) { if (k==w) tbl[s][k].lru=0; else if (tbl[s][k].lru<=old && tbl[s][k].lru<WAYS-1) tbl[s][k].lru++; }
    }

    void update_ittage(uint64_t spc, uint64_t tgt) {
        uint32_t s=i_set(spc,path_hist), t=i_tag(spc,path_hist);
        int hit=-1; for (size_t w=0;w<ITTG_WAYS;++w) if (ittg[s][w].valid && ittg[s][w].tag==t) { hit=(int)w; break; }
        size_t w=0; if (hit>=0) w=(size_t)hit; else {
            bool inv=false; for (size_t k=0;k<ITTG_WAYS;++k) if (!ittg[s][k].valid) { w=k; inv=true; break; }
            if (!inv) for (size_t k=1;k<ITTG_WAYS;++k) if (ittg[s][k].lru>ittg[s][w].lru) w=k;
        }
        uint8_t old=ittg[s][w].lru; ittg[s][w]={true,t,tgt,0};
        for (size_t k=0;k<ITTG_WAYS;++k) if (k!=w && ittg[s][k].lru<=old && ittg[s][k].lru<ITTG_WAYS-1) ittg[s][k].lru++;
    }

    uint64_t resolve_ftb_target(const BlockState &b, uint8_t dm, uint64_t fb) const {
        uint64_t tgt=fb; bool ir=false,ii=false;
        if (b.s2_entry) { b.s2_entry->lookup_exit(dm,tgt,ir,ii); if (ir) return b.ras_pred_pc; if (ii&&b.ittg_hit) return b.ittg_pred_pc; return tgt; }
        return fb;
    }

    void finish_block(const BlockState &b) {
        total_blocks++; sum_insns += b.insns;
        bool s2_ov = b.s2_hit && (!b.s1_hit || b.s2_dir_mask != b.s1_dir_mask || b.s2_next_pc != b.s1_next_pc);
        uint8_t  a2_dir = s2_ov ? b.s2_dir_mask : b.s1_dir_mask;
        uint64_t a2_tgt = s2_ov ? b.s2_next_pc  : b.s1_next_pc;
        uint8_t  s4_dir = b.s4_dir_mask;
        uint64_t s4_tgt = resolve_ftb_target(b, s4_dir, a2_tgt);
        bool s3_ov = (b.n_cond > 0 && s4_dir != a2_dir) || (s4_tgt != a2_tgt);
        if (s3_ov) fe_bubbles_s3 += 2; else if (s2_ov) fe_bubbles_s2 += 1;

        bool tgt_ok = (b.taken_cnt == 0) ? true : (s4_tgt == b.actual_next_pc);
        if (s4_dir != b.actual_dir_mask || !tgt_ok) {
            be_flushes++;
            // Slot-Level Intra-Block Partial Rollback (Lookahead FTQ!)
            uint8_t diff = s4_dir ^ b.actual_dir_mask;
            if (diff != 0) {
                int first_bad = __builtin_ctz((unsigned)diff);
                if (first_bad > 0 && first_bad < 4) {
                    partial_rollback_blks++;
                    saved_insns_partial += b.insns_before_slot[first_bad];
                }
            }
        }
        if (b.taken_cnt > 0 || b.n_cond > 0) {
            update_ftb(uftb, u_set(b.start_pc), u_tag(b.start_pc), b);
            update_ftb(mftb, m_set(b.start_pc), m_tag(b.start_pc), b);
            walker.train(b.start_pc, b.actual_dir_mask, b.exit_type);
        }
        if (b.ends_ind) update_ittage(b.start_pc, b.actual_next_pc);
        path_hist = (path_hist << 2) ^ ((b.start_pc >> 2) & 0x3FULL);
    }
};
} // namespace fe3g

static fe3g::FullFrontend *fe = nullptr;
static fe3g::BlockState    cur_blk;

static inline void drain_ppu_queue(uint64_t id) {
    while (!ppu_delay_q.empty() && ppu_delay_q.front().ready_blk <= id) {
        for (const auto &op : *ppu_delay_q.front().ops)
            ns_sem_mtp::cbp2016_tage_sc_l.PushRegProd(op.pc, op.rd, op.rs1, op.rs2, op.is_load, op.prod_kind, op.is_cmp_op);
        ppu_delay_q.pop_front();
    }
}

static inline void seal_blk(uint8_t et, uint64_t next_pc) {
    if (!cur_blk.active) return;
    cur_blk.exit_type = et; cur_blk.actual_next_pc = next_pc;
    fe->finish_block(cur_blk);
    cur_blk.active = false;
    drain_ppu_queue(fe->total_blocks);
}

static void cb_entry_hit(unsigned int, void *) { seen_entry = true; }

static void cb_tb_exec(unsigned int, void *userdata) {
    const TbMeta *m = (const TbMeta *)userdata;
    if ((entry_pc && !seen_entry) || !m->user_tb) {
        if (cur_blk.active) seal_blk(fe3g::EXIT_OTHER, m->start_pc);
        prev_valid = false; return;
    }
    if (limit_insns && pure_insns >= limit_insns) return;

    if (prev_valid) {
        uint64_t next_pc = m->start_pc;
        bool taken = (prev_br_kind == BR_COND) ? (next_pc != prev_fallthrough) : true;
        int64_t delta = (int64_t)(next_pc - prev_br_pc);
        total_br++;

        if (prev_br_kind == BR_COND) {
            cond_br++;
            uint8_t slot = cur_blk.n_cond;
            ns_sem_mtp::cbp2016_tage_sc_l.SetCondRegs(prev_rs1, prev_rs2);
            bool s4_pred = ns_sem_mtp::cbp2016_tage_sc_l.predict_using_given_hist(
                0, 0, prev_br_pc, ns_sem_mtp::cbp2016_tage_sc_l.active_hist, true);
            bool s3_pred = ns_sem_mtp::cbp2016_tage_sc_l.pred_inter;
            if (s3_pred != taken) s3_cond_misp++;
            if (s4_pred != taken) s4_cond_misp++;
            ns_sem_mtp::cbp2016_tage_sc_l.update(prev_br_pc, taken, s4_pred, next_pc, ns_sem_mtp::cbp2016_tage_sc_l.active_hist);
            ns_sem_mtp::cbp2016_tage_sc_l.HistoryUpdate(prev_br_pc, 1, s4_pred, taken, next_pc);

            if (slot < fe3g::MAX_COND) {
                cur_blk.insns_before_slot[slot] = cur_blk.insns;
                if (taken)   cur_blk.actual_dir_mask |= (uint8_t)(1U << slot);
                if (s3_pred) cur_blk.s3_dir_mask     |= (uint8_t)(1U << slot);
                if (s4_pred) cur_blk.s4_dir_mask     |= (uint8_t)(1U << slot);
                cur_blk.n_cond++;
            }
            if (taken) cur_blk.taken_cnt++;
        } else {
            cur_blk.taken_cnt++;
            int bt = (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND || prev_br_kind == BR_RET) ? 2 : 0;
            ns_sem_mtp::cbp2016_tage_sc_l.TrackOtherInst(prev_br_pc, bt, true, true, next_pc);
            bool is_call = (prev_br_kind == BR_CALL_DIR || prev_br_kind == BR_CALL_IND);
            bool is_ret  = (prev_br_kind == BR_RET);
            if (is_call) fe->ras_push(prev_fallthrough);
            if (is_ret)  { cur_blk.ends_ret = true; fe->ras_pop(); }
            if (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND) {
                cur_blk.ends_ind = true; ns_sem_mtp::cbp2016_tage_sc_l.TrackIndTarget(next_pc);
            }
            if (is_call || is_ret) ns_sem_mtp::cbp2016_tage_sc_l.TrackCallRet(is_call, is_ret, prev_br_pc, prev_fallthrough);
        }

        bool is_ind_ret = (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND || prev_br_kind == BR_RET);
        bool is_far = taken && (llabs(delta) >= fe3g::FAR_THRESH);
        if (is_ind_ret)                                            seal_blk(fe3g::EXIT_IND_OR_RET, next_pc);
        else if (is_far)                                           seal_blk(fe3g::EXIT_ANCHOR_FAR, next_pc);
        else if (cur_blk.taken_cnt >= fe3g::MAX_TAKEN)             seal_blk(fe3g::EXIT_2TAKEN, next_pc);
        else if (cur_blk.n_cond >= fe3g::MAX_COND || cur_blk.insns >= fe3g::MAX_INSNS)
                                                                   seal_blk(fe3g::EXIT_SPAN_OR_COND, next_pc);
    }

    if (!cur_blk.active) fe->start_fetch(cur_blk, m->start_pc);
    else {
        // Also fetch additional cache lines crossed inside the macro-block
        if ((m->start_pc >> 6) != (cur_blk.start_pc >> 6)) {
            fe->mem_demand.demand_fetch(m->start_pc);
            fe->mem_fdip.demand_fetch(m->start_pc);
            fe->mem_shadow.demand_fetch(m->start_pc);
        }
    }

    if (!m->ops.empty()) {
        if (ppu_lag == 0) {
            for (const auto &op : m->ops)
                ns_sem_mtp::cbp2016_tage_sc_l.PushRegProd(op.pc, op.rd, op.rs1, op.rs2, op.is_load, op.prod_kind, op.is_cmp_op);
        } else {
            ppu_delay_q.push_back({fe->total_blocks + ppu_lag, &m->ops});
        }
    }

    pure_insns += m->n_insns;
    cur_blk.insns += m->n_insns;
    if (m->br_kind != BR_NONE) {
        prev_valid = true; prev_br_pc = m->br_pc; prev_fallthrough = m->fallthrough_pc;
        prev_br_kind = m->br_kind; prev_rs1 = m->br_rs1; prev_rs2 = m->br_rs2;
    } else {
        prev_valid = false;
        if (cur_blk.insns >= fe3g::MAX_INSNS) seal_blk(fe3g::EXIT_SPAN_OR_COND, m->start_pc + m->n_insns * 4);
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
    if (cur_blk.active) seal_blk(fe3g::EXIT_OTHER, 0);
    const auto &f = *fe;
    double ins = (double)(pure_insns ? pure_insns : 1);
    double k_ins = ins / 1000.0;
    double base_cyc = (double)f.total_blocks + (double)f.fe_bubbles_s2 + (double)f.fe_bubbles_s3 + 14.0 * (double)f.be_flushes;

    double ipc_dem = ins / (base_cyc + (double)f.mem_demand.stall_cycles);
    double ipc_fdp = ins / (base_cyc + (double)f.mem_fdip.stall_cycles);
    double ipc_shd = ins / (base_cyc + (double)f.mem_shadow.stall_cycles);

    char buf[4096];
    snprintf(buf, sizeof(buf),
        "\n=========================================================================================\n"
        "  SEMANTAGE-MTP-192 + Lookahead FTQ + Macro-Twig Shadow Prefetcher (3.0 GHz, ppu_lag=%u)\n"
        "  Memory: 32KiB 4w L1I (10c L2 hit) | 256KiB 8w L2I (35c miss) | 64e 4w ITLB (20c miss)\n"
        "=========================================================================================\n"
        "  Pure User Insns   : %llu | MacroBlocks: %llu | CondBr MPKI: %.4f\n"
        "  Shadow Walker     : Walks=%llu | AvgWalkDepth=%.2f hops (~%.1f insns lookahead)\n"
        "  Slot Partial Roll : %llu misp blocks preserved %llu valid pre-slot insns\n"
        "  ---------------------------------------------------------------------------------------\n"
        "  [Mode A] Demand   : L1I MPKI=%.4f | L2I MPKI=%.4f | ITLB MPKI=%.4f | Stall=%.2fM cyc | IPC=%.3f\n"
        "  [Mode B] FDIP     : L1I MPKI=%.4f | L2I MPKI=%.4f | ITLB MPKI=%.4f | Stall=%.2fM cyc | IPC=%.3f\n"
        "  [Mode C] Shadow   : L1I MPKI=%.4f | L2I MPKI=%.4f | ITLB MPKI=%.4f | Stall=%.2fM cyc | IPC=%.3f\n"
        "  ---------------------------------------------------------------------------------------\n"
        "  Shadow vs Demand  : L1I MPKI %+.2f%% | L2I MPKI %+.2f%% | ITLB MPKI %+.2f%% | IPC %+.2f%%\n"
        "  Shadow vs FDIP    : L1I MPKI %+.2f%% | L2I MPKI %+.2f%% | ITLB MPKI %+.2f%% | IPC %+.2f%%\n"
        "=========================================================================================\n",
        ppu_lag,
        (unsigned long long)pure_insns, (unsigned long long)f.total_blocks, 1000.0 * s4_cond_misp / ins,
        (unsigned long long)f.walker.walk_issued,
        f.walker.walk_issued ? (double)f.walker.walk_hops_sum / f.walker.walk_issued : 0.0,
        (f.walker.walk_issued ? (double)f.walker.walk_hops_sum / f.walker.walk_issued : 0.0) * (f.total_blocks ? (double)f.sum_insns / f.total_blocks : 11.3),
        (unsigned long long)f.partial_rollback_blks, (unsigned long long)f.saved_insns_partial,
        f.mem_demand.l1i.misses/k_ins, f.mem_demand.l2i.misses/k_ins, f.mem_demand.itlb.misses/k_ins, f.mem_demand.stall_cycles/1e6, ipc_dem,
        f.mem_fdip.l1i.misses/k_ins,   f.mem_fdip.l2i.misses/k_ins,   f.mem_fdip.itlb.misses/k_ins,   f.mem_fdip.stall_cycles/1e6,   ipc_fdp,
        f.mem_shadow.l1i.misses/k_ins, f.mem_shadow.l2i.misses/k_ins, f.mem_shadow.itlb.misses/k_ins, f.mem_shadow.stall_cycles/1e6, ipc_shd,
        100.0 * ((double)f.mem_shadow.l1i.misses - f.mem_demand.l1i.misses) / (f.mem_demand.l1i.misses ? f.mem_demand.l1i.misses : 1),
        100.0 * ((double)f.mem_shadow.l2i.misses - f.mem_demand.l2i.misses) / (f.mem_demand.l2i.misses ? f.mem_demand.l2i.misses : 1),
        100.0 * ((double)f.mem_shadow.itlb.misses - f.mem_demand.itlb.misses) / (f.mem_demand.itlb.misses ? f.mem_demand.itlb.misses : 1),
        100.0 * (ipc_shd - ipc_dem) / ipc_dem,
        100.0 * ((double)f.mem_shadow.l1i.misses - f.mem_fdip.l1i.misses) / (f.mem_fdip.l1i.misses ? f.mem_fdip.l1i.misses : 1),
        100.0 * ((double)f.mem_shadow.l2i.misses - f.mem_fdip.l2i.misses) / (f.mem_fdip.l2i.misses ? f.mem_fdip.l2i.misses : 1),
        100.0 * ((double)f.mem_shadow.itlb.misses - f.mem_fdip.itlb.misses) / (f.mem_fdip.itlb.misses ? f.mem_fdip.itlb.misses : 1),
        100.0 * (ipc_shd - ipc_fdp) / ipc_fdp);

    if (out_path) { FILE *fp = fopen(out_path, "w"); if (fp) { fputs(buf, fp); fclose(fp); } }
    qemu_plugin_outs(buf);
    g_free(out_path);
    if (tb_meta_pool) g_ptr_array_free(tb_meta_pool, TRUE);
    delete fe; fe = nullptr;
}

QEMU_PLUGIN_EXPORT
int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *, int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) tok = g_strsplit(argv[i], "=", 2);
        if (g_strcmp0(tok[0], "entry") == 0 && tok[1]) entry_pc = g_ascii_strtoull(tok[1], nullptr, 0);
        else if (g_strcmp0(tok[0], "out") == 0 && tok[1]) { g_free(out_path); out_path = g_strdup(tok[1]); }
        else if (g_strcmp0(tok[0], "limit") == 0 && tok[1]) limit_insns = g_ascii_strtoull(tok[1], nullptr, 0);
        else if (g_strcmp0(tok[0], "ppu_lag") == 0 && tok[1]) ppu_lag = (uint32_t)g_ascii_strtoull(tok[1], nullptr, 0);
        else { fprintf(stderr, "qemu_plugin_semantage_fe_shadow: unknown option '%s'\n", argv[i]); return -1; }
    }
    ns_sem_mtp::cbp2016_tage_sc_l.setup();
    fe = new fe3g::FullFrontend();
    g_mutex_init(&meta_lock);
    tb_meta_pool = g_ptr_array_new_with_free_func(free_tb_meta);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans, nullptr);
    qemu_plugin_register_atexit_cb(id, plugin_exit, nullptr);
    return 0;
}
