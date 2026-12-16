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
    BR_NONE = -1,
    BR_COND = 0,
    BR_UNCOND_DIR = 1,
    BR_UNCOND_IND = 2,
    BR_CALL_DIR = 3,
    BR_CALL_IND = 4,
    BR_RET = 5,
    BR_CORO_SWAP = 6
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
static uint64_t  s3_cond_misp = 0, s4_cond_misp = 0;

struct DelayedOps {
    uint64_t ready_blk;
    const std::vector<ProdOp> *ops;
};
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
            uint8_t rdp = (uint8_t)(8 + ((raw >> 2) & 0x7));
            uint8_t rs1p = (uint8_t)(8 + ((raw >> 7) & 0x7));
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
            if (rdl && rs1l && rd != rs1) kind = BR_CORO_SWAP;
            else if (!rdl && rs1l) kind = BR_RET;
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

// ============================================================================
// 4-Way RAS Architectural Ablation in One Exact Single-Pass 3.0 GHz Frontend:
//   Mode A : No-RAS (FTB-Only fallback for RET)
//   Mode B : No-RAS (FTB + Shared ITTAGE-1K fallback for RET + IndBr)
//   Mode C : Split S2 RAS-32 (NO S1 TOS Bypass -> +1c S2 override on caller change)
//   Mode D : Unified NOS RAS-32 + CRCU + S1 TOS Bypass (semantage_ras_crcu)
// ============================================================================
namespace fe3g {
static constexpr uint8_t  MAX_TAKEN = 2, MAX_COND = 4;
static constexpr uint32_t MAX_INSNS = 24;
static constexpr int64_t  FAR_THRESH = 2048;

static constexpr size_t UFTB_SETS = 64,   UFTB_WAYS = 4;
static constexpr size_t MFTB_SETS = 1024, MFTB_WAYS = 4;
static constexpr size_t ITTG_SETS = 256,  ITTG_WAYS = 4;
static constexpr size_t RAS_SIZE  = 32;
static constexpr size_t FTB_EXITS = 4;

enum ExitType : uint8_t { EXIT_SPAN_OR_COND=0, EXIT_2TAKEN=1, EXIT_ANCHOR_FAR=2, EXIT_IND_OR_RET=3, EXIT_OTHER=4 };

struct FtbExitSlot {
    bool     valid = false;
    uint8_t  dir_mask = 0;
    bool     is_ret = false;
    bool     is_ind = false;
    bool     is_fold = false;
    uint64_t next_pc = 0;
};

struct FtbEntry {
    bool     valid = false;
    uint32_t tag = 0;
    uint8_t  n_cond = 0;
    uint8_t  dom_mask = 0;
    uint8_t  ctr[4] = {1,1,1,1};
    uint8_t  lru = 0;
    uint8_t  exit_rr = 0;
    FtbExitSlot exits[FTB_EXITS];

    bool lookup_exit(uint8_t dm, uint64_t &tgt, bool &is_ret, bool &is_ind, bool &is_fold) const {
        for (size_t i = 0; i < FTB_EXITS; ++i) {
            if (exits[i].valid && exits[i].dir_mask == dm) {
                tgt = exits[i].next_pc; is_ret = exits[i].is_ret; is_ind = exits[i].is_ind; is_fold = exits[i].is_fold;
                return true;
            }
        }
        if (exits[0].valid) {
            tgt = exits[0].next_pc; is_ret = exits[0].is_ret; is_ind = exits[0].is_ind; is_fold = exits[0].is_fold;
            return false;
        }
        return false;
    }

    void update_exit(uint8_t dm, uint64_t tgt, bool is_ret, bool is_ind, bool is_fold) {
        for (size_t i = 0; i < FTB_EXITS; ++i) {
            if (exits[i].valid && exits[i].dir_mask == dm) {
                exits[i].next_pc = tgt; exits[i].is_ret = is_ret; exits[i].is_ind = is_ind; exits[i].is_fold = is_fold;
                return;
            }
        }
        for (size_t i = 0; i < FTB_EXITS; ++i) {
            if (!exits[i].valid) {
                exits[i] = {true, dm, is_ret, is_ind, is_fold, tgt};
                return;
            }
        }
        exits[exit_rr] = {true, dm, is_ret, is_ind, is_fold, tgt};
        exit_rr = (uint8_t)((exit_rr + 1) & (FTB_EXITS - 1));
    }
};

struct IttageEntry {
    bool     valid = false;
    uint32_t tag = 0;
    uint64_t target = 0;
    uint8_t  lru = 0;
};

struct ModeStats {
    uint64_t s1_exact_ok = 0;
    uint64_t s2_overrides = 0;
    uint64_t s3_overrides = 0;
    uint64_t fe_bubbles_s2 = 0;
    uint64_t fe_bubbles_s3 = 0;
    uint64_t be_flushes = 0;
    uint64_t be_flush_cond = 0;
    uint64_t be_flush_tgt = 0;
    uint64_t ret_misp = 0;
    uint64_t ind_misp = 0;
};

struct BlockState {
    bool     active = false;
    uint64_t start_pc = 0;
    uint32_t insns = 0;
    uint8_t  taken_cnt = 0, n_cond = 0;
    uint8_t  actual_dir_mask = 0;
    uint8_t  s3_dir_mask = 0;
    uint8_t  s4_dir_mask = 0;
    uint8_t  exit_type = 0;
    bool     ends_ret = false;
    bool     ends_ind = false;
    bool     has_call = false;
    bool     has_cond_taken = false;
    uint8_t  call_cnt = 0;
    bool     has_coro_swap = false;
    bool     is_call_ret_fold = false;
    uint64_t first_call_ret_pc = 0;
    uint64_t actual_next_pc = 0;

    bool     s1_hit = false;
    uint8_t  s1_dir_mask = 0;
    uint64_t s1_raw_tgt = 0;
    bool     s1_is_ret = false;
    bool     s1_is_fold = false;

    bool     s2_hit = false;
    uint8_t  s2_dir_mask = 0;
    uint64_t s2_raw_tgt = 0;
    bool     s2_is_ret = false;
    bool     s2_is_fold = false;
    const FtbEntry *s2_entry = nullptr;

    uint64_t ras_pred_pc = 0;

    // Dedicated ITTAGE (Modes A/C/D) vs Shared ITTAGE (Mode B: IndBr + RET)
    bool     ittg_ded_hit = false;
    uint64_t ittg_ded_pc  = 0;
    bool     ittg_shr_hit = false;
    uint64_t ittg_shr_pc  = 0;

    void reset(uint64_t pc) {
        active = true; start_pc = pc; insns = 0; taken_cnt = 0; n_cond = 0;
        actual_dir_mask = 0; s3_dir_mask = 0; s4_dir_mask = 0; exit_type = 0;
        ends_ret = false; ends_ind = false; has_call = false; has_cond_taken = false;
        call_cnt = 0; has_coro_swap = false; is_call_ret_fold = false; first_call_ret_pc = 0; actual_next_pc = 0;
        s1_hit = false; s1_dir_mask = 0; s1_raw_tgt = pc + 24; s1_is_ret = false; s1_is_fold = false;
        s2_hit = false; s2_dir_mask = 0; s2_raw_tgt = pc + 24; s2_is_ret = false; s2_is_fold = false; s2_entry = nullptr;
        ras_pred_pc = 0;
        ittg_ded_hit = false; ittg_ded_pc = 0;
        ittg_shr_hit = false; ittg_shr_pc = 0;
    }
};

struct FrontendModel {
    std::array<std::array<FtbEntry, UFTB_WAYS>, UFTB_SETS> uftb;
    std::array<std::array<FtbEntry, MFTB_WAYS>, MFTB_SETS> mftb;
    std::array<std::array<IttageEntry, ITTG_WAYS>, ITTG_SETS> ittg_ded;
    std::array<std::array<IttageEntry, ITTG_WAYS>, ITTG_SETS> ittg_shr;
    std::array<uint64_t, RAS_SIZE> ras = {};
    uint32_t ras_sp = 0;
    uint64_t path_hist = 0;

    uint64_t total_blocks = 0, sum_insns = 0, sum_taken = 0;
    uint64_t ret_cnt = 0, ind_cnt = 0, call_cnt = 0;

    uint64_t cnt_call_ret_fold = 0;
    uint64_t cnt_call_call     = 0;
    uint64_t cnt_cond_ret      = 0;
    uint64_t cnt_cond_call     = 0;
    uint64_t cnt_single_ret    = 0;
    uint64_t cnt_coro_swap     = 0;

    bool     prev_blk_was_1taken_ret = false;
    uint32_t prev_ret_blk_insns = 0;
    uint8_t  prev_ret_blk_ncond = 0;
    uint64_t pot_ret_call_merge = 0;
    uint64_t pot_ret_ret_merge  = 0;
    uint64_t pot_ret_cond_merge = 0;

    ModeStats st[3];

    static inline uint32_t u_set(uint64_t pc) { return (uint32_t)(((pc >> 2) ^ (pc >> 8)) & (UFTB_SETS - 1)); }
    static inline uint32_t u_tag(uint64_t pc) { return (uint32_t)(((pc >> 8) ^ (pc >> 18)) & 0xFFFFF); }
    static inline uint32_t m_set(uint64_t pc) { return (uint32_t)(((pc >> 2) ^ (pc >> 12)) & (MFTB_SETS - 1)); }
    static inline uint32_t m_tag(uint64_t pc) { return (uint32_t)(((pc >> 12) ^ (pc >> 24)) & 0xFFFFF); }
    static inline uint32_t i_set(uint64_t pc, uint64_t ph) { return (uint32_t)(((pc >> 2) ^ (ph >> 1) ^ (ph >> 9)) & (ITTG_SETS - 1)); }
    static inline uint32_t i_tag(uint64_t pc, uint64_t ph) { return (uint32_t)(((pc >> 10) ^ (ph >> 3) ^ (ph >> 15)) & 0xFFFFF); }

    void ras_push(uint64_t ret_pc) { ras_sp = (ras_sp + 1) & (RAS_SIZE - 1); ras[ras_sp] = ret_pc; }
    uint64_t ras_top() const { return ras[ras_sp]; }
    uint64_t ras_pop() { uint64_t v = ras[ras_sp]; ras_sp = (ras_sp + RAS_SIZE - 1) & (RAS_SIZE - 1); return v; }

    void start_fetch(BlockState &b, uint64_t start_pc) {
        b.reset(start_pc);
        b.ras_pred_pc = ras_top();

        uint32_t us = u_set(start_pc), ut = u_tag(start_pc);
        for (size_t w = 0; w < UFTB_WAYS; ++w) {
            const auto &e = uftb[us][w];
            if (e.valid && e.tag == ut) {
                b.s1_hit = true;
                b.s1_dir_mask = e.dom_mask;
                uint64_t tgt = start_pc + 24; bool ir = false, ii = false, ifold = false;
                e.lookup_exit(e.dom_mask, tgt, ir, ii, ifold);
                b.s1_raw_tgt  = tgt;
                b.s1_is_ret   = ir;
                b.s1_is_fold  = ifold;
                break;
            }
        }

        uint32_t ms = m_set(start_pc), mt = m_tag(start_pc);
        for (size_t w = 0; w < MFTB_WAYS; ++w) {
            const auto &e = mftb[ms][w];
            if (e.valid && e.tag == mt) {
                b.s2_hit = true;
                b.s2_dir_mask = e.dom_mask;
                b.s2_entry = &e;
                uint64_t tgt = start_pc + 24; bool ir = false, ii = false, ifold = false;
                e.lookup_exit(e.dom_mask, tgt, ir, ii, ifold);
                b.s2_raw_tgt  = tgt;
                b.s2_is_ret   = ir;
                b.s2_is_fold  = ifold;
                break;
            }
        }

        uint32_t is = i_set(start_pc, path_hist), it = i_tag(start_pc, path_hist);
        for (size_t w = 0; w < ITTG_WAYS; ++w) {
            if (ittg_ded[is][w].valid && ittg_ded[is][w].tag == it) {
                b.ittg_ded_hit = true; b.ittg_ded_pc = ittg_ded[is][w].target; break;
            }
        }
        for (size_t w = 0; w < ITTG_WAYS; ++w) {
            if (ittg_shr[is][w].valid && ittg_shr[is][w].tag == it) {
                b.ittg_shr_hit = true; b.ittg_shr_pc = ittg_shr[is][w].target; break;
            }
        }
    }

    template<size_t SETS, size_t WAYS>
    void update_ftb(std::array<std::array<FtbEntry, WAYS>, SETS> &tbl,
                    uint32_t s, uint32_t t, const BlockState &b) {
        int hit = -1;
        for (size_t w = 0; w < WAYS; ++w) if (tbl[s][w].valid && tbl[s][w].tag == t) { hit = (int)w; break; }
        size_t w = 0;
        if (hit >= 0) w = (size_t)hit;
        else {
            bool inv = false;
            for (size_t k = 0; k < WAYS; ++k) if (!tbl[s][k].valid) { w = k; inv = true; break; }
            if (!inv) for (size_t k = 1; k < WAYS; ++k) if (tbl[s][k].lru > tbl[s][w].lru) w = k;
            tbl[s][w] = FtbEntry{};
            tbl[s][w].valid = true; tbl[s][w].tag = t;
            for (int i = 0; i < 4; ++i) tbl[s][w].ctr[i] = ((b.actual_dir_mask >> i) & 1U) ? 2 : 1;
        }
        auto &e = tbl[s][w];
        e.n_cond = b.n_cond;
        uint8_t dm = 0;
        for (int i = 0; i < 4; ++i) {
            bool tk = ((b.actual_dir_mask >> i) & 1U) != 0;
            if (tk) { if (e.ctr[i] < 3) e.ctr[i]++; } else { if (e.ctr[i] > 0) e.ctr[i]--; }
            if (e.ctr[i] >= 2) dm |= (uint8_t)(1U << i);
        }
        e.dom_mask = dm;
        e.update_exit(b.actual_dir_mask, b.actual_next_pc, b.ends_ret, b.ends_ind, b.is_call_ret_fold);
        uint8_t old_age = e.lru;
        for (size_t k = 0; k < WAYS; ++k) { if (k == w) tbl[s][k].lru = 0; else if (tbl[s][k].lru <= old_age && tbl[s][k].lru < WAYS-1) tbl[s][k].lru++; }
    }

    void update_ittage_tbl(std::array<std::array<IttageEntry, ITTG_WAYS>, ITTG_SETS> &tbl,
                           uint64_t start_pc, uint64_t actual_tgt) {
        uint32_t s = i_set(start_pc, path_hist), t = i_tag(start_pc, path_hist);
        int hit = -1;
        for (size_t w = 0; w < ITTG_WAYS; ++w) if (tbl[s][w].valid && tbl[s][w].tag == t) { hit = (int)w; break; }
        size_t w = 0;
        if (hit >= 0) w = (size_t)hit;
        else {
            bool inv = false;
            for (size_t k = 0; k < ITTG_WAYS; ++k) if (!tbl[s][k].valid) { w = k; inv = true; break; }
            if (!inv) for (size_t k = 1; k < ITTG_WAYS; ++k) if (tbl[s][k].lru > tbl[s][w].lru) w = k;
        }
        uint8_t old_age = tbl[s][w].lru;
        tbl[s][w] = {true, t, actual_tgt, 0};
        for (size_t k = 0; k < ITTG_WAYS; ++k) if (k != w && tbl[s][k].lru <= old_age && tbl[s][k].lru < ITTG_WAYS-1) tbl[s][k].lru++;
    }

    uint64_t resolve_s3_tgt(const BlockState &b, uint8_t dir_mask, uint64_t fallback_tgt, int mode) const {
        uint64_t tgt = fallback_tgt; bool ir = false, ii = false, ifold = false;
        if (b.s2_entry) {
            b.s2_entry->lookup_exit(dir_mask, tgt, ir, ii, ifold);
            if (mode == 0) {
                if (ir) return b.ras_pred_pc;
                if (ii && b.ittg_ded_hit) return b.ittg_ded_pc;
                return tgt;
            } else {
                if (ir && !ifold) return b.ras_pred_pc;
                if (ii && b.ittg_ded_hit) return b.ittg_ded_pc;
                return tgt;
            }
        }
        return fallback_tgt;
    }

    void eval_mode(const BlockState &b, int mode) {
        ModeStats &ms = st[mode];
        bool use_ras_s1 = (mode == 0) ? (b.s1_hit && b.s1_is_ret) : (b.s1_hit && b.s1_is_ret && !b.s1_is_fold);
        bool use_ras_s2 = (mode == 0) ? (b.s2_hit && b.s2_is_ret) : (b.s2_hit && b.s2_is_ret && !b.s2_is_fold);

        uint64_t s1_tgt = use_ras_s1 ? b.ras_pred_pc : b.s1_raw_tgt;
        uint64_t s2_tgt = use_ras_s2 ? b.ras_pred_pc : b.s2_raw_tgt;

        bool s2_ov = b.s2_hit && (!b.s1_hit || b.s2_dir_mask != b.s1_dir_mask || s2_tgt != s1_tgt);
        uint8_t  after_s2_dir = s2_ov ? b.s2_dir_mask : b.s1_dir_mask;
        uint64_t after_s2_tgt = s2_ov ? s2_tgt        : s1_tgt;

        uint8_t  s3_dir = b.s4_dir_mask;
        uint64_t s3_tgt = resolve_s3_tgt(b, s3_dir, after_s2_tgt, mode);
        bool s3_ov = (b.n_cond > 0 && s3_dir != after_s2_dir) || (s3_tgt != after_s2_tgt);

        if (s3_ov) { ms.s3_overrides++; ms.fe_bubbles_s3 += 2; }
        else if (s2_ov) { ms.s2_overrides++; ms.fe_bubbles_s2 += 1; }

        bool tgt_ok = (b.taken_cnt == 0) ? true : (s3_tgt == b.actual_next_pc);
        bool blk_ok = (s3_dir == b.actual_dir_mask) && tgt_ok;
        if (!blk_ok) {
            ms.be_flushes++;
            if (s3_dir != b.actual_dir_mask) ms.be_flush_cond++;
            else ms.be_flush_tgt++;
        }
        if (b.s1_hit && !s2_ov && !s3_ov && blk_ok) ms.s1_exact_ok++;

        if (b.ends_ret && s3_tgt != b.actual_next_pc) ms.ret_misp++;
        if (b.ends_ind) {
            uint64_t p_ind = b.ittg_ded_hit ? b.ittg_ded_pc : after_s2_tgt;
            if (p_ind != b.actual_next_pc) ms.ind_misp++;
        }
    }

    void finish_block(const BlockState &b) {
        total_blocks++; sum_insns += b.insns; sum_taken += b.taken_cnt;
        if (b.ends_ret) ret_cnt++;
        if (b.ends_ind) ind_cnt++;
        call_cnt += b.call_cnt;

        if (b.is_call_ret_fold)                  cnt_call_ret_fold++;
        else if (b.call_cnt >= 2)                cnt_call_call++;
        else if (b.ends_ret && b.has_cond_taken) cnt_cond_ret++;
        else if (b.has_call && b.has_cond_taken) cnt_cond_call++;
        else if (b.ends_ret)                     cnt_single_ret++;
        if (b.has_coro_swap)                     cnt_coro_swap++;

        if (prev_blk_was_1taken_ret && b.taken_cnt == 1 &&
            (prev_ret_blk_insns + b.insns <= MAX_INSNS) &&
            (prev_ret_blk_ncond + b.n_cond <= MAX_COND)) {
            if (b.ends_ret)            pot_ret_ret_merge++;
            else if (b.has_call)       pot_ret_call_merge++;
            else if (b.has_cond_taken) pot_ret_cond_merge++;
        }
        prev_blk_was_1taken_ret = (b.ends_ret && b.taken_cnt == 1);
        prev_ret_blk_insns = b.insns;
        prev_ret_blk_ncond = b.n_cond;

        for (int m = 0; m < 3; ++m) eval_mode(b, m);

        if (b.taken_cnt > 0 || b.n_cond > 0) {
            update_ftb(uftb, u_set(b.start_pc), u_tag(b.start_pc), b);
            update_ftb(mftb, m_set(b.start_pc), m_tag(b.start_pc), b);
        }
        if (b.ends_ind) update_ittage_tbl(ittg_ded, b.start_pc, b.actual_next_pc);
        path_hist = (path_hist << 2) ^ ((b.start_pc >> 2) & 0x3FULL);
    }
};
} // namespace fe3g

static fe3g::FrontendModel *fe = nullptr;
static fe3g::BlockState     cur_blk;

static inline void drain_ppu_queue(uint64_t cur_blk_id) {
    while (!ppu_delay_q.empty() && ppu_delay_q.front().ready_blk <= cur_blk_id) {
        const auto *ops = ppu_delay_q.front().ops;
        for (const auto &op : *ops) {
            ns_sem_mtp::cbp2016_tage_sc_l.PushRegProd(op.pc, op.rd, op.rs1, op.rs2, op.is_load, op.prod_kind, op.is_cmp_op);
        }
        ppu_delay_q.pop_front();
    }
}

static inline void seal_blk(uint8_t et, uint64_t next_pc) {
    if (!cur_blk.active) return;
    cur_blk.exit_type = et;
    cur_blk.actual_next_pc = next_pc;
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

            ns_sem_mtp::cbp2016_tage_sc_l.update(
                prev_br_pc, taken, s4_pred, next_pc, ns_sem_mtp::cbp2016_tage_sc_l.active_hist);
            ns_sem_mtp::cbp2016_tage_sc_l.HistoryUpdate(prev_br_pc, 1, s4_pred, taken, next_pc);

            if (slot < fe3g::MAX_COND) {
                if (taken)   cur_blk.actual_dir_mask |= (uint8_t)(1U << slot);
                if (s3_pred) cur_blk.s3_dir_mask     |= (uint8_t)(1U << slot);
                if (s4_pred) cur_blk.s4_dir_mask     |= (uint8_t)(1U << slot);
                cur_blk.n_cond++;
            }
            if (taken) { cur_blk.taken_cnt++; cur_blk.has_cond_taken = true; }
        } else {
            cur_blk.taken_cnt++;
            int bt = (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND || prev_br_kind == BR_RET) ? 2 : 0;
            ns_sem_mtp::cbp2016_tage_sc_l.TrackOtherInst(prev_br_pc, bt, true, true, next_pc);
            bool is_swap = (prev_br_kind == BR_CORO_SWAP);
            bool is_call = (prev_br_kind == BR_CALL_DIR || prev_br_kind == BR_CALL_IND);
            bool is_ret  = (prev_br_kind == BR_RET);
            if (is_swap) {
                cur_blk.has_coro_swap = true;
                cur_blk.ends_ret = true;
                fe->ras_pop();
                fe->ras_push(prev_fallthrough);
                ns_sem_mtp::cbp2016_tage_sc_l.TrackCallRet(true, true, prev_br_pc, prev_fallthrough);
            } else {
                if (is_call) {
                    if (!cur_blk.has_call) cur_blk.first_call_ret_pc = prev_fallthrough;
                    cur_blk.has_call = true;
                    cur_blk.call_cnt++;
                    fe->ras_push(prev_fallthrough);
                }
                if (is_ret) {
                    cur_blk.ends_ret = true;
                    if (cur_blk.has_call) cur_blk.is_call_ret_fold = true;
                    fe->ras_pop();
                }
                if (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND) {
                    cur_blk.ends_ind = true;
                    ns_sem_mtp::cbp2016_tage_sc_l.TrackIndTarget(next_pc);
                }
                if (is_call || is_ret) {
                    ns_sem_mtp::cbp2016_tage_sc_l.TrackCallRet(is_call, is_ret, prev_br_pc, prev_fallthrough);
                }
            }
        }

        bool is_ind_ret = (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND || prev_br_kind == BR_RET || prev_br_kind == BR_CORO_SWAP);
        bool is_far = taken && (llabs(delta) >= fe3g::FAR_THRESH);
        if (is_ind_ret)                                            seal_blk(fe3g::EXIT_IND_OR_RET, next_pc);
        else if (is_far)                                           seal_blk(fe3g::EXIT_ANCHOR_FAR, next_pc);
        else if (cur_blk.taken_cnt >= fe3g::MAX_TAKEN)             seal_blk(fe3g::EXIT_2TAKEN, next_pc);
        else if (cur_blk.n_cond >= fe3g::MAX_COND || cur_blk.insns >= fe3g::MAX_INSNS)
                                                                   seal_blk(fe3g::EXIT_SPAN_OR_COND, next_pc);
    }

    if (!cur_blk.active) fe->start_fetch(cur_blk, m->start_pc);

    if (!m->ops.empty()) {
        if (ppu_lag == 0) {
            for (const auto &op : m->ops) {
                ns_sem_mtp::cbp2016_tage_sc_l.PushRegProd(op.pc, op.rd, op.rs1, op.rs2, op.is_load, op.prod_kind, op.is_cmp_op);
            }
        } else {
            ppu_delay_q.push_back({fe->total_blocks + ppu_lag, &m->ops});
        }
    }

    pure_insns += m->n_insns;
    cur_blk.insns += m->n_insns;
    if (m->br_kind != BR_NONE) {
        prev_valid = true; prev_br_pc = m->br_pc;
        prev_fallthrough = m->fallthrough_pc; prev_br_kind = m->br_kind;
        prev_rs1 = m->br_rs1; prev_rs2 = m->br_rs2;
    } else {
        prev_valid = false;
        if (cur_blk.insns >= fe3g::MAX_INSNS) seal_blk(fe3g::EXIT_SPAN_OR_COND, m->start_pc + m->n_insns * 4);
    }
}

static void vcpu_tb_trans(struct qemu_plugin_tb *tb, void *) {
    size_t n = qemu_plugin_tb_n_insns(tb);
    uint64_t tb_pc = qemu_plugin_tb_vaddr(tb);
    bool user_tb = is_user_pc(tb_pc);
    BrKind last_kind = BR_NONE; uint64_t last_br_pc = 0, last_ft = 0;
    uint8_t last_rs1 = 0xFF, last_rs2 = 0xFF;

    TbMeta *m = new TbMeta();
    m->start_pc = tb_pc; m->n_insns = (uint32_t)n; m->user_tb = user_tb;
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t ipc = qemu_plugin_insn_vaddr(insn);
        if (entry_pc && ipc == entry_pc)
            qemu_plugin_register_vcpu_insn_exec_cb(insn, cb_entry_hit, QEMU_PLUGIN_CB_NO_REGS, nullptr);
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
    m->br_pc = last_br_pc; m->fallthrough_pc = last_ft; m->br_kind = last_kind;
    m->br_rs1 = last_rs1; m->br_rs2 = last_rs2;
    g_mutex_lock(&meta_lock); g_ptr_array_add(tb_meta_pool, m); g_mutex_unlock(&meta_lock);
    qemu_plugin_register_vcpu_tb_exec_cb(tb, cb_tb_exec, QEMU_PLUGIN_CB_NO_REGS, m);
}

static void free_tb_meta(gpointer p) { delete (TbMeta *)p; }

static void plugin_exit(void *) {
    if (cur_blk.active) seal_blk(fe3g::EXIT_OTHER, 0);
    const auto &f = *fe;
    double tb  = (double)(f.total_blocks ? f.total_blocks : 1);
    double ins = (double)(pure_insns ? pure_insns : 1);
    const char *names[3] = {
        "v1 Legacy (Stale TOS on CALL->RET)   ",
        "v2 Optimal 3.0GHz (RET-Seal+Fold)    ",
        "v2 Unsealed Dual-Op (Hypoth. Bound)  "
    };

    std::string out;
    char hdr[1536];
    snprintf(hdr, sizeof(hdr),
        "\n==================================================================================================================\n"
        "  SEMANTAGE-MTP-192 3.0 GHz — 2-Taken Intra-Block CALL/RET Corner-Case & v2 Refactor Benchmark (ppu_lag=%u)\n"
        "  Pure User Insns: %llu | MacroBlocks: %llu | CALL: %llu | RET: %llu (%.2f/KI) | CondBr MPKI: %.4f\n"
        "------------------------------------------------------------------------------------------------------------------\n"
        "  [2-Taken Intra-Block CALL/RET Distribution]\n"
        "    CALL->RET Folded : %9llu (%5.2f%% of blks, %5.2f%% of RETs)\n"
        "    CALL->CALL       : %9llu (%5.2f%% of blks)\n"
        "    Cond->RET        : %9llu (%5.2f%% of blks) | Single RET : %9llu | CoroSwap : %llu\n"
        "    Cond->CALL       : %9llu (%5.2f%% of blks)\n"
        "  [Hypothetical Unsealed-RET Merge Potential (if RET-Seal removed, requires 2W + 2-Hop Read)]\n"
        "    RET->CALL merge  : %9llu (%5.2f%% of blks)\n"
        "    RET->RET  merge  : %9llu (%5.2f%% of blks) | RET->Cond : %9llu (%5.2f%% of blks)\n"
        "==================================================================================================================\n"
        "  Config                                 | RET MPKI (Acc)   | IndMPKI | S1-0B%% | S2-Ov%% | TgtFlush | FE-BW | 14c-IPC\n"
        "------------------------------------------------------------------------------------------------------------------\n",
        ppu_lag,
        (unsigned long long)pure_insns, (unsigned long long)f.total_blocks,
        (unsigned long long)f.call_cnt, (unsigned long long)f.ret_cnt, 1000.0 * f.ret_cnt / ins,
        1000.0 * s4_cond_misp / ins,
        (unsigned long long)f.cnt_call_ret_fold, 100.0 * f.cnt_call_ret_fold / tb,
        f.ret_cnt ? 100.0 * f.cnt_call_ret_fold / f.ret_cnt : 0.0,
        (unsigned long long)f.cnt_call_call, 100.0 * f.cnt_call_call / tb,
        (unsigned long long)f.cnt_cond_ret, 100.0 * f.cnt_cond_ret / tb,
        (unsigned long long)f.cnt_single_ret, (unsigned long long)f.cnt_coro_swap,
        (unsigned long long)f.cnt_cond_call, 100.0 * f.cnt_cond_call / tb,
        (unsigned long long)f.pot_ret_call_merge, 100.0 * f.pot_ret_call_merge / tb,
        (unsigned long long)f.pot_ret_ret_merge, 100.0 * f.pot_ret_ret_merge / tb,
        (unsigned long long)f.pot_ret_cond_merge, 100.0 * f.pot_ret_cond_merge / tb);
    out += hdr;

    for (int i = 0; i < 3; ++i) {
        const auto &m = f.st[i];
        double saved_blks = (i == 2) ? (double)(f.pot_ret_call_merge + f.pot_ret_ret_merge) : 0.0;
        double eff_blks = tb - saved_blks;
        double cyc_fe  = eff_blks + (double)m.fe_bubbles_s2 + (double)m.fe_bubbles_s3;
        double cyc_e2e = cyc_fe + 14.0 * (double)m.be_flushes;
        double ret_acc = f.ret_cnt ? 100.0 * (1.0 - (double)m.ret_misp / (double)f.ret_cnt) : 100.0;
        char row[512];
        snprintf(row, sizeof(row),
            "  %s | %6.4f (%6.2f%%) | %7.4f | %5.2f%% | %5.2f%% | %8llu | %5.2f |  %6.3f\n",
            names[i],
            1000.0 * m.ret_misp / ins, ret_acc,
            1000.0 * m.ind_misp / ins,
            100.0 * m.s1_exact_ok / tb,
            100.0 * m.s2_overrides / tb,
            (unsigned long long)m.be_flush_tgt,
            ins / cyc_fe,
            ins / cyc_e2e);
        out += row;
    }
    out += "==================================================================================================================\n";

    if (out_path) { FILE *fp = fopen(out_path, "w"); if (fp) { fputs(out.c_str(), fp); fclose(fp); } }
    qemu_plugin_outs(out.c_str());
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
        else { fprintf(stderr, "qemu_plugin_semantage_ras_ablation: unknown option '%s'\n", argv[i]); return -1; }
    }
    ns_sem_mtp::cbp2016_tage_sc_l.setup();
    fe = new fe3g::FrontendModel();
    g_mutex_init(&meta_lock);
    tb_meta_pool = g_ptr_array_new_with_free_func(free_tb_meta);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans, nullptr);
    qemu_plugin_register_atexit_cb(id, plugin_exit, nullptr);
    return 0;
}
