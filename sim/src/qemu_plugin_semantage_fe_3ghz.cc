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
static bool      seen_entry = false;

static bool      prev_valid = false;
static uint64_t  prev_br_pc = 0, prev_fallthrough = 0;
static BrKind    prev_br_kind = BR_NONE;
static uint8_t   prev_rs1 = 0xFF, prev_rs2 = 0xFF;

static uint64_t  pure_insns = 0, total_br = 0, cond_br = 0;
static uint64_t  s3_cond_misp = 0, s4_cond_misp = 0;
static uint64_t  s4_br_ov = 0, s4_br_ov_ok = 0;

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
// 3.0 GHz Multi-Level Overriding Decoupled Frontend Model
//   S1 (1-cycle, 0 bubble) : uBTB (128-entry, 4-way, Macro-Block 2-Taken Entry)
//   S2 (2-cycle, +1 bubble): Main BTB (4096-entry, 4-way) + RAS-32 + Macro-Twig
//   S3 (3-cycle, +2 bubble): 37-Bank SEMANTAGE TAGE (pred_inter) + ITTAGE (1024x4)
//   S4 (Pre-Decode, +3 / +0): SPE (PPU + CRCU + IFFU) Semantic Late-Override
// ============================================================================
namespace fe3g {
static constexpr uint8_t  MAX_TAKEN = 2, MAX_COND = 4;
static constexpr uint32_t MAX_INSNS = 24;
static constexpr int64_t  FAR_THRESH = 2048;

static constexpr size_t UBTB_SETS = 32,   UBTB_WAYS = 4; // 128 entries (1-cycle 3GHz)
static constexpr size_t MBTB_SETS = 1024, MBTB_WAYS = 4; // 4096 entries (2-cycle 3GHz)
static constexpr size_t ITTG_SETS = 256,  ITTG_WAYS = 4; // 1024 entries (3-cycle 3GHz)
static constexpr size_t RAS_SIZE  = 32;

enum ExitType : uint8_t { EXIT_SPAN_OR_COND=0, EXIT_2TAKEN=1, EXIT_ANCHOR_FAR=2, EXIT_IND_OR_RET=3, EXIT_OTHER=4 };

struct BtbEntry {
    bool     valid = false;
    uint32_t tag = 0;
    uint8_t  n_cond = 0;
    uint8_t  dir_mask = 0;
    uint8_t  ctr[4] = {1,1,1,1}; // 2-bit bimodal bias per slot
    uint8_t  exit_type = 0;
    bool     is_ret = false;
    bool     is_ind = false;
    uint64_t next_pc = 0;
    uint8_t  lru = 0;
};

struct IttageEntry {
    bool     valid = false;
    uint32_t tag = 0;
    uint64_t target = 0;
    uint8_t  lru = 0;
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
    uint64_t ind_br_pc = 0;
    uint64_t actual_next_pc = 0;

    // Captured S1/S2/S3 frontend predictions at block fetch start
    bool     s1_hit = false;
    uint8_t  s1_dir_mask = 0;
    uint64_t s1_next_pc = 0;

    bool     s2_hit = false;
    uint8_t  s2_dir_mask = 0;
    uint64_t s2_next_pc = 0;
    bool     s2_is_ret = false;
    bool     s2_is_ind = false;

    uint64_t ras_pred_pc = 0;
    bool     ittg_hit = false;
    uint64_t ittg_pred_pc = 0;

    void reset(uint64_t pc) {
        active = true; start_pc = pc; insns = 0; taken_cnt = 0; n_cond = 0;
        actual_dir_mask = 0; s3_dir_mask = 0; s4_dir_mask = 0; exit_type = 0;
        ends_ret = false; ends_ind = false; ind_br_pc = 0; actual_next_pc = 0;
        s1_hit = false; s1_dir_mask = 0; s1_next_pc = 0;
        s2_hit = false; s2_dir_mask = 0; s2_next_pc = 0; s2_is_ret = false; s2_is_ind = false;
        ras_pred_pc = 0; ittg_hit = false; ittg_pred_pc = 0;
    }
};

struct FrontendModel {
    std::array<std::array<BtbEntry, UBTB_WAYS>, UBTB_SETS> ubtb;
    std::array<std::array<BtbEntry, MBTB_WAYS>, MBTB_SETS> mbtb;
    std::array<std::array<IttageEntry, ITTG_WAYS>, ITTG_SETS> ittg;
    std::array<uint64_t, RAS_SIZE> ras = {};
    uint32_t ras_sp = 0;
    uint64_t path_hist = 0;

    // Metrics
    uint64_t total_blocks = 0, sum_insns = 0, sum_taken = 0, blocks_2taken = 0;
    uint64_t s1_hits = 0, s1_exact_ok = 0;
    uint64_t s2_hits = 0, s2_overrides = 0;
    uint64_t s3_overrides = 0;
    uint64_t s4_overrides = 0, s4_helped = 0, s4_hurt = 0;

    uint64_t ras_ret_cnt = 0, ras_ret_misp = 0;
    uint64_t ind_br_cnt = 0,  ittg_misp = 0;

    // Cycle accounting
    uint64_t fe_bubbles_s2 = 0;       // 1 cycle each
    uint64_t fe_bubbles_s3 = 0;       // 2 cycles each (cancels S1/S2)
    uint64_t fe_bubbles_s4_pathA = 0; // 3 cycles each (Pre-Decode Late-Override)
    uint64_t be_flushes_s3_only = 0;  // 14 cycles each (if no SPE)
    uint64_t be_flushes_with_s4 = 0;  // 14 cycles each (with SPE)
    uint64_t be_flush_cond = 0, be_flush_tgt = 0;

    static inline uint32_t u_set(uint64_t pc) { return (uint32_t)(((pc >> 2) ^ (pc >> 7)) & (UBTB_SETS - 1)); }
    static inline uint32_t u_tag(uint64_t pc) { return (uint32_t)(((pc >> 7) ^ (pc >> 17)) & 0xFFFFF); }
    static inline uint32_t m_set(uint64_t pc) { return (uint32_t)(((pc >> 2) ^ (pc >> 12)) & (MBTB_SETS - 1)); }
    static inline uint32_t m_tag(uint64_t pc) { return (uint32_t)(((pc >> 12) ^ (pc >> 24)) & 0xFFFFF); }
    static inline uint32_t i_set(uint64_t pc, uint64_t ph) { return (uint32_t)(((pc >> 2) ^ (ph >> 1) ^ (ph >> 9)) & (ITTG_SETS - 1)); }
    static inline uint32_t i_tag(uint64_t pc, uint64_t ph) { return (uint32_t)(((pc >> 10) ^ (ph >> 3) ^ (ph >> 15)) & 0xFFFFF); }

    void ras_push(uint64_t ret_pc) { ras_sp = (ras_sp + 1) & (RAS_SIZE - 1); ras[ras_sp] = ret_pc; }
    uint64_t ras_top() const { return ras[ras_sp]; }
    uint64_t ras_pop() { uint64_t v = ras[ras_sp]; ras_sp = (ras_sp + RAS_SIZE - 1) & (RAS_SIZE - 1); return v; }

    void start_fetch(BlockState &b, uint64_t start_pc) {
        b.reset(start_pc);
        b.ras_pred_pc = ras_top();

        // S1: uBTB (1-cycle)
        uint32_t us = u_set(start_pc), ut = u_tag(start_pc);
        for (size_t w = 0; w < UBTB_WAYS; ++w) {
            const auto &e = ubtb[us][w];
            if (e.valid && e.tag == ut) {
                b.s1_hit = true;
                b.s1_dir_mask = e.dir_mask;
                b.s1_next_pc = e.is_ret ? b.ras_pred_pc : e.next_pc;
                break;
            }
        }
        if (!b.s1_hit) { b.s1_dir_mask = 0; b.s1_next_pc = start_pc + 24; }

        // S2: Main BTB + RAS-32 (2-cycle)
        uint32_t ms = m_set(start_pc), mt = m_tag(start_pc);
        for (size_t w = 0; w < MBTB_WAYS; ++w) {
            const auto &e = mbtb[ms][w];
            if (e.valid && e.tag == mt) {
                b.s2_hit = true;
                b.s2_dir_mask = e.dir_mask;
                b.s2_is_ret = e.is_ret;
                b.s2_is_ind = e.is_ind;
                b.s2_next_pc = e.is_ret ? b.ras_pred_pc : e.next_pc;
                break;
            }
        }
        if (!b.s2_hit) { b.s2_dir_mask = 0; b.s2_next_pc = start_pc + 24; }

        // S3: ITTAGE probe (using block start_pc + path_hist)
        uint32_t is = i_set(start_pc, path_hist), it = i_tag(start_pc, path_hist);
        for (size_t w = 0; w < ITTG_WAYS; ++w) {
            const auto &e = ittg[is][w];
            if (e.valid && e.tag == it) {
                b.ittg_hit = true; b.ittg_pred_pc = e.target; break;
            }
        }
    }

    template<size_t SETS, size_t WAYS>
    void update_btb(std::array<std::array<BtbEntry, WAYS>, SETS> &tbl,
                    uint32_t s, uint32_t t, const BlockState &b) {
        int hit = -1;
        for (size_t w = 0; w < WAYS; ++w) if (tbl[s][w].valid && tbl[s][w].tag == t) { hit = (int)w; break; }
        size_t w = 0;
        if (hit >= 0) {
            w = (size_t)hit;
        } else {
            bool inv = false;
            for (size_t k = 0; k < WAYS; ++k) if (!tbl[s][k].valid) { w = k; inv = true; break; }
            if (!inv) for (size_t k = 1; k < WAYS; ++k) if (tbl[s][k].lru > tbl[s][w].lru) w = k;
            tbl[s][w] = BtbEntry{};
            tbl[s][w].valid = true; tbl[s][w].tag = t;
            for (int i = 0; i < 4; ++i) tbl[s][w].ctr[i] = ((b.actual_dir_mask >> i) & 1U) ? 2 : 1;
        }
        auto &e = tbl[s][w];
        e.n_cond = b.n_cond; e.exit_type = b.exit_type;
        e.is_ret = b.ends_ret; e.is_ind = b.ends_ind;
        e.next_pc = b.actual_next_pc;
        uint8_t dm = 0;
        for (int i = 0; i < 4; ++i) {
            bool tk = ((b.actual_dir_mask >> i) & 1U) != 0;
            if (tk) { if (e.ctr[i] < 3) e.ctr[i]++; } else { if (e.ctr[i] > 0) e.ctr[i]--; }
            if (e.ctr[i] >= 2) dm |= (uint8_t)(1U << i);
        }
        e.dir_mask = dm;
        uint8_t old_age = e.lru;
        for (size_t k = 0; k < WAYS; ++k) { if (k == w) tbl[s][k].lru = 0; else if (tbl[s][k].lru <= old_age && tbl[s][k].lru < WAYS-1) tbl[s][k].lru++; }
    }

    void update_ittage(uint64_t start_pc, uint64_t actual_tgt) {
        uint32_t s = i_set(start_pc, path_hist), t = i_tag(start_pc, path_hist);
        int hit = -1;
        for (size_t w = 0; w < ITTG_WAYS; ++w) if (ittg[s][w].valid && ittg[s][w].tag == t) { hit = (int)w; break; }
        size_t w = 0;
        if (hit >= 0) w = (size_t)hit;
        else {
            bool inv = false;
            for (size_t k = 0; k < ITTG_WAYS; ++k) if (!ittg[s][k].valid) { w = k; inv = true; break; }
            if (!inv) for (size_t k = 1; k < ITTG_WAYS; ++k) if (ittg[s][k].lru > ittg[s][w].lru) w = k;
        }
        uint8_t old_age = ittg[s][w].lru;
        ittg[s][w] = {true, t, actual_tgt, 0};
        for (size_t k = 0; k < ITTG_WAYS; ++k) if (k != w && ittg[s][k].lru <= old_age && ittg[s][k].lru < ITTG_WAYS-1) ittg[s][k].lru++;
    }

    void finish_block(const BlockState &b) {
        total_blocks++; sum_insns += b.insns; sum_taken += b.taken_cnt;
        if (b.exit_type == EXIT_2TAKEN) blocks_2taken++;
        if (b.s1_hit) s1_hits++;
        if (b.s2_hit) s2_hits++;

        // Effective S2 prediction
        bool s2_ov = b.s2_hit && (!b.s1_hit || b.s2_dir_mask != b.s1_dir_mask || b.s2_next_pc != b.s1_next_pc);
        uint8_t  after_s2_dir = s2_ov ? b.s2_dir_mask : b.s1_dir_mask;
        uint64_t after_s2_tgt = s2_ov ? b.s2_next_pc  : b.s1_next_pc;

        // Effective S3 prediction (37-Bank TAGE direction + ITTAGE for indirect)
        uint8_t  s3_dir = b.s3_dir_mask;
        uint64_t s3_tgt = after_s2_tgt;
        if (b.s2_is_ind && b.ittg_hit) s3_tgt = b.ittg_pred_pc;
        else if (b.s2_is_ret) s3_tgt = b.ras_pred_pc;

        // S3 overrides S1/S2 if direction mask changed (on cond blocks) or indirect target changed
        bool s3_ov = (b.n_cond > 0 && s3_dir != after_s2_dir) || (b.s2_is_ind && b.ittg_hit && s3_tgt != after_s2_tgt);

        if (s3_ov) {
            s3_overrides++;
            fe_bubbles_s3 += 2; // S3 cancels S1/S2 -> 2-cycle net frontend bubble
        } else if (s2_ov) {
            s2_overrides++;
            fe_bubbles_s2 += 1; // S2 cancels S1 -> 1-cycle net frontend bubble
        }

        // S4 SPE Late-Override (only when SPE flips TAGE direction on at least 1 slot)
        bool s4_ov = (b.n_cond > 0 && b.s4_dir_mask != s3_dir);
        if (s4_ov) {
            s4_overrides++;
            fe_bubbles_s4_pathA += 3; // Pre-Decode Late-Override redirect
            bool s3_ok = (s3_dir == b.actual_dir_mask);
            bool s4_ok = (b.s4_dir_mask == b.actual_dir_mask);
            if (!s3_ok && s4_ok) s4_helped++;
            else if (s3_ok && !s4_ok) s4_hurt++;
        }

        // RAS & ITTAGE accuracy
        if (b.ends_ret) {
            ras_ret_cnt++;
            if (b.ras_pred_pc != b.actual_next_pc) ras_ret_misp++;
        }
        if (b.ends_ind) {
            ind_br_cnt++;
            uint64_t pred_ind = b.ittg_hit ? b.ittg_pred_pc : after_s2_tgt;
            if (pred_ind != b.actual_next_pc) ittg_misp++;
        }

        // Backend Flush check (whole-block correctness)
        bool tgt_ok_final = (b.taken_cnt == 0) ? true : (s3_tgt == b.actual_next_pc);
        bool s3_blk_ok = (s3_dir == b.actual_dir_mask) && tgt_ok_final;
        bool s4_blk_ok = (b.s4_dir_mask == b.actual_dir_mask) && tgt_ok_final;
        if (!s3_blk_ok) be_flushes_s3_only++;
        if (!s4_blk_ok) {
            be_flushes_with_s4++;
            if (b.s4_dir_mask != b.actual_dir_mask) be_flush_cond++;
            else be_flush_tgt++;
        }
        if (b.s1_hit && !s2_ov && !s3_ov && !s4_ov && s4_blk_ok) s1_exact_ok++;

        // Train structures
        if (b.taken_cnt > 0 || b.n_cond > 0) {
            update_btb(ubtb, u_set(b.start_pc), u_tag(b.start_pc), b);
            update_btb(mbtb, m_set(b.start_pc), m_tag(b.start_pc), b);
        }
        if (b.ends_ind) update_ittage(b.start_pc, b.actual_next_pc);
        path_hist = (path_hist << 2) ^ ((b.start_pc >> 2) & 0x3FULL);
    }
};
} // namespace fe3g

static fe3g::FrontendModel *fe = nullptr;
static fe3g::BlockState     cur_blk;

static inline void seal_blk(uint8_t et, uint64_t next_pc) {
    if (!cur_blk.active) return;
    cur_blk.exit_type = et;
    cur_blk.actual_next_pc = next_pc;
    fe->finish_block(cur_blk);
    cur_blk.active = false;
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
            if (s4_pred != s3_pred) {
                s4_br_ov++;
                if (s4_pred == taken) s4_br_ov_ok++;
            }

            ns_sem_mtp::cbp2016_tage_sc_l.update(
                prev_br_pc, taken, s4_pred, next_pc, ns_sem_mtp::cbp2016_tage_sc_l.active_hist);
            ns_sem_mtp::cbp2016_tage_sc_l.HistoryUpdate(prev_br_pc, 1, s4_pred, taken, next_pc);

            if (slot < fe3g::MAX_COND) {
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
                cur_blk.ends_ind = true; cur_blk.ind_br_pc = prev_br_pc;
                ns_sem_mtp::cbp2016_tage_sc_l.TrackIndTarget(next_pc);
            }
            if (is_call || is_ret) {
                ns_sem_mtp::cbp2016_tage_sc_l.TrackCallRet(is_call, is_ret, prev_br_pc, prev_fallthrough);
            }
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

    for (const auto &op : m->ops) {
        ns_sem_mtp::cbp2016_tage_sc_l.PushRegProd(op.pc, op.rd, op.rs1, op.rs2, op.is_load, op.prod_kind, op.is_cmp_op);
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
    double tb = (double)(f.total_blocks ? f.total_blocks : 1);
    double ins = (double)(pure_insns ? pure_insns : 1);

    // Cycle models (Base = 1 fetch cycle per Macro-Block)
    double cyc_fe_pathB = tb + (double)f.fe_bubbles_s2 + (double)f.fe_bubbles_s3;
    double cyc_fe_pathA = cyc_fe_pathB + (double)f.fe_bubbles_s4_pathA;
    double cyc_e2e_s3   = cyc_fe_pathB + 14.0 * (double)f.be_flushes_s3_only;
    double cyc_e2e_pA   = cyc_fe_pathA + 14.0 * (double)f.be_flushes_with_s4;
    double cyc_e2e_pB   = cyc_fe_pathB + 14.0 * (double)f.be_flushes_with_s4;

    char buf[4096];
    snprintf(buf, sizeof(buf),
        "\n=====================================================================================\n"
        "  SEMANTAGE-MTP-192 3.0 GHz Multi-Level Overriding Frontend Model\n"
        "  S1: uBTB-128 (1c) -> S2: MainBTB-4K+RAS-32 (2c) -> S3: 37B-TAGE+ITTAGE (3c) -> S4: SPE\n"
        "=====================================================================================\n"
        "  Pure User Insns   : %llu | MacroBlocks: %llu (Avg %.2f insns/blk, %.2f taken/blk, 2T=%.2f%%)\n"
        "  S1 uBTB-128 (1c)  : Hit=%.2f%% | Zero-Bubble Exact-OK=%.2f%%\n"
        "  S2 MainBTB (2c)   : Hit=%.2f%% | S2-Overrides=%llu (%.2f%% blks, +1c bubble)\n"
        "  S3 37B-TAGE (3c)  : CondBr MPKI=%.4f | S3-Overrides=%llu (%.2f%% blks, +2c bubble)\n"
        "  S4 SPE Override   : CondBr MPKI=%.4f | BrOv=%llu (%.3f%% br, Acc=%.2f%%)\n"
        "                      BlkOv=%llu (%.2f%% blks) | Helped=%llu vs Hurt=%llu (Net=%+lld blks)\n"
        "  RAS-32 / ITTAGE   : RAS-32 MPKI=%.4f (%llu/%llu) | ITTAGE MPKI=%.4f (%llu/%llu)\n"
        "  Backend Flushes   : S3-only=%llu (%.2f%% blks) | With-S4=%llu (Cond=%llu, Tgt=%llu)\n"
        "  Frontend BW (IPC) : Pure-FE PathB=%.2f | Pure-FE PathA(Late-S4)=%.2f insns/cyc\n"
        "  End-to-End (14c)  : S3-Only=%.3f | PathA(Late-S4,+3c)=%.3f | PathB(S3-SPE,+0c)=%.3f insns/cyc\n"
        "=====================================================================================\n",
        (unsigned long long)pure_insns, (unsigned long long)f.total_blocks,
        f.sum_insns / tb, f.sum_taken / tb, 100.0 * f.blocks_2taken / tb,
        100.0 * f.s1_hits / tb, 100.0 * f.s1_exact_ok / tb,
        100.0 * f.s2_hits / tb, (unsigned long long)f.s2_overrides, 100.0 * f.s2_overrides / tb,
        1000.0 * s3_cond_misp / ins, (unsigned long long)f.s3_overrides, 100.0 * f.s3_overrides / tb,
        1000.0 * s4_cond_misp / ins, (unsigned long long)s4_br_ov,
        cond_br ? 100.0 * s4_br_ov / cond_br : 0.0, s4_br_ov ? 100.0 * s4_br_ov_ok / s4_br_ov : 0.0,
        (unsigned long long)f.s4_overrides, 100.0 * f.s4_overrides / tb,
        (unsigned long long)f.s4_helped, (unsigned long long)f.s4_hurt,
        (long long)f.s4_helped - (long long)f.s4_hurt,
        1000.0 * f.ras_ret_misp / ins, (unsigned long long)f.ras_ret_misp, (unsigned long long)f.ras_ret_cnt,
        1000.0 * f.ittg_misp / ins, (unsigned long long)f.ittg_misp, (unsigned long long)f.ind_br_cnt,
        (unsigned long long)f.be_flushes_s3_only, 100.0 * f.be_flushes_s3_only / tb,
        (unsigned long long)f.be_flushes_with_s4, (unsigned long long)f.be_flush_cond, (unsigned long long)f.be_flush_tgt,
        ins / cyc_fe_pathB, ins / cyc_fe_pathA,
        ins / cyc_e2e_s3, ins / cyc_e2e_pA, ins / cyc_e2e_pB);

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
        else { fprintf(stderr, "qemu_plugin_semantage_fe_3ghz: unknown option '%s'\n", argv[i]); return -1; }
    }
    ns_sem_mtp::cbp2016_tage_sc_l.setup();
    fe = new fe3g::FrontendModel();
    g_mutex_init(&meta_lock);
    tb_meta_pool = g_ptr_array_new_with_free_func(free_tb_meta);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans, nullptr);
    qemu_plugin_register_atexit_cb(id, plugin_exit, nullptr);
    return 0;
}
