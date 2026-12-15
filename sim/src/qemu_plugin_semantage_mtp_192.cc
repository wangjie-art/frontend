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
#include <unordered_map>
#include <array>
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
    uint8_t  rd;
    uint8_t  rs1;
    uint8_t  rs2;
    bool     is_load;
    uint8_t  prod_kind;
    bool     is_cmp_op;
};

struct TbMeta {
    uint64_t start_pc;
    uint64_t br_pc;
    uint64_t fallthrough_pc;
    uint32_t n_insns;
    BrKind   br_kind;
    uint8_t  br_rs1;
    uint8_t  br_rs2;
    bool     user_tb;
    std::vector<ProdOp> ops;
};

static GPtrArray *tb_meta_pool = nullptr;
static GMutex     meta_lock;

static char     *out_path = nullptr;
static uint64_t  entry_pc = 0;
static uint64_t  limit_insns = 0;
static bool      seen_entry = false;

static bool      prev_valid = false;
static uint64_t  prev_br_pc = 0;
static uint64_t  prev_fallthrough = 0;
static BrKind    prev_br_kind = BR_NONE;
static uint8_t   prev_rs1 = 0xFF;
static uint8_t   prev_rs2 = 0xFF;

static uint64_t  pure_insns = 0, total_br = 0, cond_br = 0, total_misp = 0;

static inline bool is_user_pc(uint64_t pc) {
    if (pc >> 63) return false;
    if (pc >= 0x80000000ULL && pc < 0x88000000ULL) return false;
    return pc >= 0x10000ULL;
}

static void decode_rv64_insn(const uint8_t *bytes, size_t size, uint64_t ipc,
                             BrKind &kind, uint8_t &br_rs1, uint8_t &br_rs2,
                             ProdOp &pop, bool &has_prod) {
    kind = BR_NONE;
    br_rs1 = 0xFF; br_rs2 = 0xFF;
    has_prod = false;

    if (size == 2) {
        uint16_t raw = (uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8);
        uint16_t quad = raw & 0x3, f3 = (raw >> 13) & 0x7;
        if (quad == 0x0) {
            uint8_t rdp = (uint8_t)(8 + ((raw >> 2) & 0x7));
            uint8_t rs1p = (uint8_t)(8 + ((raw >> 7) & 0x7));
            if (f3 == 0x0 && raw != 0) {
                pop = {ipc, rdp, 2, 0xFF, false, PROD_ALU_IMM, false}; has_prod = true;
            } else if (f3 == 0x2 || f3 == 0x3) {
                pop = {ipc, rdp, rs1p, 0xFF, true, PROD_LOAD, false}; has_prod = true;
            }
        } else if (quad == 0x1) {
            if (f3 == 0x5) { kind = BR_UNCOND_DIR; return; }
            if (f3 == 0x6 || f3 == 0x7) {
                kind = BR_COND;
                br_rs1 = (uint8_t)(8 + ((raw >> 7) & 0x7));
                br_rs2 = 0;
                return;
            }
            if (f3 <= 0x3) {
                uint8_t rd = (uint8_t)((raw >> 7) & 0x1f);
                if (rd != 0) {
                    pop = {ipc, rd, (uint8_t)(f3 == 2 ? 0xFF : rd), 0xFF, false, PROD_ALU_IMM, false};
                    has_prod = true;
                }
            } else if (f3 == 0x4) {
                uint8_t rdp = (uint8_t)(8 + ((raw >> 7) & 0x7));
                uint8_t rs2p = (uint8_t)(8 + ((raw >> 2) & 0x7));
                bool two_reg = ((raw >> 10) & 0x3) == 3;
                pop = {ipc, rdp, rdp, (uint8_t)(two_reg ? rs2p : 0xFF), false,
                       (uint8_t)(two_reg ? PROD_ALU_2REG : PROD_ALU_IMM), false};
                has_prod = true;
            }
        } else if (quad == 0x2) {
            uint8_t rd = (uint8_t)((raw >> 7) & 0x1f);
            if (f3 == 0x0 && rd != 0) {
                pop = {ipc, rd, rd, 0xFF, false, PROD_ALU_IMM, false}; has_prod = true;
            } else if ((f3 == 0x2 || f3 == 0x3) && rd != 0) {
                pop = {ipc, rd, 2, 0xFF, true, PROD_LOAD, false}; has_prod = true;
            } else if (f3 == 0x4) {
                uint16_t bit12 = (raw >> 12) & 0x1, rs2 = (raw >> 2) & 0x1f;
                if (rs2 == 0 && rd != 0) {
                    if (bit12 == 1) { kind = BR_CALL_IND; return; }
                    kind = (rd == 1 || rd == 5) ? BR_RET : BR_UNCOND_IND;
                    return;
                } else if (rs2 != 0 && rd != 0) {
                    pop = {ipc, rd, (uint8_t)(bit12 ? rd : 0xFF), (uint8_t)rs2, false,
                           (uint8_t)(bit12 ? PROD_ALU_2REG : PROD_ALU_IMM), false};
                    has_prod = true;
                }
            }
        }
        return;
    }

    if (size == 4) {
        uint32_t raw = (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
                       ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
        uint32_t op = raw & 0x7f;
        uint8_t rd  = (uint8_t)((raw >> 7) & 0x1f);
        uint8_t rs1 = (uint8_t)((raw >> 15) & 0x1f);
        uint8_t rs2 = (uint8_t)((raw >> 20) & 0x1f);
        uint32_t f3 = (raw >> 12) & 0x7;

        if (op == 0x63) {
            if (f3 != 2 && f3 != 3) { kind = BR_COND; br_rs1 = rs1; br_rs2 = rs2; }
        } else if (op == 0x6f) {
            kind = (rd == 1 || rd == 5) ? BR_CALL_DIR : BR_UNCOND_DIR;
        } else if (op == 0x67 && f3 == 0) {
            bool rdl = (rd == 1 || rd == 5), rs1l = (rs1 == 1 || rs1 == 5);
            if (!rdl && rs1l) kind = BR_RET;
            else kind = rdl ? BR_CALL_IND : BR_UNCOND_IND;
        } else if (rd != 0) {
            if (op == 0x03 || op == 0x2f) {
                pop = {ipc, rd, rs1, (uint8_t)(op == 0x2f ? rs2 : 0xFF), true, PROD_LOAD, false};
                has_prod = true;
            } else if (op == 0x13 || op == 0x1b || op == 0x37 || op == 0x17) {
                bool is_slti = (op == 0x13 && (f3 == 2 || f3 == 3));
                pop = {ipc, rd, (uint8_t)((op == 0x37 || op == 0x17) ? 0xFF : rs1), 0xFF, false,
                       PROD_ALU_IMM, is_slti};
                has_prod = true;
            } else if (op == 0x33 || op == 0x3b) {
                uint32_t f7 = (raw >> 25) & 0x7f;
                bool is_slt = (op == 0x33 && f7 == 0x00 && (f3 == 2 || f3 == 3));
                uint8_t pk = (f7 == 0x01) ? (uint8_t)PROD_SLOW_FP : (uint8_t)PROD_ALU_2REG;
                pop = {ipc, rd, rs1, rs2, false, pk, is_slt};
                has_prod = true;
            }
        }
    }
}


// ============================================================================
// Route-B Macro-Block Engine (Exact v0.8.B0: 10.219 KiB = 83,712 bits)
//   MacroTwigShapeTable (512x4x24b = 6.000 KiB)
//   DirectSynapseTable  (512x2x23b = 2.875 KiB)
//   LeanForkSynapse     (128x2x34b = 1.063 KiB) + SharedForkPool (0.281 KiB)
// ============================================================================
namespace mtp_macro {
static constexpr uint8_t  MAX_TAKEN   = 2;
static constexpr uint8_t  MAX_COND    = 4;
static constexpr uint32_t MAX_INSNS   = 24;
static constexpr int64_t  FAR_THRESH  = 2048;
static constexpr size_t   SHAPE_SETS  = 512, SHAPE_WAYS = 4;
static constexpr size_t   DIRECT_SETS = 512, FORK_SETS = 128, SYN_WAYS = 2;
static constexpr size_t   FORK_POOL_ROWS = 64;
static constexpr int      N_FORK_FEATS = 8, FORK_MARGIN = 12;
static constexpr uint16_t INVALID_NODE = 0xFFFFU;

enum ExitType : uint8_t { EXIT_SPAN_OR_COND=0, EXIT_2TAKEN=1, EXIT_ANCHOR_FAR=2, EXIT_IND_OR_RET=3, EXIT_OTHER=4 };

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}
static inline void sat_add4(int8_t &w, int d) {
    int v = (int)w + d; if (v > 7) v = 7; if (v < -8) v = -8; w = (int8_t)v;
}

struct MacroShapeEntry { bool valid=false; uint16_t tag=0; uint8_t n_cond=0, dom_mask=0, exit_type=0, conf=0, lru=0; };
struct DirectSynapseEntry { bool valid=false; uint16_t tag=0, next_node_id=0; uint8_t u=0; };
struct LeanForkEntry { bool valid=false; uint16_t tag=0; uint16_t target[2]={}; uint8_t u=0; };

struct MacroCtx {
    uint64_t start_pc=0; bool shape_hit=false; uint16_t shape_set=0; uint8_t shape_way=0;
    uint16_t curr_node_id=INVALID_NODE; uint8_t pred_n_cond=0, pred_dom_mask=0, pred_exit_type=0, shape_conf=0;
    bool has_prev=false, d_hit=false, d_match=false, f_hit=false, f_match=false;
    uint16_t d_set=0, d_tag=0, f_set=0, f_tag=0; uint8_t d_way=0, f_way=0, f_pool_row=0, f_pred_side=0;
    int8_t f_feats[N_FORK_FEATS]={}; int f_score=0;
};

struct ActualBlock {
    bool active=false; uint64_t start_pc=0; uint32_t insns=0;
    uint8_t taken_cnt=0, n_cond=0, dir_mask=0, exit_type=0, block_misps=0;
    void reset(uint64_t pc) { active=true; start_pc=pc; insns=0; taken_cnt=0; n_cond=0; dir_mask=0; exit_type=0; block_misps=0; }
};

struct MacroEngine {
    std::array<std::array<MacroShapeEntry, SHAPE_WAYS>, SHAPE_SETS> shape_tbl;
    std::array<std::array<DirectSynapseEntry, SYN_WAYS>, DIRECT_SETS> direct_tbl;
    std::array<std::array<LeanForkEntry, SYN_WAYS>, FORK_SETS> fork_tbl;
    std::array<std::array<int8_t, N_FORK_FEATS+1>, FORK_POOL_ROWS> fork_pool;

    uint16_t prev_node_id=INVALID_NODE; uint8_t prev_dir_mask=0, prev_exit_type=0;
    uint32_t cur_chain_hops=0; uint16_t chain_win[4]={}; uint64_t recent_dirs=0;
    int32_t syn_u_tick=0; uint64_t prng=0x123456789abcdefULL;

    uint64_t blocks_total=0, blocks_cond=0, blocks_2taken=0, sum_insns=0, sum_cond=0, sum_taken=0;
    uint64_t blk_zero_misp=0, shape_hits=0, shape_exact=0;
    uint64_t link_q=0, dir_match=0, frk_q=0, frk_match=0, any_match=0;
    uint64_t chains_fin=0, sum_hops=0, macro_overrides=0, macro_ov_ok=0;

    MacroEngine() { for (auto &r : fork_pool) r.fill(0); }

    static constexpr int storage_bits() {
        return (int)(SHAPE_SETS*SHAPE_WAYS*24 + DIRECT_SETS*SYN_WAYS*23 +
                     FORK_SETS*SYN_WAYS*34 + FORK_POOL_ROWS*(N_FORK_FEATS+1)*4);
    }
    static inline uint16_t s_set(uint64_t pc) { return (uint16_t)(((pc>>2)^(pc>>11))&(SHAPE_SETS-1)); }
    static inline uint16_t s_tag(uint64_t pc) { return (uint16_t)(((pc>>11)^(pc>>21))&0x3FF); }

    MacroCtx predict(uint64_t start_pc) {
        MacroCtx m; m.start_pc = start_pc; m.shape_set = s_set(start_pc);
        uint16_t st = s_tag(start_pc);
        for (uint8_t w=0; w<SHAPE_WAYS; ++w) {
            const auto &e = shape_tbl[m.shape_set][w];
            if (e.valid && e.tag == st) {
                m.shape_hit=true; m.shape_way=w; m.curr_node_id=(uint16_t)((m.shape_set<<2)|w);
                m.pred_n_cond=e.n_cond; m.pred_dom_mask=e.dom_mask; m.pred_exit_type=e.exit_type; m.shape_conf=e.conf;
                break;
            }
        }
        if (prev_node_id != INVALID_NODE) {
            m.has_prev = true;
            uint64_t kh = mix64(((uint64_t)prev_node_id<<8)^((uint64_t)prev_dir_mask<<3)^(uint64_t)prev_exit_type);
            m.d_set = kh&(DIRECT_SETS-1); m.d_tag = (kh>>9)&0x3FF;
            m.f_set = kh&(FORK_SETS-1);   m.f_tag = (kh>>7)&0x3FF;
            m.f_pool_row = (kh^(kh>>12))&(FORK_POOL_ROWS-1);
            for (int k=0; k<6; ++k) m.f_feats[k] = ((recent_dirs>>k)&1ULL)?1:-1;
            m.f_feats[6] = (chain_win[0]&1U)?1:-1; m.f_feats[7] = ((chain_win[1]>>2)&1U)?1:-1;

            const auto &fsw = fork_tbl[m.f_set];
            for (uint8_t w=0; w<SYN_WAYS; ++w) {
                if (fsw[w].valid && fsw[w].tag == m.f_tag) {
                    m.f_hit=true; m.f_way=w;
                    const auto &pw = fork_pool[m.f_pool_row];
                    int z = pw[0];
                    for (int j=0; j<N_FORK_FEATS; ++j) z += (m.f_feats[j]>0)?pw[j+1]:-pw[j+1];
                    m.f_score=z; m.f_pred_side=(z>=0)?1:0;
                    if (m.shape_hit && fsw[w].target[m.f_pred_side] == m.curr_node_id) m.f_match=true;
                    break;
                }
            }
            if (!m.f_hit) {
                const auto &dsw = direct_tbl[m.d_set];
                for (uint8_t w=0; w<SYN_WAYS; ++w) {
                    if (dsw[w].valid && dsw[w].tag == m.d_tag) {
                        m.d_hit=true; m.d_way=w;
                        if (m.shape_hit && dsw[w].next_node_id == m.curr_node_id) m.d_match=true;
                        break;
                    }
                }
            }
        }
        return m;
    }

    void update_topo(const MacroCtx &m, uint16_t actual_id) {
        if (m.f_hit) {
            frk_q++; auto &fe = fork_tbl[m.f_set][m.f_way]; auto &pw = fork_pool[m.f_pool_row];
            int y=0;
            if (actual_id == fe.target[0]) y=-1;
            else if (actual_id == fe.target[1]) y=+1;
            else {
                if (fe.u==0) { int weak=(pw[0]>=0)?0:1; fe.target[weak]=actual_id; y=(weak==0)?-1:+1; }
                else { fe.u--; return; }
            }
            if (y*m.f_score < FORK_MARGIN) {
                sat_add4(pw[0], y);
                for (int j=0; j<N_FORK_FEATS; ++j) sat_add4(pw[j+1], y*m.f_feats[j]);
            }
            if ((y>0)==(m.f_pred_side==1)) { if (fe.u<3) fe.u++; } else { if (fe.u>0) fe.u--; }
            return;
        }
        if (m.d_hit) {
            auto &de = direct_tbl[m.d_set][m.d_way];
            if (de.next_node_id == actual_id) { if (de.u<3) de.u++; }
            else {
                auto &fsw = fork_tbl[m.f_set]; int vw=-1;
                if (!fsw[0].valid) vw=0; else if (!fsw[1].valid) vw=1;
                else if (fsw[0].u==0) vw=0; else if (fsw[1].u==0) vw=1;
                if (vw>=0) { fsw[vw]={true, m.f_tag, {de.next_node_id, actual_id}, 1}; de.valid=false; }
                else { syn_u_tick++; if (de.u>0) de.u--; else de.next_node_id=actual_id; }
            }
        } else {
            auto &dsw = direct_tbl[m.d_set]; int vw=-1;
            if (!dsw[0].valid) vw=0; else if (!dsw[1].valid) vw=1;
            else if (dsw[0].u==0) vw=0; else if (dsw[1].u==0) vw=1;
            if (vw>=0) dsw[vw]={true, m.d_tag, actual_id, 1}; else syn_u_tick++;
        }
        if (syn_u_tick >= 1024) {
            for (auto &s : direct_tbl) { s[0].u>>=1; s[1].u>>=1; }
            for (auto &s : fork_tbl)   { s[0].u>>=1; s[1].u>>=1; }
            syn_u_tick = 0;
        }
    }

    void update(const ActualBlock &blk, const MacroCtx &m) {
        blocks_total++; sum_insns+=blk.insns; sum_cond+=blk.n_cond; sum_taken+=blk.taken_cnt;
        if (blk.exit_type == EXIT_2TAKEN) blocks_2taken++;
        if (blk.n_cond > 0) {
            blocks_cond++; if (blk.block_misps == 0) blk_zero_misp++;
            uint16_t resolved_id = INVALID_NODE; uint16_t st = s_tag(blk.start_pc);
            uint8_t et = (blk.exit_type<=3)?blk.exit_type:0;
            auto &ways = shape_tbl[m.shape_set];
            if (m.shape_hit) {
                shape_hits++; resolved_id = m.curr_node_id; auto &se = ways[m.shape_way];
                if (se.n_cond==blk.n_cond && se.dom_mask==blk.dir_mask) { shape_exact++; if (se.conf<15) se.conf++; }
                else { if (se.conf>0) se.conf--; if (se.conf==0) { se.n_cond=blk.n_cond; se.dom_mask=blk.dir_mask; se.exit_type=et; } }
                uint8_t old_age = ways[m.shape_way].lru;
                for (uint8_t w=0; w<SHAPE_WAYS; ++w) { if (w==m.shape_way) ways[w].lru=0; else if (ways[w].lru<old_age) ways[w].lru++; }
            } else {
                uint8_t v=0; bool found_inv=false;
                for (uint8_t w=0; w<SHAPE_WAYS; ++w) if (!ways[w].valid) { v=w; found_inv=true; break; }
                if (!found_inv) for (uint8_t w=1; w<SHAPE_WAYS; ++w) if (ways[w].lru>ways[v].lru) v=w;
                resolved_id = (uint16_t)((m.shape_set<<2)|v);
                ways[v] = {true, st, blk.n_cond, blk.dir_mask, et, 1, 3};
                for (uint8_t w=0; w<SHAPE_WAYS; ++w) { if (w==v) ways[w].lru=0; else if (ways[w].lru<3) ways[w].lru++; }
            }
            if (m.has_prev && resolved_id != INVALID_NODE) {
                link_q++; if (m.d_match) dir_match++; if (m.f_match) frk_match++;
                if (m.d_match || m.f_match) { any_match++; cur_chain_hops++; }
                else if (cur_chain_hops > 0) { chains_fin++; sum_hops+=cur_chain_hops; cur_chain_hops=0; }
                update_topo(m, resolved_id);
            }
            chain_win[3]=chain_win[2]; chain_win[2]=chain_win[1]; chain_win[1]=chain_win[0];
            chain_win[0] = (uint16_t)(((resolved_id&0x7FFU)<<4)|(blk.dir_mask&0xFU));
            prev_node_id=resolved_id; prev_dir_mask=blk.dir_mask; prev_exit_type=et;
        }
    }
};
} // namespace mtp_macro

static mtp_macro::MacroEngine *macro_eng = nullptr;
static mtp_macro::ActualBlock  cur_blk;
static mtp_macro::MacroCtx     cur_macro;

static inline void seal_blk(uint8_t et) {
    if (!cur_blk.active) return;
    cur_blk.exit_type = et;
    macro_eng->update(cur_blk, cur_macro);
    cur_blk.active = false;
}

static void cb_entry_hit(unsigned int, void *) { seen_entry = true; }

static void cb_tb_exec(unsigned int, void *userdata) {
    const TbMeta *m = (const TbMeta *)userdata;
    if ((entry_pc && !seen_entry) || !m->user_tb) {
        if (cur_blk.active) seal_blk(mtp_macro::EXIT_OTHER);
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
            bool pred = ns_sem_mtp::cbp2016_tage_sc_l.predict_using_given_hist(
                0, 0, prev_br_pc, ns_sem_mtp::cbp2016_tage_sc_l.active_hist, true);

            // Decoupled Macro + Micro: Macro owns Shape/Next-Twig Chaining & 2-Taken Sealing;
            // 37-Bank SEMANTAGE SPE owns direction accuracy cleanly (no destructive Bimodal override).

            if (pred != taken) { total_misp++; cur_blk.block_misps++; }
            ns_sem_mtp::cbp2016_tage_sc_l.update(
                prev_br_pc, taken, pred, next_pc, ns_sem_mtp::cbp2016_tage_sc_l.active_hist);
            ns_sem_mtp::cbp2016_tage_sc_l.HistoryUpdate(prev_br_pc, 1, pred, taken, next_pc);

            macro_eng->recent_dirs = (macro_eng->recent_dirs << 1) | (taken ? 1ULL : 0ULL);
            if (slot < mtp_macro::MAX_COND) {
                if (taken) cur_blk.dir_mask |= (uint8_t)(1U << slot);
                cur_blk.n_cond++;
            }
            if (taken) cur_blk.taken_cnt++;
        } else {
            cur_blk.taken_cnt++;
            int bt = (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND || prev_br_kind == BR_RET) ? 2 : 0;
            ns_sem_mtp::cbp2016_tage_sc_l.TrackOtherInst(prev_br_pc, bt, true, true, next_pc);
            bool is_call = (prev_br_kind == BR_CALL_DIR || prev_br_kind == BR_CALL_IND);
            bool is_ret  = (prev_br_kind == BR_RET);
            if (is_call || is_ret) {
                ns_sem_mtp::cbp2016_tage_sc_l.TrackCallRet(is_call, is_ret, prev_br_pc, prev_fallthrough);
            }
            if (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND) {
                ns_sem_mtp::cbp2016_tage_sc_l.TrackIndTarget(next_pc);
            }
        }

        // Exact v0.8.B0 Deterministic Multi-Taken Block Sealing
        bool is_ind_ret = (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND || prev_br_kind == BR_RET);
        bool is_far = taken && (llabs(delta) >= mtp_macro::FAR_THRESH);
        if (is_ind_ret)                                                    seal_blk(mtp_macro::EXIT_IND_OR_RET);
        else if (is_far)                                                   seal_blk(mtp_macro::EXIT_ANCHOR_FAR);
        else if (cur_blk.taken_cnt >= mtp_macro::MAX_TAKEN)                seal_blk(mtp_macro::EXIT_2TAKEN);
        else if (cur_blk.n_cond >= mtp_macro::MAX_COND || cur_blk.insns >= mtp_macro::MAX_INSNS)
                                                                           seal_blk(mtp_macro::EXIT_SPAN_OR_COND);
    }

    if (!cur_blk.active) {
        cur_blk.reset(m->start_pc);
        cur_macro = macro_eng->predict(m->start_pc);
    }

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
        if (cur_blk.insns >= mtp_macro::MAX_INSNS) seal_blk(mtp_macro::EXIT_SPAN_OR_COND);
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
        if (entry_pc && ipc == entry_pc) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, cb_entry_hit, QEMU_PLUGIN_CB_NO_REGS, nullptr);
        }
        if (user_tb) {
            size_t sz = qemu_plugin_insn_size(insn);
            if (sz == 2 || sz == 4) {
                uint8_t buf[4] = {0};
                if (qemu_plugin_insn_data(insn, buf, sz) == sz) {
                    BrKind k; uint8_t r1, r2; ProdOp pop; bool has_p;
                    decode_rv64_insn(buf, sz, ipc, k, r1, r2, pop, has_p);
                    if (has_p) m->ops.push_back(pop);
                    if (i + 1 == n && k != BR_NONE) {
                        last_kind = k; last_br_pc = ipc; last_ft = ipc + sz;
                        last_rs1 = r1; last_rs2 = r2;
                    }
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
    if (cur_blk.active) seal_blk(mtp_macro::EXIT_OTHER);
    int micro_b = ns_sem_mtp::predictorsize();
    int macro_b = mtp_macro::MacroEngine::storage_bits();
    int total_b = micro_b + macro_b;
    double mpki = pure_insns ? 1000.0 * total_misp / pure_insns : 0.0;
    double mr   = cond_br ? 100.0 * total_misp / cond_br : 0.0;
    auto &p = *macro_eng;
    double zero_r = p.blocks_cond ? 100.0 * p.blk_zero_misp / p.blocks_cond : 0.0;
    double sh_r   = p.blocks_cond ? 100.0 * p.shape_hits / p.blocks_cond : 0.0;
    double se_r   = p.shape_hits  ? 100.0 * p.shape_exact / p.shape_hits : 0.0;
    double pm_r   = p.link_q      ? 100.0 * p.any_match / p.link_q : 0.0;
    double avg_i  = p.blocks_total ? (double)p.sum_insns / p.blocks_total : 0.0;
    double avg_c  = p.blocks_total ? (double)p.sum_cond / p.blocks_total : 0.0;
    double avg_t  = p.blocks_total ? (double)p.sum_taken / p.blocks_total : 0.0;
    double p2t    = p.blocks_total ? 100.0 * p.blocks_2taken / p.blocks_total : 0.0;
    double avg_h  = p.chains_fin ? (double)p.sum_hops / p.chains_fin : 0.0;
    double ov_acc = p.macro_overrides ? 100.0 * p.macro_ov_ok / p.macro_overrides : 0.0;

    char buf[4096];
    snprintf(buf, sizeof(buf),
        "\n================================================================================\n"
        "  SEMANTAGE-MTP-192 (Macro-Block 2-Taken + 37-Bank SPE, %.3f KiB <= 192.000 KiB)\n"
        "================================================================================\n"
        "  Storage Audit     : Micro=%d b (%.3f KiB) + Macro=%d b (%.3f KiB) = %d b (%.3f KiB)\n"
        "  Pure User Insns   : %llu | TotalBr: %llu | CondBr: %llu\n"
        "  Macro Twig Blocks : %llu (cond-blks: %llu, 2-Taken sealed: %.2f%%)\n"
        "  Block Throughput  : Avg %.2f insns/blk | %.2f cond/blk | %.2f taken/blk\n"
        "  Macro Shape+Chain : ShapeHit=%.2f%% | DomMatch=%.2f%% | NextPtr=%.2f%% | AvgChain=%.2f twigs (~%.1f insns)\n"
        "  Macro->Micro Prior: Overrides=%llu (Acc=%.2f%%)\n"
        "  Total Misp        : %llu | MPKI = %.4f | CondBr MR = %.4f%% | Whole-Block 0-Misp = %.2f%%\n"
        "================================================================================\n",
        total_b / 8192.0,
        micro_b, micro_b / 8192.0, macro_b, macro_b / 8192.0, total_b, total_b / 8192.0,
        (unsigned long long)pure_insns, (unsigned long long)total_br, (unsigned long long)cond_br,
        (unsigned long long)p.blocks_total, (unsigned long long)p.blocks_cond, p2t,
        avg_i, avg_c, avg_t, sh_r, se_r, pm_r, avg_h + 1.0, (avg_h + 1.0) * avg_i,
        (unsigned long long)p.macro_overrides, ov_acc,
        (unsigned long long)total_misp, mpki, mr, zero_r);

    if (out_path) { FILE *fp = fopen(out_path, "w"); if (fp) { fputs(buf, fp); fclose(fp); } }
    qemu_plugin_outs(buf);
    g_free(out_path);
    if (tb_meta_pool) g_ptr_array_free(tb_meta_pool, TRUE);
    delete macro_eng; macro_eng = nullptr;
}

QEMU_PLUGIN_EXPORT
int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *, int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) tok = g_strsplit(argv[i], "=", 2);
        if (g_strcmp0(tok[0], "entry") == 0 && tok[1]) entry_pc = g_ascii_strtoull(tok[1], nullptr, 0);
        else if (g_strcmp0(tok[0], "out") == 0 && tok[1]) { g_free(out_path); out_path = g_strdup(tok[1]); }
        else if (g_strcmp0(tok[0], "limit") == 0 && tok[1]) limit_insns = g_ascii_strtoull(tok[1], nullptr, 0);
        else { fprintf(stderr, "qemu_plugin_semantage_mtp_192: unknown option '%s'\n", argv[i]); return -1; }
    }
    ns_sem_mtp::cbp2016_tage_sc_l.setup();
    macro_eng = new mtp_macro::MacroEngine();
    g_mutex_init(&meta_lock);
    tb_meta_pool = g_ptr_array_new_with_free_func(free_tb_meta);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans, nullptr);
    qemu_plugin_register_atexit_cb(id, plugin_exit, nullptr);
    return 0;
}
