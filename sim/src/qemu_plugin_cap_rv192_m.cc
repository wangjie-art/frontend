#include <unistd.h>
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

namespace ns_rv192_m {
#undef _TAGE_PREDICTOR_H_
#include "rv192_m_hybrid.h"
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

static void cb_entry_hit(unsigned int, void *) { seen_entry = true; }

static void plugin_exit(void *);
static void cb_tb_exec(unsigned int, void *userdata) {
    const TbMeta *m = (const TbMeta *)userdata;
    if ((entry_pc && !seen_entry) || !m->user_tb) { prev_valid = false; return; }
    if (limit_insns && pure_insns >= limit_insns) { plugin_exit(nullptr); _exit(0); }

    if (prev_valid) {
        uint64_t next_pc = m->start_pc;
        bool taken = (prev_br_kind == BR_COND) ? (next_pc != prev_fallthrough) : true;
        total_br++;

        if (prev_br_kind == BR_COND) {
            cond_br++;
            ns_rv192_m::cbp2016_tage_sc_l.SetCondRegs(prev_rs1, prev_rs2);
            bool pred = ns_rv192_m::cbp2016_tage_sc_l.predict_using_given_hist(
                0, 0, prev_br_pc, ns_rv192_m::cbp2016_tage_sc_l.active_hist, true);
            if (pred != taken) total_misp++;
            ns_rv192_m::cbp2016_tage_sc_l.update(
                prev_br_pc, taken, pred, next_pc, ns_rv192_m::cbp2016_tage_sc_l.active_hist);
            ns_rv192_m::cbp2016_tage_sc_l.HistoryUpdate(prev_br_pc, 1, pred, taken, next_pc);
        } else {
            int bt = (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND || prev_br_kind == BR_RET) ? 2 : 0;
            ns_rv192_m::cbp2016_tage_sc_l.TrackOtherInst(prev_br_pc, bt, true, true, next_pc);
            bool is_call = (prev_br_kind == BR_CALL_DIR || prev_br_kind == BR_CALL_IND);
            bool is_ret  = (prev_br_kind == BR_RET);
            if (is_call || is_ret) {
                ns_rv192_m::cbp2016_tage_sc_l.TrackCallRet(is_call, is_ret, prev_br_pc, prev_fallthrough);
            }
            if (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND) {
                ns_rv192_m::cbp2016_tage_sc_l.TrackIndTarget(next_pc);
            }
        }
    }

    for (const auto &op : m->ops) {
        ns_rv192_m::cbp2016_tage_sc_l.PushRegProd(op.pc, op.rd, op.rs1, op.rs2, op.is_load, op.prod_kind, op.is_cmp_op);
    }

    pure_insns += m->n_insns;
    if (m->br_kind != BR_NONE) {
        prev_valid = true; prev_br_pc = m->br_pc;
        prev_fallthrough = m->fallthrough_pc; prev_br_kind = m->br_kind;
        prev_rs1 = m->br_rs1; prev_rs2 = m->br_rs2;
    } else {
        prev_valid = false;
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
    int bits = ns_rv192_m::predictorsize();
    double kib = bits / 8192.0;
    double mpki = pure_insns ? 1000.0 * total_misp / pure_insns : 0.0;
    double mr   = cond_br ? 100.0 * total_misp / cond_br : 0.0;

    char buf[2048];
    snprintf(buf, sizeof(buf),
        "\n================================================================================\n"
        "  rv192_m Hybrid (Bank-Interleaved TAGE + RV64 RegProd/ABI/RAS-SC, %.3f KiB)\n"
        "================================================================================\n"
        "  Pure User Insns   : %llu | TotalBr: %llu | CondBr: %llu\n"
        "  Total Misp        : %llu | MPKI = %.4f | CondBr MR = %.4f%%\n"
        "  Storage Bits      : %d bits (%.3f KiB <= 192.000 KiB)\n"
        "================================================================================\n",
        kib,
        (unsigned long long)pure_insns, (unsigned long long)total_br, (unsigned long long)cond_br,
        (unsigned long long)total_misp, mpki, mr, bits, kib);

    if (out_path) { FILE *fp = fopen(out_path, "w"); if (fp) { fputs(buf, fp); fclose(fp); } }
    qemu_plugin_outs(buf);
    g_free(out_path);
    if (tb_meta_pool) g_ptr_array_free(tb_meta_pool, TRUE);
}

QEMU_PLUGIN_EXPORT
int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *, int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) tok = g_strsplit(argv[i], "=", 2);
        if (g_strcmp0(tok[0], "entry") == 0 && tok[1]) entry_pc = g_ascii_strtoull(tok[1], nullptr, 0);
        else if (g_strcmp0(tok[0], "out") == 0 && tok[1]) { g_free(out_path); out_path = g_strdup(tok[1]); }
        else if (g_strcmp0(tok[0], "limit") == 0 && tok[1]) limit_insns = g_ascii_strtoull(tok[1], nullptr, 0);
        else { fprintf(stderr, "qemu_plugin_rv64_j: unknown option '%s'\n", argv[i]); return -1; }
    }
    ns_rv192_m::cbp2016_tage_sc_l.setup();
    g_mutex_init(&meta_lock);
    tb_meta_pool = g_ptr_array_new_with_free_func(free_tb_meta);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans, nullptr);
    qemu_plugin_register_atexit_cb(id, plugin_exit, nullptr);
    return 0;
}
