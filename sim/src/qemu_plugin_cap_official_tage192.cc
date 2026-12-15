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

extern "C" {
#include <qemu-plugin.h>
}

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

namespace ns_off192 {
#undef _TAGE_PREDICTOR_H_
#include "official_tage192_clean.h"
}

enum BrKind : int8_t { BR_NONE=-1, BR_COND=0, BR_UNCOND_DIR=1, BR_UNCOND_IND=2, BR_CALL_DIR=3, BR_CALL_IND=4, BR_RET=5 };
struct TbMeta { uint64_t start_pc, br_pc, fallthrough_pc; uint32_t n_insns; BrKind br_kind; bool user_tb; };
static GPtrArray *tb_meta_pool = nullptr;
static GMutex meta_lock;
static char *out_path = nullptr;
static bool prev_valid = false;
static uint64_t prev_br_pc = 0, prev_fallthrough = 0;
static BrKind prev_br_kind = BR_NONE;
static uint64_t pure_insns = 0, total_br = 0, cond_br = 0, total_misp = 0, limit_insns = 0;

static inline bool is_user_pc(uint64_t pc) {
    if (pc >> 63) return false;
    if (pc >= 0x80000000ULL && pc < 0x88000000ULL) return false;
    return pc >= 0x10000ULL;
}

static BrKind decode_br(const uint8_t *bytes, size_t size) {
    if (size == 2) {
        uint16_t raw = (uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8);
        uint16_t quad = raw & 0x3, f3 = (raw >> 13) & 0x7;
        if (quad == 0x1) {
            if (f3 == 0x5) return BR_UNCOND_DIR;
            if (f3 == 0x6 || f3 == 0x7) return BR_COND;
        } else if (quad == 0x2 && f3 == 0x4) {
            uint16_t bit12 = (raw >> 12) & 0x1, rs2 = (raw >> 2) & 0x1f, rd = (raw >> 7) & 0x1f;
            if (rs2 == 0 && rd != 0) {
                if (bit12 == 1) return BR_CALL_IND;
                return (rd == 1 || rd == 5) ? BR_RET : BR_UNCOND_IND;
            }
        }
    } else if (size == 4) {
        uint32_t raw = (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) | ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
        uint32_t op = raw & 0x7f, f3 = (raw >> 12) & 0x7;
        uint8_t rd = (uint8_t)((raw >> 7) & 0x1f), rs1 = (uint8_t)((raw >> 15) & 0x1f);
        if (op == 0x63 && f3 != 2 && f3 != 3) return BR_COND;
        if (op == 0x6f) return (rd == 1 || rd == 5) ? BR_CALL_DIR : BR_UNCOND_DIR;
        if (op == 0x67 && f3 == 0) {
            bool rdl = (rd == 1 || rd == 5), rs1l = (rs1 == 1 || rs1 == 5);
            if (!rdl && rs1l) return BR_RET;
            return rdl ? BR_CALL_IND : BR_UNCOND_IND;
        }
    }
    return BR_NONE;
}

static void plugin_exit(void *);
static void cb_tb_exec(unsigned int, void *userdata) {
    const TbMeta *m = (const TbMeta *)userdata;
    if (!m->user_tb) { prev_valid = false; return; }
    if (prev_valid) {
        uint64_t next_pc = m->start_pc;
        bool taken = (prev_br_kind == BR_COND) ? (next_pc != prev_fallthrough) : true;
        total_br++;
        if (prev_br_kind == BR_COND) {
            cond_br++;
            bool pred = ns_off192::cbp2016_tage_sc_l.predict_using_given_hist(0, 0, prev_br_pc, ns_off192::cbp2016_tage_sc_l.active_hist, true);
            if (pred != taken) total_misp++;
            ns_off192::cbp2016_tage_sc_l.update(prev_br_pc, taken, pred, next_pc, ns_off192::cbp2016_tage_sc_l.active_hist);
            ns_off192::cbp2016_tage_sc_l.HistoryUpdate(prev_br_pc, 1, pred, taken, next_pc);
        } else {
            int bt = (prev_br_kind == BR_UNCOND_IND || prev_br_kind == BR_CALL_IND || prev_br_kind == BR_RET) ? 2 : 0;
            ns_off192::cbp2016_tage_sc_l.TrackOtherInst(prev_br_pc, bt, true, true, next_pc);
        }
    }
    pure_insns += m->n_insns;
    if (limit_insns && pure_insns >= limit_insns) { plugin_exit(nullptr); _exit(0); }
    if (m->br_kind != BR_NONE) { prev_valid = true; prev_br_pc = m->br_pc; prev_fallthrough = m->fallthrough_pc; prev_br_kind = m->br_kind; }
    else prev_valid = false;
}

static void vcpu_tb_trans(struct qemu_plugin_tb *tb, void *) {
    size_t n = qemu_plugin_tb_n_insns(tb);
    uint64_t tb_pc = qemu_plugin_tb_vaddr(tb);
    bool user_tb = is_user_pc(tb_pc);
    TbMeta *m = new TbMeta{tb_pc, 0, 0, (uint32_t)n, BR_NONE, user_tb};
    if (user_tb && n > 0) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, n - 1);
        size_t sz = qemu_plugin_insn_size(insn);
        uint8_t buf[4] = {0};
        if ((sz == 2 || sz == 4) && qemu_plugin_insn_data(insn, buf, sz) == sz) {
            BrKind k = decode_br(buf, sz);
            if (k != BR_NONE) { m->br_kind = k; m->br_pc = qemu_plugin_insn_vaddr(insn); m->fallthrough_pc = m->br_pc + sz; }
        }
    }
    g_mutex_lock(&meta_lock); g_ptr_array_add(tb_meta_pool, m); g_mutex_unlock(&meta_lock);
    qemu_plugin_register_vcpu_tb_exec_cb(tb, cb_tb_exec, QEMU_PLUGIN_CB_NO_REGS, m);
}

static void free_tb_meta(gpointer p) { delete (TbMeta *)p; }
static void plugin_exit(void *) {
    int bits = ns_off192::predictorsize();
    double kib = bits / 8192.0;
    double mpki = pure_insns ? 1000.0 * total_misp / pure_insns : 0.0;
    double mr = cond_br ? 100.0 * total_misp / cond_br : 0.0;
    char buf[1024];
    snprintf(buf, sizeof(buf),
        "Official 192KB TAGE-SC-L (%.3f KiB = %d bits)\n"
        "PureInsns: %llu | CondBr: %llu | TotalMisp: %llu | MPKI: %.4f | MR: %.4f%%\n",
        kib, bits, (unsigned long long)pure_insns, (unsigned long long)cond_br, (unsigned long long)total_misp, mpki, mr);
    if (out_path) { FILE *fp = fopen(out_path, "w"); if (fp) { fputs(buf, fp); fclose(fp); } }
    qemu_plugin_outs(buf);
    g_free(out_path);
    if (tb_meta_pool) g_ptr_array_free(tb_meta_pool, TRUE);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *, int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) tok = g_strsplit(argv[i], "=", 2);
        if (g_strcmp0(tok[0], "out") == 0 && tok[1]) { g_free(out_path); out_path = g_strdup(tok[1]); }
        else if (g_strcmp0(tok[0], "limit") == 0 && tok[1]) limit_insns = g_ascii_strtoull(tok[1], nullptr, 0);
    }
    ns_off192::cbp2016_tage_sc_l.setup();
    g_mutex_init(&meta_lock);
    tb_meta_pool = g_ptr_array_new_with_free_func(free_tb_meta);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans, nullptr);
    qemu_plugin_register_atexit_cb(id, plugin_exit, nullptr);
    return 0;
}
