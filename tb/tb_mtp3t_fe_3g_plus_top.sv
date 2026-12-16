// =============================================================================
// Testbench   : tb_mtp3t_fe_3g_plus_top
// Description : End-to-End Top-Level Integration Testbench for Pure 32-bit RVI
//               MTP-3T-TC-3G+ Frontend (uFTB-512 + 3.5K S1 Mini-TAGE +
//               MainFTB-8K + 2-Entry ASB + TC-512 + 16-Lane RVI Predecode FB)
// Scenarios   :
//   [1] Train 2-block RVI loop (B0 <-> B1) with multi-slot mask
//   [2] Verify TRUE ZERO-BUBBLE S1->S0 direct drive & 6-slot GHR shift (3'b001)
//   [3] Verify steady-state ASB_ST_ARMED hits & TC-512 L1I cancel / PF grant
//   [4] Verify S3 checkpoint rollback restores exact ghr_pre & forces ASB fallback
//   [5] Verify 1-cycle FENCE.I flushes TC-512 cleanly
//   [6] Verify Pure-RVI Predecode Feedback: Missed-JAL redirect, ASB squash,
//       FTB auto-repair & SPE (SLT/Load/Call) semantic extraction
//   [7] Verify Mode C Shadow Prefetcher & TC-Hit-Rate Sliding-Window ITLB Gate
// Standard    : SystemVerilog-2012/2017
// =============================================================================

`timescale 1ns/1ps

module tb_mtp3t_fe_3g_plus_top;
  import mtp3t_rvi_pkg::*;

  localparam logic [RVI_WORD_PC_W-1:0] B0_PC_W = 62'h0000_0000_0010_0000;
  localparam logic [RVI_WORD_PC_W-1:0] B1_PC_W = 62'h0000_0000_0010_0020;
  localparam logic [RVI_WORD_PC_W-1:0] B2_PC_W = 62'h0000_0000_0020_0000;

  logic                                  clk;
  logic                                  rst_n;
  logic                                  fetch_en;
  logic                                  fe_stall;
  logic                                  fence_i;
  logic                                  smc_inv_valid;
  logic [RVI_WORD_PC_W-1:0]              smc_inv_pc_w;

  logic                                  be_redirect;
  logic [RVI_WORD_PC_W-1:0]              be_redir_pc_w;
  logic [MTAGE_GHR_T2_L-1:0]             be_redir_ghr;

  logic                                  s3_redirect;
  logic [RVI_WORD_PC_W-1:0]              s3_redir_pc_w;
  logic [MTAGE_GHR_T2_L-1:0]             s3_redir_ghr;

  logic                                  s3_sram_re;
  logic [ASB_IDX_W-1:0]                  s3_sram_raddr;
  logic                                  s3_sram_is_ahead;
  logic [ASB_PAYLOAD_W-1:0]              s3_sram_rdata;

  logic                                  s1_valid;
  logic [RVI_WORD_PC_W-1:0]              s1_pc_w;
  logic [RVI_WORD_PC_W-1:0]              s1_next_pc_w;
  logic [BLK_MAX_SLOTS-1:0]              s1_pred_dir;
  logic                                  s1_mtage_hit;
  mtage_meta_t                           s1_mtage_meta;
  fe_ckpt_t                              s1_ckpt;
  logic                                  s1_asb_hit;
  logic                                  s1_asb_fallback;
  logic [ASB_PAYLOAD_W-1:0]              s1_asb_payload;
  asb_state_e                            asb_state;

  logic                                  tc_resp_valid;
  logic                                  tc_hit;
  logic                                  tc_miss;
  logic                                  tc_bank_b_active;
  logic [BLK_INST_IDX_W-1:0]             tc_uop_cnt_m1;
  logic [15:0][31:0]                     tc_uops_a;
  logic [15:0][31:0]                     tc_uops_b;

  logic                                  csr_shadow_pf_en;
  logic                                  csr_force_itlb_pf;
  logic                                  pf_req_valid;
  logic [RVI_WORD_PC_W-1:0]              pf_req_pc_w;
  logic                                  pf_req_grant;
  logic                                  l1i_req_valid;
  logic                                  l1i_req_is_pf;
  logic [RVI_WORD_PC_W-1:0]              l1i_req_pc_w;
  logic                                  l1i_fetch_cancel;
  logic                                  shadow_pf_valid;
  logic [RVI_WORD_PC_W-1:0]              shadow_pf_pc_w;
  logic                                  shadow_pf_l2i;
  logic                                  shadow_pf_l1_itlb;
  logic                                  shadow_pf_stlb;
  logic                                  shadow_itlb_gate_en;

  logic                                  l1i_resp_valid;
  logic [RVI_WORD_PC_W-1:0]              l1i_resp_pc_w;
  logic [15:0][31:0]                     l1i_resp_insns;
  fe_ckpt_t                              l1i_resp_ckpt;
  logic [RVI_WORD_PC_W-1:0]              l1i_resp_pred_next_w;

  logic                                  predec_redirect;
  logic                                  predec_false_hit;
  logic                                  predec_missed_jal;
  logic                                  predec_bad_target;
  logic                                  spe_valid;
  logic [BLK_MAX_SLOTS-1:0][4:0]         spe_slot_rs1;
  logic [BLK_MAX_SLOTS-1:0][4:0]         spe_slot_rs2;
  logic [BLK_MAX_SLOTS-1:0]              spe_slot_rs2_zero;
  logic [31:0]                           spe_slt_rd_mask;
  logic [31:0]                           spe_load_rd_mask;
  logic                                  spe_call_valid;
  logic                                  spe_ret_valid;

  logic                                  ftb_upd_valid;
  logic [RVI_WORD_PC_W-1:0]              ftb_upd_pc_w;
  logic [BLK_MAX_SLOTS-1:0]              ftb_upd_slot_mask;
  logic [BLK_MAX_SLOTS-1:0]              ftb_upd_dom_mask;
  logic [RVI_WORD_PC_W-1:0]              ftb_upd_taken_tgt_w;
  logic [BLK_INST_IDX_W-1:0]             ftb_upd_len_m1;

  logic                                  mtage_upd_valid;
  logic [BLK_MAX_SLOTS-1:0]              mtage_upd_slot_mask;
  logic [BLK_MAX_SLOTS-1:0]              mtage_upd_actual_dir;
  logic                                  mtage_upd_misp;
  mtage_meta_t                           mtage_upd_meta;

  logic                                  tc_fill_start;
  logic                                  tc_fill_commit;
  logic [RVI_WORD_PC_W-1:0]              tc_fill_pc_w;
  logic [BLK_MAX_SLOTS-1:0]              tc_fill_br_dir;
  logic [BLK_MAX_SLOTS-1:0]              tc_fill_br_mask;
  logic [BLK_INST_IDX_W-1:0]             tc_fill_uop_cnt_m1;
  logic [15:0][31:0]                     tc_fill_uops_a;
  logic [15:0][31:0]                     tc_fill_uops_b;
  logic                                  tc_fill_squashed;

  logic [31:0]                           cnt_asb_armed_hit;
  logic [31:0]                           cnt_asb_fallback;
  logic [31:0]                           cnt_s2_redir;
  logic [31:0]                           cnt_tc_hit;
  logic [31:0]                           cnt_tc_miss;
  logic [31:0]                           cnt_s1_zero_bub;
  logic [31:0]                           cnt_bpu_bubble;
  logic [31:0]                           cnt_predec_redir;
  logic [31:0]                           cnt_shadow_emit;
  logic [31:0]                           cnt_shadow_itlb_emit;

  fe_ckpt_t                              saved_ckpt;
  int unsigned                           err_cnt = 0;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) s3_sram_rdata <= '0;
    else if (s3_sram_re) s3_sram_rdata <= {32'hCAFE_0000, 21'd0, s3_sram_raddr};
  end

  mtp3t_fe_3g_plus_top #(
    .RESET_PC_W            (B0_PC_W),
    .S1_FWD_ON_COLL        (1'b0),
    .SHADOW_TC_WIN_SIZE    (8),
    .SHADOW_TC_GATE_THRESH (7)
  ) dut (
    .clk                    (clk),
    .rst_n                  (rst_n),
    .fetch_en_i             (fetch_en),
    .fe_stall_i             (fe_stall),
    .fence_i_i              (fence_i),
    .smc_inv_valid_i        (smc_inv_valid),
    .smc_inv_pc_w_i         (smc_inv_pc_w),
    .be_redirect_i          (be_redirect),
    .be_redir_pc_w_i        (be_redir_pc_w),
    .be_redir_ghr_i         (be_redir_ghr),
    .s3_redirect_i          (s3_redirect),
    .s3_redir_pc_w_i        (s3_redir_pc_w),
    .s3_redir_ghr_i         (s3_redir_ghr),
    .s3_sram_re_o           (s3_sram_re),
    .s3_sram_raddr_o        (s3_sram_raddr),
    .s3_sram_is_ahead_o     (s3_sram_is_ahead),
    .s3_sram_rdata_i        (s3_sram_rdata),
    .s1_valid_o             (s1_valid),
    .s1_pc_w_o              (s1_pc_w),
    .s1_next_pc_w_o         (s1_next_pc_w),
    .s1_pred_dir_o          (s1_pred_dir),
    .s1_mtage_hit_o         (s1_mtage_hit),
    .s1_mtage_meta_o        (s1_mtage_meta),
    .s1_ckpt_o              (s1_ckpt),
    .s1_asb_hit_o           (s1_asb_hit),
    .s1_asb_fallback_o      (s1_asb_fallback),
    .s1_asb_payload_o       (s1_asb_payload),
    .asb_state_o            (asb_state),
    .tc_resp_valid_o        (tc_resp_valid),
    .tc_hit_o               (tc_hit),
    .tc_miss_o              (tc_miss),
    .tc_bank_b_active_o     (tc_bank_b_active),
    .tc_uop_cnt_m1_o        (tc_uop_cnt_m1),
    .tc_uops_a_o            (tc_uops_a),
    .tc_uops_b_o            (tc_uops_b),
    .tc_spe_valid_o         (),
    .tc_spe_slt_rd_mask_o   (),
    .tc_spe_load_rd_mask_o  (),
    .tc_spe_call_valid_o    (),
    .tc_spe_ret_valid_o     (),
    .csr_shadow_pf_en_i     (csr_shadow_pf_en),
    .csr_force_itlb_pf_i    (csr_force_itlb_pf),
    .pf_req_valid_i         (pf_req_valid),
    .pf_req_pc_w_i          (pf_req_pc_w),
    .pf_req_grant_o         (pf_req_grant),
    .l1i_req_valid_o        (l1i_req_valid),
    .l1i_req_is_pf_o        (l1i_req_is_pf),
    .l1i_req_pc_w_o         (l1i_req_pc_w),
    .l1i_fetch_cancel_o     (l1i_fetch_cancel),
    .shadow_pf_valid_o      (shadow_pf_valid),
    .shadow_pf_pc_w_o       (shadow_pf_pc_w),
    .shadow_pf_l2i_o        (shadow_pf_l2i),
    .shadow_pf_l1_itlb_o    (shadow_pf_l1_itlb),
    .shadow_pf_stlb_o       (shadow_pf_stlb),
    .shadow_itlb_gate_en_o  (shadow_itlb_gate_en),
    .l1i_resp_valid_i       (l1i_resp_valid),
    .l1i_resp_pc_w_i        (l1i_resp_pc_w),
    .l1i_resp_insns_i       (l1i_resp_insns),
    .l1i_resp_ckpt_i        (l1i_resp_ckpt),
    .l1i_resp_pred_next_w_i (l1i_resp_pred_next_w),
    .predec_redirect_o      (predec_redirect),
    .predec_false_hit_o     (predec_false_hit),
    .predec_missed_jal_o    (predec_missed_jal),
    .predec_bad_target_o    (predec_bad_target),
    .spe_valid_o            (spe_valid),
    .spe_slot_rs1_o         (spe_slot_rs1),
    .spe_slot_rs2_o         (spe_slot_rs2),
    .spe_slot_rs2_zero_o    (spe_slot_rs2_zero),
    .spe_slt_rd_mask_o      (spe_slt_rd_mask),
    .spe_load_rd_mask_o     (spe_load_rd_mask),
    .spe_call_valid_o       (spe_call_valid),
    .spe_ret_valid_o        (spe_ret_valid),
    .ftb_upd_valid_i        (ftb_upd_valid),
    .ftb_upd_pc_w_i         (ftb_upd_pc_w),
    .ftb_upd_slot_mask_i    (ftb_upd_slot_mask),
    .ftb_upd_dom_mask_i     (ftb_upd_dom_mask),
    .ftb_upd_taken_tgt_w_i  (ftb_upd_taken_tgt_w),
    .ftb_upd_len_m1_i       (ftb_upd_len_m1),
    .mtage_upd_valid_i      (mtage_upd_valid),
    .mtage_upd_slot_mask_i  (mtage_upd_slot_mask),
    .mtage_upd_actual_dir_i (mtage_upd_actual_dir),
    .mtage_upd_misp_i       (mtage_upd_misp),
    .mtage_upd_meta_i       (mtage_upd_meta),
    .tc_fill_start_i        (tc_fill_start),
    .tc_fill_commit_i       (tc_fill_commit),
    .tc_fill_pc_w_i         (tc_fill_pc_w),
    .tc_fill_br_dir_i       (tc_fill_br_dir),
    .tc_fill_br_mask_i      (tc_fill_br_mask),
    .tc_fill_uop_cnt_m1_i   (tc_fill_uop_cnt_m1),
    .tc_fill_uops_a_i       (tc_fill_uops_a),
    .tc_fill_uops_b_i       (tc_fill_uops_b),
    .tc_fill_spe_summary_i  (66'd0),
    .tc_fill_squashed_o     (tc_fill_squashed),
    .cnt_asb_armed_hit_o    (cnt_asb_armed_hit),
    .cnt_asb_fallback_o     (cnt_asb_fallback),
    .cnt_s2_redir_o         (cnt_s2_redir),
    .cnt_tc_hit_o           (cnt_tc_hit),
    .cnt_tc_miss_o          (cnt_tc_miss),
    .cnt_s1_zero_bub_o      (cnt_s1_zero_bub),
    .cnt_bpu_bubble_o       (cnt_bpu_bubble),
    .cnt_predec_redir_o     (cnt_predec_redir),
    .cnt_shadow_emit_o      (cnt_shadow_emit),
    .cnt_shadow_itlb_emit_o (cnt_shadow_itlb_emit)
  );

  initial clk = 1'b0;
  always #0.167 clk = ~clk;

  task automatic check(input bit cond, input string msg);
    if (!cond) begin
      $error("[FAIL] %0t : %s", $time, msg);
      err_cnt++;
    end else begin
      $display("[PASS] %0t : %s", $time, msg);
    end
  endtask

  task automatic tick();
    @(posedge clk);
    #0.02;
  endtask

  initial begin
    rst_n                = 1'b0;
    fetch_en             = 1'b0;
    fe_stall             = 1'b0;
    fence_i              = 1'b0;
    smc_inv_valid        = 1'b0;
    smc_inv_pc_w         = '0;
    be_redirect          = 1'b0;
    be_redir_pc_w        = '0;
    be_redir_ghr         = '0;
    s3_redirect          = 1'b0;
    s3_redir_pc_w        = '0;
    s3_redir_ghr         = '0;
    csr_shadow_pf_en     = 1'b1;
    csr_force_itlb_pf    = 1'b0;
    pf_req_valid         = 1'b0;
    pf_req_pc_w          = 62'h0000_0000_0080_0000;
    l1i_resp_valid       = 1'b0;
    l1i_resp_pc_w        = '0;
    l1i_resp_insns       = '0;
    l1i_resp_ckpt        = '0;
    l1i_resp_pred_next_w = '0;
    ftb_upd_valid        = 1'b0;
    ftb_upd_pc_w         = '0;
    ftb_upd_slot_mask    = '0;
    ftb_upd_dom_mask     = '0;
    ftb_upd_taken_tgt_w  = '0;
    ftb_upd_len_m1       = '0;
    mtage_upd_valid      = 1'b0;
    mtage_upd_slot_mask  = '0;
    mtage_upd_actual_dir = '0;
    mtage_upd_misp       = 1'b0;
    mtage_upd_meta       = '0;
    tc_fill_start        = 1'b0;
    tc_fill_commit       = 1'b0;
    tc_fill_pc_w         = '0;
    tc_fill_br_dir       = '0;
    tc_fill_br_mask      = '0;
    tc_fill_uop_cnt_m1   = '0;
    tc_fill_uops_a       = '0;
    tc_fill_uops_b       = '0;

    repeat (3) tick();
    rst_n = 1'b1;
    tick();

    // -------------------------------------------------------------------------
    // [1] Pre-train 2-block RVI loop (B0 -> B1 -> B0) in FTB & TC-512
    // -------------------------------------------------------------------------
    ftb_upd_valid       = 1'b1;
    ftb_upd_pc_w        = B0_PC_W;
    ftb_upd_slot_mask   = 6'b00_0111;
    ftb_upd_dom_mask    = 6'b00_0100;
    ftb_upd_taken_tgt_w = B1_PC_W;
    ftb_upd_len_m1      = 5'd11;
    tc_fill_start       = 1'b1;
    tick();
    tc_fill_start       = 1'b0;

    ftb_upd_pc_w        = B1_PC_W;
    ftb_upd_slot_mask   = 6'b00_0001;
    ftb_upd_dom_mask    = 6'b00_0001;
    ftb_upd_taken_tgt_w = B0_PC_W;
    tc_fill_commit      = 1'b1;
    tc_fill_pc_w        = B0_PC_W;
    tc_fill_br_dir      = 6'b00_0100;
    tc_fill_br_mask     = 6'b00_0111;
    tc_fill_uop_cnt_m1  = 5'd11;
    tc_fill_uops_a[0]   = 32'h0000_0013;
    tick();
    ftb_upd_valid       = 1'b0;

    tc_fill_pc_w        = B1_PC_W;
    tc_fill_br_dir      = 6'b00_0001;
    tc_fill_br_mask     = 6'b00_0001;
    tc_fill_uops_a[0]   = 32'h0000_0033;
    tick();
    tc_fill_commit      = 1'b0;

    // -------------------------------------------------------------------------
    // [2] Verify True Zero-Bubble S1->S0 Loop (B0 -> B1 -> B0) & 6-Slot GHR
    // -------------------------------------------------------------------------
    fetch_en = 1'b1;
    tick();
    check(s1_valid && (s1_pc_w == B0_PC_W),
          "T1: Cycle 1 launches B0 into S1");
    check(s1_ckpt.ghr_pre == 28'd0 && s1_ckpt.ghr_post[2:0] == 3'b001,
          "T1: Multi-slot GHR shift (mask=6'b000111, dir=6'b000100 -> 3'b001)");
    saved_ckpt = s1_ckpt;

    tick();
    check(s1_valid && (s1_pc_w == B1_PC_W),
          "T2: True zero-bubble S1->S0 launches B1 on consecutive cycle");
    check(s1_ckpt.ghr_pre[2:0] == 3'b001 && s1_ckpt.ghr_post[3:0] == 4'b0011,
          "T2: B1 receives exact B0 post-GHR (3'b001) and shifts to 4'b0011");

    tick();
    check(s1_valid && (s1_pc_w == B0_PC_W),
          "T2: True zero-bubble S1->S0 wraps back to B0 with zero bubble");
    check(cnt_s1_zero_bub >= 32'd2,
          "T2: Zero-bubble counter incrementing every steady-state cycle");

    repeat (4) tick();
    check(asb_state == ASB_ST_ARMED, "T3: Pipeline smoothly re-armed into ASB_ST_ARMED");
    check(cnt_asb_armed_hit >= 32'd2, "T3: Steady-state ASB armed hits accumulating");
    check(cnt_tc_hit >= 32'd2, "T3: TC-512 hitting continuously on 2-block RVI loop");
    check(cnt_s2_redir == 32'd0, "T3: Zero false S2 redirects when S1 uFTB+mTAGE matches MainFTB");

    // -------------------------------------------------------------------------
    // [4] Trigger S3 Checkpoint Rollback -> Exact GHR Restore + ASB Fallback
    // -------------------------------------------------------------------------
    s3_redirect   = 1'b1;
    s3_redir_pc_w = saved_ckpt.pc_w;
    s3_redir_ghr  = 28'h000_0055;
    tick();
    s3_redirect   = 1'b0;
    check(asb_state == ASB_ST_FALLBACK_BLK1, "T4: S3 override forces ASB_ST_FALLBACK_BLK1");

    tick();
    check(s1_valid && (s1_pc_w == B0_PC_W) && (s1_ckpt.ghr_pre == 28'h000_0055),
          "T4: S3 checkpoint rollback restores bit-exact ghr_pre into S1");

    // -------------------------------------------------------------------------
    // [5] Trigger 1-Cycle FENCE.I -> Invalidates TC-512
    // -------------------------------------------------------------------------
    fence_i = 1'b1;
    tick();
    fence_i = 1'b0;
    repeat (3) tick();
    check(cnt_tc_miss >= 32'd1, "T5: Post-FENCE.I fetches miss TC-512 cleanly");

    // -------------------------------------------------------------------------
    // [6] Pure-RVI Predecode Feedback Check: Missed JAL Call + SLT + Load
    //     Lane 0: LD  x10, 0(x11)      (opcode=0000011, rd=10)
    //     Lane 1: SLT x12, x10, x11    (opcode=0110011, funct3=010, rd=12)
    //     Lane 2: JAL x1, +32B (+8w)   (opcode=1101111, rd=1 [CALL], imm=+32B)
    //     BPU erroneously predicted fallthrough (B2_PC_W + 16) -> Missed JAL!
    // -------------------------------------------------------------------------
    for (int i = 0; i < 16; i++) l1i_resp_insns[i] = 32'h0000_0013; // NOP
    l1i_resp_insns[0]    = 32'h0005_b503; // ld  x10, 0(x11)
    l1i_resp_insns[1]    = 32'h00b5_2633; // slt x12, x10, x11
    l1i_resp_insns[2]    = 32'h0200_00ef; // jal x1, +32B (target = B2_PC_W + 2 + 8 = B2_PC_W + 10)
    l1i_resp_valid       = 1'b1;
    l1i_resp_pc_w        = B2_PC_W;
    l1i_resp_ckpt        = '0;
    l1i_resp_ckpt.pc_w   = B2_PC_W;
    l1i_resp_ckpt.ghr_pre= 28'h000_00AA;
    l1i_resp_pred_next_w = B2_PC_W + 62'd16; // Missed JAL!
    tick();
    l1i_resp_valid       = 1'b0;

    check(predec_redirect && predec_missed_jal,
          "T6: Pure-RVI predecode catches missed JAL and asserts predec_redirect");
    check(spe_valid && spe_load_rd_mask[10] && spe_slt_rd_mask[12] && spe_call_valid,
          "T6: Predecode extracts SPE semantic masks (LD->x10, SLT->x12, CALL)");

    tick(); // Cycle k+1: predec_redirect latches target into s0_pc_w_q & forces ASB fallback
    check(asb_state == ASB_ST_FALLBACK_BLK1,
          "T6: Predecode redirect forces ASB_ST_FALLBACK_BLK1");

    tick(); // Cycle k+2: S0 launches exact JAL target (B2_PC_W + 10) into S1
    check(s1_valid && (s1_pc_w == (B2_PC_W + 62'd10)) && (s1_ckpt.ghr_pre == 28'h000_00AA),
          "T6: Predecode redirect steers S0/S1 to exact JAL target with intact GHR");
    check(cnt_predec_redir == 32'd1,
          "T6: Predecode redirect telemetry counter incremented");

    // -------------------------------------------------------------------------
    // [7] Mode C Shadow Prefetcher & TC-Hit-Rate Adaptive ITLB Gate Check
    //     Post-FENCE.I fetches miss TC-512 -> sliding window (<7/8 hits) opens
    //     shadow_itlb_gate_en_o for cloud large-footprint workloads.
    // -------------------------------------------------------------------------
    be_redirect   = 1'b1;
    be_redir_pc_w = B0_PC_W;
    be_redir_ghr  = '0;
    tick();
    be_redirect   = 1'b0;
    repeat (10) tick();
    check(cnt_shadow_emit >= 32'd2,
          "T7: Mode C Shadow Walker autonomously emits prefetches along B0<->B1");
    check(shadow_itlb_gate_en && (cnt_shadow_itlb_emit >= 32'd1),
          "T7: Low TC-hit window opens L1 ITLB prefetch gate for cloud footprints");

    if (err_cnt == 0) begin
      $display("============================================================");
      $display("  ALL MTP-3T-TC-3G+ TOP-LEVEL INTEGRATION TESTS PASSED");
      $display("============================================================");
    end else begin
      $fatal(1, "TOP-LEVEL INTEGRATION FAILED with %0d errors", err_cnt);
    end
    $finish;
  end

endmodule : tb_mtp3t_fe_3g_plus_top
