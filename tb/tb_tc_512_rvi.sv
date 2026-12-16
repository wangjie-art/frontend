// =============================================================================
// Testbench   : tb_tc_512_rvi
// Description : Self-checking testbench for 512-Entry Pure 32-bit RVI Decoded
//               Trace Cache (64 KiB) with FENCE.I Flush & L1I Port Arbitration
// Scenarios   :
//   [1] Cold miss -> Demand L1I fetch wins over concurrent Shadow Prefetcher
//   [2] TFB commit (<=16 uops) -> TC hit suppresses L1I, frees port to PF, gates Bank B
//   [3] TFB commit (>16 uops, 24 uops) -> TC hit activates Bank A + Bank B
//   [4] Direction mismatch on masked branch slot -> clean TC miss
//   [5] 1-Cycle FENCE.I flush invalidates all ways & squashes stale in-flight TFB
// Standard    : SystemVerilog-2012/2017
// =============================================================================

`timescale 1ns/1ps

module tb_tc_512_rvi;
  import mtp3t_rvi_pkg::*;

  localparam int unsigned TC_BANK_UOPS = 16;
  localparam int unsigned TC_UOP_W     = 32;

  logic                                    clk;
  logic                                    rst_n;
  logic                                    fence_i;
  logic                                    smc_inv_valid;
  logic [RVI_WORD_PC_W-1:0]                smc_inv_pc_w;

  logic                                    req_valid;
  logic                                    req_stall;
  logic [RVI_WORD_PC_W-1:0]                req_pc_w;
  logic [BLK_MAX_SLOTS-1:0]                req_pred_dir;

  logic                                    tc_resp_valid;
  logic                                    tc_hit;
  logic                                    tc_miss;
  logic                                    tc_bank_b_active;
  logic [BLK_INST_IDX_W-1:0]               tc_uop_cnt_m1;
  logic [TC_BANK_UOPS-1:0][TC_UOP_W-1:0]   tc_uops_a;
  logic [TC_BANK_UOPS-1:0][TC_UOP_W-1:0]   tc_uops_b;

  logic                                    pf_req_valid;
  logic [RVI_WORD_PC_W-1:0]                pf_req_pc_w;
  logic                                    pf_req_grant;
  logic                                    l1i_req_valid;
  logic                                    l1i_req_is_pf;
  logic [RVI_WORD_PC_W-1:0]                l1i_req_pc_w;
  logic                                    l1i_fetch_cancel;

  logic                                    fill_start;
  logic                                    fill_commit;
  logic [RVI_WORD_PC_W-1:0]                fill_pc_w;
  logic [BLK_MAX_SLOTS-1:0]                fill_br_dir;
  logic [BLK_MAX_SLOTS-1:0]                fill_br_mask;
  logic [BLK_INST_IDX_W-1:0]               fill_uop_cnt_m1;
  logic [TC_BANK_UOPS-1:0][TC_UOP_W-1:0]   fill_uops_a;
  logic [TC_BANK_UOPS-1:0][TC_UOP_W-1:0]   fill_uops_b;
  logic                                    fill_squashed;

  logic [31:0]                             cnt_tc_hit;
  logic [31:0]                             cnt_tc_miss;
  logic [31:0]                             cnt_fence_i_flush;
  logic [31:0]                             cnt_tfb_commit;
  logic [31:0]                             cnt_tfb_squash;

  int unsigned err_cnt = 0;

  tc_512_rvi dut (
    .clk                 (clk),
    .rst_n               (rst_n),
    .fence_i_i           (fence_i),
    .smc_inv_valid_i     (smc_inv_valid),
    .smc_inv_pc_w_i      (smc_inv_pc_w),
    .req_valid_i         (req_valid),
    .req_stall_i         (req_stall),
    .req_pc_w_i          (req_pc_w),
    .req_pred_dir_i      (req_pred_dir),
    .tc_resp_valid_o     (tc_resp_valid),
    .tc_hit_o            (tc_hit),
    .tc_miss_o           (tc_miss),
    .tc_bank_b_active_o  (tc_bank_b_active),
    .tc_uop_cnt_m1_o     (tc_uop_cnt_m1),
    .tc_uops_a_o           (tc_uops_a),
    .tc_uops_b_o           (tc_uops_b),
    .tc_spe_valid_o        (),
    .tc_spe_slt_rd_mask_o  (),
    .tc_spe_load_rd_mask_o (),
    .tc_spe_call_valid_o   (),
    .tc_spe_ret_valid_o    (),
    .pf_req_valid_i      (pf_req_valid),
    .pf_req_pc_w_i       (pf_req_pc_w),
    .pf_req_grant_o      (pf_req_grant),
    .l1i_req_valid_o     (l1i_req_valid),
    .l1i_req_is_pf_o     (l1i_req_is_pf),
    .l1i_req_pc_w_o      (l1i_req_pc_w),
    .l1i_fetch_cancel_o  (l1i_fetch_cancel),
    .fill_start_i        (fill_start),
    .fill_commit_i       (fill_commit),
    .fill_pc_w_i         (fill_pc_w),
    .fill_br_dir_i       (fill_br_dir),
    .fill_br_mask_i      (fill_br_mask),
    .fill_uop_cnt_m1_i   (fill_uop_cnt_m1),
    .fill_uops_a_i       (fill_uops_a),
    .fill_uops_b_i       (fill_uops_b),
    .fill_spe_summary_i  (66'd0),
    .fill_squashed_o     (fill_squashed),
    .cnt_tc_hit_o        (cnt_tc_hit),
    .cnt_tc_miss_o       (cnt_tc_miss),
    .cnt_fence_i_flush_o (cnt_fence_i_flush),
    .cnt_tfb_commit_o    (cnt_tfb_commit),
    .cnt_tfb_squash_o    (cnt_tfb_squash)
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

  logic [RVI_WORD_PC_W-1:0] pc_short, pc_long;

  initial begin
    rst_n           = 1'b0;
    fence_i         = 1'b0;
    smc_inv_valid   = 1'b0;
    smc_inv_pc_w    = '0;
    req_valid       = 1'b0;
    req_stall       = 1'b0;
    req_pc_w        = '0;
    req_pred_dir    = '0;
    pf_req_valid    = 1'b0;
    pf_req_pc_w     = '0;
    fill_start      = 1'b0;
    fill_commit     = 1'b0;
    fill_pc_w       = '0;
    fill_br_dir     = '0;
    fill_br_mask    = '0;
    fill_uop_cnt_m1 = '0;
    fill_uops_a     = '0;
    fill_uops_b     = '0;

    repeat (3) tick();
    rst_n = 1'b1;
    tick();

    pc_short = 62'h0000_0000_0010_0100; // 4B aligned
    pc_long  = 62'h0000_0000_0010_0200;

    // -------------------------------------------------------------------------
    // [Test 1] Cold TC Miss: Demand Fetch wins L1I port over Shadow Prefetcher
    // -------------------------------------------------------------------------
    req_valid    = 1'b1;
    req_pc_w     = pc_short;
    req_pred_dir = 6'b000101;
    pf_req_valid = 1'b1;
    pf_req_pc_w  = 62'h0000_0000_0020_0000;
    tick(); // S0 -> S1 (Tag Compare)
    req_valid = 1'b0;
    check(l1i_req_valid && !l1i_req_is_pf && !pf_req_grant && (l1i_req_pc_w == pc_short),
          "T1: Cold TC miss gives L1I port to Demand Fetch over Shadow Prefetcher");
    tick(); // S1 -> S2 (Response)
    check(tc_resp_valid && tc_miss && !tc_hit, "T1: TC reports miss in S2");

    // -------------------------------------------------------------------------
    // [Test 2] Fill 12-uop trace -> TC Hit cancels L1I, grants PF, gates Bank B
    // -------------------------------------------------------------------------
    fill_start = 1'b1;
    tick();
    fill_start      = 1'b0;
    fill_commit     = 1'b1;
    fill_pc_w       = pc_short;
    fill_br_dir     = 6'b000101;
    fill_br_mask    = 6'b000111;
    fill_uop_cnt_m1 = 5'd11; // 12 uops (<= 16 -> Bank B power-gated!)
    for (int i = 0; i < 16; i++) begin
      fill_uops_a[i] = 32'h1111_0000 + i;
      fill_uops_b[i] = 32'h2222_0000 + i;
    end
    tick();
    fill_commit = 1'b0;

    // Lookup pc_short with concurrent Shadow Prefetcher request
    req_valid    = 1'b1;
    req_pc_w     = pc_short;
    req_pred_dir = 6'b111101; // Upper 3 unmasked bits differ -> still must hit!
    pf_req_valid = 1'b1;
    tick(); // S1
    req_valid = 1'b0;
    check(l1i_fetch_cancel && pf_req_grant && l1i_req_valid && l1i_req_is_pf,
          "T2: TC hit cancels L1I demand & frees single-bank L1I port to Shadow Prefetcher");
    tick(); // S2
    check(tc_hit && !tc_bank_b_active && (tc_uop_cnt_m1 == 5'd11),
          "T2: 12-uop TC hit gates Bank B (low power)");
    check(tc_uops_a[0] == 32'h1111_0000 && tc_uops_b[0] == 32'h0,
          "T2: Bank A returns exact RVI uop payload while Bank B stays 0");

    // -------------------------------------------------------------------------
    // [Test 3] Fill 24-uop trace -> TC Hit wakes Bank A + Bank B
    // -------------------------------------------------------------------------
    fill_start = 1'b1;
    tick();
    fill_start      = 1'b0;
    fill_commit     = 1'b1;
    fill_pc_w       = pc_long;
    fill_br_dir     = 6'b010101;
    fill_br_mask    = 6'b111111;
    fill_uop_cnt_m1 = 5'd23; // 24 uops (> 16 -> Bank B active)
    tick();
    fill_commit = 1'b0;

    req_valid    = 1'b1;
    req_pc_w     = pc_long;
    req_pred_dir = 6'b010101;
    tick();
    req_valid = 1'b0;
    tick();
    check(tc_hit && tc_bank_b_active && (tc_uop_cnt_m1 == 5'd23),
          "T3: 24-uop TC hit activates both Bank A and Bank B");
    check(tc_uops_b[7] == 32'h2222_0007, "T3: Bank B returns exact upper RVI uops");

    // -------------------------------------------------------------------------
    // [Test 4] Direction mismatch on masked branch slot -> TC Miss
    // -------------------------------------------------------------------------
    req_valid    = 1'b1;
    req_pc_w     = pc_long;
    req_pred_dir = 6'b010100; // Slot 0 diverges
    tick();
    req_valid = 1'b0;
    tick();
    check(tc_miss && !tc_hit, "T4: Masked branch direction divergence forces clean TC miss");

    // -------------------------------------------------------------------------
    // [Test 5] 1-Cycle FENCE.I Flush & Stale TFB Epoch Squash
    // -------------------------------------------------------------------------
    // Start a TFB assembly BEFORE FENCE.I
    fill_start = 1'b1;
    tick();
    fill_start = 1'b0;

    // Issue 1-cycle FENCE.I
    fence_i = 1'b1;
    tick();
    fence_i = 1'b0;

    // Attempt to commit the pre-FENCE.I TFB trace -> must be squashed by epoch!
    fill_commit = 1'b1;
    fill_pc_w   = pc_short;
    #0.02;
    check(fill_squashed, "T5: Pre-FENCE.I TFB commit squashed by flush_epoch mismatch");
    tick();
    fill_commit = 1'b0;

    // Lookup pc_short -> must miss after 1-cycle FENCE.I flush
    req_valid    = 1'b1;
    req_pc_w     = pc_short;
    req_pred_dir = 6'b000101;
    tick();
    req_valid = 1'b0;
    tick();
    check(tc_miss && !tc_hit, "T5: 1-cycle FENCE.I invalidated all 512 TC entries cleanly");
    check(cnt_fence_i_flush == 32'd1 && cnt_tfb_squash == 32'd1,
          "T5: Coherency telemetry exact (1 FENCE.I flush, 1 TFB squash)");

    if (err_cnt == 0) begin
      $display("============================================================");
      $display("  ALL TC-512 PURE RVI TESTS PASSED (0 errors)");
      $display("============================================================");
    end else begin
      $fatal(1, "TC-512 FAILED with %0d errors", err_cnt);
    end
    $finish;
  end

endmodule : tb_tc_512_rvi
