// =============================================================================
// Testbench   : tb_asb_ahead_ctrl
// Description : Self-checking testbench for Ahead-Shadow Buffer (ASB) Controller
//               in MTP-3T-TC-3G+ (Pure 32-bit RVI, Strict 1R1W SRAM 2-Blk Fallback)
// Scenarios   :
//   [1] Post-reset strict 2-block fallback (BLK1 -> BLK2 -> ARMED)
//   [2] Steady-state ASB_ST_ARMED: 1-cycle ahead-read + exact payload hit
//   [3] S2 redirect squash -> immediate 1R1W claim + strict 2-block fallback
//   [4] Redirect priority arbitration (BE > S3 > S2 simultaneous assertion)
//   [5] Frontend stall freeze (preserves armed state & telemetry counters)
// Standard    : SystemVerilog-2012/2017
// =============================================================================

`timescale 1ns/1ps

module tb_asb_ahead_ctrl;
  import mtp3t_rvi_pkg::*;

  logic                       clk;
  logic                       rst_n;

  logic                       fe_stall;
  logic                       be_redirect;
  logic [RVI_WORD_PC_W-1:0]   be_redir_pc_w;
  logic [ASB_GHR_TAG_W-1:0]   be_redir_ghr;

  logic                       s3_redirect;
  logic [RVI_WORD_PC_W-1:0]   s3_redir_pc_w;
  logic [ASB_GHR_TAG_W-1:0]   s3_redir_ghr;

  logic                       s2_redirect;
  logic [RVI_WORD_PC_W-1:0]   s2_redir_pc_w;
  logic [ASB_GHR_TAG_W-1:0]   s2_redir_ghr;

  logic                       s0_valid;
  logic [RVI_WORD_PC_W-1:0]   s0_pc_w;
  logic [ASB_GHR_TAG_W-1:0]   s0_ghr_tag;

  logic                       s1_valid;
  logic [RVI_WORD_PC_W-1:0]   s1_pc_w;
  logic [ASB_GHR_TAG_W-1:0]   s1_ghr_tag;
  logic [RVI_WORD_PC_W-1:0]   s1_next_pc_w;
  logic [ASB_GHR_TAG_W-1:0]   s1_next_ghr_tag;
  logic                       s1_mtage_hit;

  logic                       s3_sram_re;
  logic [ASB_IDX_W-1:0]       s3_sram_raddr;
  logic                       s3_sram_is_ahead;
  logic [ASB_PAYLOAD_W-1:0]   s3_sram_rdata;

  logic                       s1_asb_hit;
  logic                       s1_asb_fallback;
  logic [ASB_PAYLOAD_W-1:0]   s1_asb_payload;
  asb_state_e                 asb_state;
  fe_redir_src_e              active_redir;

  logic [31:0]                cnt_total_blk;
  logic [31:0]                cnt_asb_armed_hit;
  logic [31:0]                cnt_asb_fallback;
  logic [31:0]                cnt_s2_redir;
  logic [31:0]                cnt_ahead_s3_redir;
  logic [31:0]                cnt_fallback_s3_redir;
  logic [31:0]                cnt_be_redir;

  int unsigned err_cnt = 0;

  // Deterministic 1-cycle synchronous S3 SRAM model: rdata = {32'hA5A5_0000, 21'b0, raddr}
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      s3_sram_rdata <= '0;
    end else if (s3_sram_re) begin
      s3_sram_rdata <= {32'hA5A5_0000, 21'd0, s3_sram_raddr};
    end
  end

  asb_ahead_ctrl dut (
    .clk                     (clk),
    .rst_n                   (rst_n),
    .fe_stall_i              (fe_stall),
    .be_redirect_i           (be_redirect),
    .be_redir_pc_w_i         (be_redir_pc_w),
    .be_redir_ghr_i          (be_redir_ghr),
    .s3_redirect_i           (s3_redirect),
    .s3_redir_pc_w_i         (s3_redir_pc_w),
    .s3_redir_ghr_i          (s3_redir_ghr),
    .s2_redirect_i           (s2_redirect),
    .s2_redir_pc_w_i         (s2_redir_pc_w),
    .s2_redir_ghr_i          (s2_redir_ghr),
    .s0_valid_i              (s0_valid),
    .s0_pc_w_i               (s0_pc_w),
    .s0_ghr_tag_i            (s0_ghr_tag),
    .s1_valid_i              (s1_valid),
    .s1_pc_w_i               (s1_pc_w),
    .s1_ghr_tag_i            (s1_ghr_tag),
    .s1_next_pc_w_i          (s1_next_pc_w),
    .s1_next_ghr_tag_i       (s1_next_ghr_tag),
    .s1_mtage_hit_i          (s1_mtage_hit),
    .s3_sram_re_o            (s3_sram_re),
    .s3_sram_raddr_o         (s3_sram_raddr),
    .s3_sram_is_ahead_o      (s3_sram_is_ahead),
    .s3_sram_rdata_i         (s3_sram_rdata),
    .s1_asb_hit_o            (s1_asb_hit),
    .s1_asb_fallback_o       (s1_asb_fallback),
    .s1_asb_payload_o        (s1_asb_payload),
    .asb_state_o             (asb_state),
    .active_redir_o          (active_redir),
    .cnt_total_blk_o         (cnt_total_blk),
    .cnt_asb_armed_hit_o     (cnt_asb_armed_hit),
    .cnt_asb_fallback_o      (cnt_asb_fallback),
    .cnt_s2_redir_o          (cnt_s2_redir),
    .cnt_ahead_s3_redir_o    (cnt_ahead_s3_redir),
    .cnt_fallback_s3_redir_o (cnt_fallback_s3_redir),
    .cnt_be_redir_o          (cnt_be_redir)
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

  logic [ASB_IDX_W-1:0] exp_idx;

  initial begin
    rst_n           = 1'b0;
    fe_stall        = 1'b0;
    be_redirect     = 1'b0;
    be_redir_pc_w   = '0;
    be_redir_ghr    = '0;
    s3_redirect     = 1'b0;
    s3_redir_pc_w   = '0;
    s3_redir_ghr    = '0;
    s2_redirect     = 1'b0;
    s2_redir_pc_w   = '0;
    s2_redir_ghr    = '0;
    s0_valid        = 1'b0;
    s0_pc_w         = '0;
    s0_ghr_tag      = '0;
    s1_valid        = 1'b0;
    s1_pc_w         = '0;
    s1_ghr_tag      = '0;
    s1_next_pc_w    = '0;
    s1_next_ghr_tag = '0;
    s1_mtage_hit    = 1'b1;

    repeat (3) tick();
    rst_n = 1'b1;
    #0.02;

    // -------------------------------------------------------------------------
    // [Test 1] Cold Start: Strict 2-Block Fallback (BLK1 -> BLK2 -> ARMED)
    // -------------------------------------------------------------------------
    check(asb_state == ASB_ST_FALLBACK_BLK1, "T1: Reset starts in ASB_ST_FALLBACK_BLK1");

    // Block 1 (B0 in S1, B1 in S0): fallback 1
    s1_valid        = 1'b1;
    s1_pc_w         = 62'h1000;
    s1_ghr_tag      = 16'h0001;
    s1_next_pc_w    = 62'h1010;
    s1_next_ghr_tag = 16'h0002;
    s0_valid        = 1'b1;
    s0_pc_w         = 62'h1010;
    s0_ghr_tag      = 16'h0002;
    #0.02;
    check(s1_asb_fallback && !s1_asb_hit && !s3_sram_is_ahead,
          "T1: BLK1 forces 2c fallback and direct S0 SRAM read");
    tick();

    // Block 2 (B1 in S1, B2 in S0): fallback 2, launches ahead-read for B2!
    check(asb_state == ASB_ST_FALLBACK_BLK2, "T1: Advances to ASB_ST_FALLBACK_BLK2");
    s1_pc_w         = 62'h1010;
    s1_ghr_tag      = 16'h0002;
    s1_next_pc_w    = 62'h1020;
    s1_next_ghr_tag = 16'h0003;
    s0_pc_w         = 62'h1020;
    s0_ghr_tag      = 16'h0003;
    #0.02;
    check(s1_asb_fallback && s3_sram_is_ahead,
          "T1: BLK2 is 2c fallback while launching ahead-read for B2");
    exp_idx = s3_sram_raddr;
    tick();

    // -------------------------------------------------------------------------
    // [Test 2] Steady-State ARMED: B2 hits ASB with exact prefetched payload!
    // -------------------------------------------------------------------------
    check(asb_state == ASB_ST_ARMED, "T2: Re-armed into ASB_ST_ARMED");
    s1_pc_w         = 62'h1020;
    s1_ghr_tag      = 16'h0003;
    s1_next_pc_w    = 62'h1030;
    s1_next_ghr_tag = 16'h0004;
    s0_pc_w         = 62'h1030;
    s0_ghr_tag      = 16'h0004;
    #0.02;
    check(s1_asb_hit && !s1_asb_fallback, "T2: B2 hits ASB in steady-state (1c S3 path)");
    check(s1_asb_payload === {32'hA5A5_0000, 21'd0, exp_idx},
          "T2: B2 receives exact prefetched S3 SRAM payload");
    tick();

    // -------------------------------------------------------------------------
    // [Test 3] S2 Redirect Conflict -> Immediate Squash + 2-Block Fallback
    // -------------------------------------------------------------------------
    s2_redirect   = 1'b1;
    s2_redir_pc_w = 62'h2000;
    s2_redir_ghr  = 16'h00AA;
    #0.02;
    check(active_redir == REDIR_S2 && !s1_asb_hit && !s3_sram_is_ahead,
          "T3: S2 redirect squashes ASB hit and claims 1R1W port directly");
    tick();
    s2_redirect   = 1'b0;
    check(asb_state == ASB_ST_FALLBACK_BLK1, "T3: Post-S2 redirect enters ASB_ST_FALLBACK_BLK1");

    // -------------------------------------------------------------------------
    // [Test 4] Redirect Priority: BE > S3 > S2 simultaneous assertion
    // -------------------------------------------------------------------------
    be_redirect   = 1'b1;
    be_redir_pc_w = 62'h3000;
    be_redir_ghr  = 16'h00BB;
    s3_redirect   = 1'b1;
    s3_redir_pc_w = 62'h4000;
    s2_redirect   = 1'b1;
    s2_redir_pc_w = 62'h5000;
    #0.02;
    check(active_redir == REDIR_BE, "T4: Backend redirect strictly overrides S3 and S2");
    tick();
    be_redirect = 1'b0;
    s3_redirect = 1'b0;
    s2_redirect = 1'b0;

    // -------------------------------------------------------------------------
    // [Test 5] Frontend Stall Freeze
    // -------------------------------------------------------------------------
    fe_stall = 1'b1;
    tick();
    check(asb_state == ASB_ST_FALLBACK_BLK1, "T5: fe_stall_i holds FSM state cleanly");
    fe_stall = 1'b0;

    // -------------------------------------------------------------------------
    // [Test 6] Telemetry Counter Exactness Check
    // -------------------------------------------------------------------------
    check(cnt_total_blk == 32'd3, "T6: Total non-redirect blocks == 3");
    check(cnt_asb_armed_hit == 32'd1 && cnt_asb_fallback == 32'd2,
          "T6: Telemetry exact (1 armed hit, 2 fallbacks)");
    check(cnt_s2_redir == 32'd1 && cnt_be_redir == 32'd1,
          "T6: Redirect counters exact (1 S2, 1 BE)");

    if (err_cnt == 0) begin
      $display("============================================================");
      $display("  ALL ASB AHEAD-CTRL TESTS PASSED (0 errors)");
      $display("============================================================");
    end else begin
      $fatal(1, "ASB AHEAD-CTRL FAILED with %0d errors", err_cnt);
    end
    $finish;
  end

endmodule : tb_asb_ahead_ctrl
