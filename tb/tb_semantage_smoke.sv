// =============================================================================
// Testbench   : tb_semantage_smoke
// Description : Self-checking SystemVerilog smoke & golden-vector testbench
//               for SEMANTAGE-64 (30-bank) and SEMANTAGE-192 (40-bank).
//               Verifies:
//                 1. Exact bit-level PPU/CRCU/IFFU encoding vs. C++ Golden Model
//                 2. RET -> a0 (x10) provenance taint injection & SLT propagation
//                 3. 3-cycle high-frequency pipeline latency (S0 -> S1 -> S2)
//                 4. 1-cycle speculative checkpoint allocation & flush recovery
//                 5. Dual-profile elaboration (CFG_SEMANTAGE_64 & CFG_SEMANTAGE_192)
// =============================================================================

`timescale 1ns/1ps

module tb_semantage_smoke;
  import semantage_pkg::*;

  logic clk;
  logic rst_n;

  initial clk = 1'b0;
  always #1.0 clk = ~clk; // 500 MHz sim clock

  // ---------------------------------------------------------------------------
  // DUT 0: SEMANTAGE-192 (40-bank folded into 10 physical SRAMs, IFFU enabled)
  // ---------------------------------------------------------------------------
  decode_info_t dec_192;
  pred_req_t    req_192;
  pred_resp_t   resp_192;
  update_req_t  upd_192;
  logic [63:0]  ftq_sem_192, ftq_ras_192, ftq_gh_192;
  logic [55:0]  ftq_flow_192;
  logic [26:0]  ftq_ph_192;

  semantage_top #(
    .CFG (CFG_SEMANTAGE_192)
  ) u_dut_192 (
    .clk                 (clk),
    .rst_n               (rst_n),
    .dec_i               (dec_192),
    .pred_req_i          (req_192),
    .pred_resp_o         (resp_192),
    .ftq_semantic_feat_o (ftq_sem_192),
    .ftq_ras_hist_o      (ftq_ras_192),
    .ftq_flow_hist_o     (ftq_flow_192),
    .ftq_ghist_low_o     (ftq_gh_192),
    .ftq_phist_o         (ftq_ph_192),
    .upd_i               (upd_192)
  );

  // ---------------------------------------------------------------------------
  // DUT 1: SEMANTAGE-64 (30-bank folded into 15 physical SRAMs, IFFU disabled)
  // ---------------------------------------------------------------------------
  pred_resp_t   resp_64;
  logic [63:0]  ftq_sem_64, ftq_ras_64, ftq_gh_64;
  logic [55:0]  ftq_flow_64;
  logic [26:0]  ftq_ph_64;

  semantage_top #(
    .CFG (CFG_SEMANTAGE_64)
  ) u_dut_64 (
    .clk                 (clk),
    .rst_n               (rst_n),
    .dec_i               (dec_192),
    .pred_req_i          (req_192),
    .pred_resp_o         (resp_64),
    .ftq_semantic_feat_o (ftq_sem_64),
    .ftq_ras_hist_o      (ftq_ras_64),
    .ftq_flow_hist_o     (ftq_flow_64),
    .ftq_ghist_low_o     (ftq_gh_64),
    .ftq_phist_o         (ftq_ph_64),
    .upd_i               (upd_192)
  );

  // ---------------------------------------------------------------------------
  // C++ Verified Bit-Level Golden Constants (from rv192_m_hybrid.h)
  // ---------------------------------------------------------------------------
  localparam logic [63:0] GOLD_SEM_FEAT = 64'h0000_3C0C_C13E_1CA2;
  localparam logic [63:0] GOLD_RAS_HIST = 64'h0000_0150_0000_0000;
  localparam logic [55:0] GOLD_FLOW_192 = 56'h00_0001_3000_0000;

  int err_cnt = 0;

  task automatic clear_inputs();
    dec_192 = '0;
    req_192 = '0;
    upd_192 = '0;
  endtask

  initial begin
    clear_inputs();
    rst_n = 1'b0;
    repeat (4) @(posedge clk);
    rst_n = 1'b1;
    @(posedge clk);

    // -------------------------------------------------------------------------
    // Test 1: Exact Decode-Time SPE Sequence (CALL -> LOAD -> RET->a0 -> SLT -> IND)
    // -------------------------------------------------------------------------
    // Cycle 1: CALL at pc=0x10040, ret_pc=0x10044
    dec_192.valid   = 1'b1;
    dec_192.pc      = 64'h0000_0000_0001_0040;
    dec_192.is_call = 1'b1;
    dec_192.ret_pc  = 64'h0000_0000_0001_0044;
    @(posedge clk); clear_inputs();

    // Cycle 2: LOAD x11 (a1) at pc=0x20080 from x2 (sp)
    dec_192.valid     = 1'b1;
    dec_192.pc        = 64'h0000_0000_0002_0080;
    dec_192.rd        = 5'd11;
    dec_192.rs1       = 5'd2;
    dec_192.is_load   = 1'b1;
    dec_192.prod_kind = 2'd3;
    @(posedge clk); clear_inputs();

    // Cycle 3: RET at pc=0x20088 (injects RET->a0 taint into x10)
    dec_192.valid  = 1'b1;
    dec_192.pc     = 64'h0000_0000_0002_0088;
    dec_192.is_ret = 1'b1;
    @(posedge clk); clear_inputs();

    // Cycle 4: SLT x12 = (x10 < x11) at pc=0x10044
    dec_192.valid     = 1'b1;
    dec_192.pc        = 64'h0000_0000_0001_0044;
    dec_192.rd        = 5'd12;
    dec_192.rs1       = 5'd10;
    dec_192.rs2       = 5'd11;
    dec_192.prod_kind = 2'd2;
    dec_192.is_cmp_op = 1'b1;
    @(posedge clk); clear_inputs();

    // Cycle 5: Indirect branch target 0x30124
    dec_192.valid      = 1'b1;
    dec_192.is_ind_br  = 1'b1;
    dec_192.ind_tgt_pc = 64'h0000_0000_0003_0124;
    @(posedge clk); clear_inputs();

    // Cycle 6 (S0): Issue prediction for beq x12, x0 at pc=0x10048
    req_192.valid       = 1'b1;
    req_192.pc          = 64'h0000_0000_0001_0048;
    req_192.rs1         = 5'd12;
    req_192.rs2         = 5'd0;
    req_192.rs2_is_zero = 1'b1;
    req_192.req_id      = 8'hA5;
    #1;

    // Verify S0 exact bit-level golden vectors
    if (ftq_sem_192 !== GOLD_SEM_FEAT) begin
      $error("[FAIL] SEMANTAGE-192 semantic_feat mismatch: got %h exp %h", ftq_sem_192, GOLD_SEM_FEAT);
      err_cnt++;
    end
    if (ftq_ras_192 !== GOLD_RAS_HIST) begin
      $error("[FAIL] SEMANTAGE-192 ras_hist mismatch: got %h exp %h", ftq_ras_192, GOLD_RAS_HIST);
      err_cnt++;
    end
    if (ftq_flow_192 !== GOLD_FLOW_192) begin
      $error("[FAIL] SEMANTAGE-192 flow_hist mismatch: got %h exp %h", ftq_flow_192, GOLD_FLOW_192);
      err_cnt++;
    end
    if (ftq_flow_64 !== 56'd0) begin
      $error("[FAIL] SEMANTAGE-64 IFFU should be disabled (0): got %h", ftq_flow_64);
      err_cnt++;
    end

    // -------------------------------------------------------------------------
    // Test 2: Verify 3-Cycle Pipeline Latency (S0 -> S1 -> S2)
    // -------------------------------------------------------------------------
    @(posedge clk); clear_inputs(); // End of S0 -> now in S1
    @(posedge clk);                 // End of S1 -> now in S2
    #1;
    if (!resp_192.valid || (resp_192.req_id !== 8'hA5)) begin
      $error("[FAIL] SEMANTAGE-192 S2 response latency/ID mismatch: valid=%b id=%h",
             resp_192.valid, resp_192.req_id);
      err_cnt++;
    end
    if (!resp_64.valid || (resp_64.req_id !== 8'hA5)) begin
      $error("[FAIL] SEMANTAGE-64 S2 response latency/ID mismatch: valid=%b id=%h",
             resp_64.valid, resp_64.req_id);
      err_cnt++;
    end

    // -------------------------------------------------------------------------
    // Test 3: Verify 1-Cycle Speculative Checkpoint Recovery on Mispredict
    // -------------------------------------------------------------------------
    // Corrupt x12 speculatively after branch
    dec_192.valid = 1'b1;
    dec_192.pc    = 64'h0000_0000_0009_9990;
    dec_192.rd    = 5'd12;
    dec_192.rs1   = 5'd0;
    @(posedge clk); clear_inputs();

    // Trigger mispredict recovery to checkpoint allocated at req_id 0xA5
    upd_192.valid         = 1'b1;
    upd_192.mispredict    = 1'b1;
    upd_192.ckpt_id       = resp_192.ckpt_id;
    upd_192.pc            = 64'h0000_0000_0001_0048;
    upd_192.taken         = 1'b1;
    upd_192.pred_dir      = resp_192.pred_dir;
    upd_192.tage_pred     = resp_192.tage_pred;
    upd_192.provider_bank = resp_192.provider_bank;
    upd_192.semantic_feat = GOLD_SEM_FEAT;
    upd_192.ras_hist      = GOLD_RAS_HIST;
    upd_192.flow_hist     = GOLD_FLOW_192;
    @(posedge clk); clear_inputs();

    // Re-query x12: must match pre-speculation GOLD_SEM_FEAT
    req_192.valid       = 1'b1;
    req_192.pc          = 64'h0000_0000_0001_0048;
    req_192.rs1         = 5'd12;
    req_192.rs2         = 5'd0;
    req_192.rs2_is_zero = 1'b1;
    #1;
    if (ftq_sem_192 !== GOLD_SEM_FEAT) begin
      $error("[FAIL] Checkpoint recovery failed: got %h exp %h", ftq_sem_192, GOLD_SEM_FEAT);
      err_cnt++;
    end

    if (err_cnt == 0) begin
      $display("============================================================");
      $display(" [PASS] SEMANTAGE-64 & SEMANTAGE-192 RTL Smoke Test PASSED! ");
      $display("============================================================");
    end else begin
      $fatal(1, "[FAIL] %0d errors detected.", err_cnt);
    end
    $finish;
  end

endmodule : tb_semantage_smoke
