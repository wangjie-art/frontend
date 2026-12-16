// =============================================================================
// Testbench   : tb_s1_minitage
// Description : Self-checking testbench for 3.500 KiB Single-Cycle S1 Mini-TAGE
//               (Pure 32-bit RVI Granularity, 6-Slot / 32I Macro-Block)
// Scenarios   :
//   [1] Bit-level storage audit (exact 28,672 bits = 3.500 KiB) & cold Base fallback
//   [2] Base mispredict -> T1 allocation -> single-cycle T1 hit overriding uFTB
//   [3] T1 mispredict -> T2 (L=28b) promotion -> T2 > T1 > Base priority check
//   [4] Same-cycle R/W collision forwarding (zero-stall 1R1W SRAM bypass)
//   [5] Frontend stall (s0_stall_i) output hold verification
// Standard    : SystemVerilog-2012/2017
// =============================================================================

`timescale 1ns/1ps

module tb_s1_minitage;
  import mtp3t_rvi_pkg::*;

  logic                       clk;
  logic                       rst_n;

  logic                       s0_valid;
  logic                       s0_stall;
  logic [RVI_WORD_PC_W-1:0]   s0_pc_w;
  logic [MTAGE_GHR_T2_L-1:0]  s0_ghr;

  logic [BLK_MAX_SLOTS-1:0]   s1_uftb_dir;
  logic                       s1_valid;
  logic [BLK_MAX_SLOTS-1:0]   s1_pred_dir;
  logic                       s1_mtage_hit;
  mtage_prov_e                s1_provider;
  mtage_meta_t                s1_meta;

  logic                       upd_valid;
  logic [BLK_MAX_SLOTS-1:0]   upd_slot_mask;
  logic [BLK_MAX_SLOTS-1:0]   upd_actual_dir;
  logic                       upd_misp;
  mtage_meta_t                upd_meta;

  int unsigned err_cnt = 0;

  s1_minitage dut (
    .clk              (clk),
    .rst_n            (rst_n),
    .s0_valid_i       (s0_valid),
    .s0_stall_i       (s0_stall),
    .s0_pc_w_i        (s0_pc_w),
    .s0_ghr_i         (s0_ghr),
    .s1_uftb_dir_i    (s1_uftb_dir),
    .s1_valid_o       (s1_valid),
    .s1_pred_dir_o    (s1_pred_dir),
    .s1_mtage_hit_o   (s1_mtage_hit),
    .s1_provider_o    (s1_provider),
    .s1_meta_o        (s1_meta),
    .upd_valid_i      (upd_valid),
    .upd_slot_mask_i  (upd_slot_mask),
    .upd_actual_dir_i (upd_actual_dir),
    .upd_misp_i       (upd_misp),
    .upd_meta_i       (upd_meta)
  );

  // 3.0 GHz clock (~333 ps period -> 0.334 ns)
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

  mtage_meta_t saved_meta;
  logic [RVI_WORD_PC_W-1:0]  test_pc_w;
  logic [MTAGE_GHR_T2_L-1:0] test_ghr_a;
  logic [MTAGE_GHR_T2_L-1:0] test_ghr_b;

  initial begin
    // Static storage audit
    check(MTAGE_TOTAL_BITS == 28672, "Exact storage audit: 2 x 512 x 28b = 28,672 bits (3.500 KiB)");
    check($bits(mtage_entry_t) == 28, "Packed mtage_entry_t width == 28 bits");
    check(RVI_WORD_PC_W == 62, "Pure 32-bit RVI word PC width == 62 bits (pc[63:2])");

    rst_n          = 1'b0;
    s0_valid       = 1'b0;
    s0_stall       = 1'b0;
    s0_pc_w        = '0;
    s0_ghr         = '0;
    s1_uftb_dir    = 6'b000000;
    upd_valid      = 1'b0;
    upd_slot_mask  = '0;
    upd_actual_dir = '0;
    upd_misp       = 1'b0;
    upd_meta       = '0;

    repeat (3) tick();
    rst_n = 1'b1;
    tick();

    // Pure RVI 4-byte aligned PCs: 0x0000_0000_0040_1200 >> 2 = 0x10_0480
    test_pc_w  = 62'h0000_0000_0010_0480;
    test_ghr_a = 28'h0A5_3C1F;
    test_ghr_b = 28'h0F1_2C1F; // Same low 10b GHR (0x01F? wait: 0x3C1F & 3FF = 0x01F; 0x2C1F & 3FF = 0x01F)

    // -------------------------------------------------------------------------
    // [Test 1] Cold lookup -> falls back to uFTB-512 base direction
    // -------------------------------------------------------------------------
    s0_valid    = 1'b1;
    s0_pc_w     = test_pc_w;
    s0_ghr      = test_ghr_a;
    s1_uftb_dir = 6'b101010;
    tick();

    check(s1_valid === 1'b1, "T1: s1_valid asserted after 1 cycle");
    check(s1_provider == MTAGE_PROV_BASE && !s1_mtage_hit, "T1: Cold lookup selects MTAGE_PROV_BASE");
    check(s1_pred_dir === 6'b101010, "T1: Output matches uFTB base direction (6'b101010)");
    saved_meta = s1_meta;

    // -------------------------------------------------------------------------
    // [Test 2] Base misprediction -> allocates T1; re-lookup hits T1
    // -------------------------------------------------------------------------
    s0_valid       = 1'b0;
    upd_valid      = 1'b1;
    upd_slot_mask  = 6'b111111;
    upd_actual_dir = 6'b010101; // Opposite of uFTB base
    upd_misp       = 1'b1;
    upd_meta       = saved_meta;
    tick();
    upd_valid      = 1'b0;

    // Re-lookup same PC + GHR_A with conflicting uFTB base
    s0_valid    = 1'b1;
    s0_pc_w     = test_pc_w;
    s0_ghr      = test_ghr_a;
    s1_uftb_dir = 6'b101010;
    tick();

    check(s1_provider == MTAGE_PROV_T1 && s1_mtage_hit, "T2: Re-lookup hits T1 (L=10b)");
    check(s1_pred_dir === 6'b010101, "T2: T1 overrides uFTB direction to 6'b010101");
    saved_meta = s1_meta;

    // -------------------------------------------------------------------------
    // [Test 3] T1 misprediction under GHR_B -> allocates T2 (L=28b); T2 > T1
    // -------------------------------------------------------------------------
    s0_valid = 1'b1;
    s0_pc_w  = test_pc_w;
    s0_ghr   = test_ghr_b; // Shares low 10b GHR with GHR_A -> hits T1, differs in upper 18b!
    tick();
    check(s1_provider == MTAGE_PROV_T1, "T3: GHR_B shares low 10b GHR -> aliases T1");
    saved_meta = s1_meta;

    // Train T1 mispredict -> allocates T2 for GHR_B with actual_dir = 6'b110011
    s0_valid       = 1'b0;
    upd_valid      = 1'b1;
    upd_slot_mask  = 6'b111111;
    upd_actual_dir = 6'b110011;
    upd_misp       = 1'b1;
    upd_meta       = saved_meta;
    tick();
    upd_valid      = 1'b0;

    // Re-lookup GHR_B -> must hit T2 and override both T1 and uFTB
    s0_valid    = 1'b1;
    s0_pc_w     = test_pc_w;
    s0_ghr      = test_ghr_b;
    s1_uftb_dir = 6'b000000;
    tick();
    check(s1_provider == MTAGE_PROV_T2 && s1_mtage_hit, "T3: GHR_B promoted to T2 (T2 > T1 priority)");
    check(s1_pred_dir === 6'b110011, "T3: T2 predicts exact 6-slot vector 6'b110011");
    saved_meta = s1_meta;

    // -------------------------------------------------------------------------
    // [Test 4] Same-cycle R/W collision bypass (FWD_ON_COLL)
    // -------------------------------------------------------------------------
    // Flip T2 slot 0 counter from 4 (weak T) to 3 (weak NT) in same cycle as read
    s0_valid       = 1'b1;
    s0_pc_w        = test_pc_w;
    s0_ghr         = test_ghr_b;
    upd_valid      = 1'b1;
    upd_slot_mask  = 6'b000001;
    upd_actual_dir = 6'b000000;
    upd_misp       = 1'b1;
    upd_meta       = saved_meta;
    tick();
    upd_valid      = 1'b0;
    check(s1_provider == MTAGE_PROV_T2 && s1_pred_dir === 6'b110010,
          "T4: Same-cycle R/W collision forwards updated slot-0 bit (6'b110010)");

    // -------------------------------------------------------------------------
    // [Test 5] Frontend stall holds S1 outputs
    // -------------------------------------------------------------------------
    s0_stall = 1'b1;
    s0_pc_w  = 62'h0000_0000_0099_9999;
    s0_ghr   = 28'h0;
    tick();
    check(s1_provider == MTAGE_PROV_T2 && s1_pred_dir === 6'b110010,
          "T5: s0_stall_i freezes S1 provider & prediction cleanly");
    s0_stall = 1'b0;

    if (err_cnt == 0) begin
      $display("============================================================");
      $display("  ALL S1 MINI-TAGE TESTS PASSED (0 errors)");
      $display("============================================================");
    end else begin
      $fatal(1, "S1 MINI-TAGE FAILED with %0d errors", err_cnt);
    end
    $finish;
  end

endmodule : tb_s1_minitage
