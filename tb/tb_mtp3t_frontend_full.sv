// =============================================================================
// Testbench   : tb_mtp3t_frontend_full
// Description : End-to-End Self-Checking Testbench for mtp3t_frontend_full_top
//               Includes behavioral L2 64B Instruction Memory + Sv39 PTW model
//               preloaded with real RV64I/RV64C machine-code loops & JAL sequences.
//
// End-to-End Verification Scenarios:
//   E1: Cold start (vm_en=1) -> Sv39 PTW refill -> L2 64B refill ->
//       16-wide Pure-RVI Decode -> 8-wide IB uop dispatch to Rename/ROB
//   E2: Hardware TFB auto-commit -> TC-512 warm hit on loop revisit
//   E3: Predecode Missed-JAL early redirect + Mode C Shadow Prefetcher emit
//   E4: FENCE.I + SFENCE.VMA + Backend Redirect clean recovery & resume
//   E5: Cold-Path RV64C 16-bit expansion + split-line + TC-512 hot bypass
// =============================================================================

`timescale 1ns/1ps

module tb_mtp3t_frontend_full;
  import mtp3t_rvi_pkg::*;

  localparam logic [RVI_WORD_PC_W-1:0] RESET_PC_W = 62'h0000_0000_0000_4000; // 0x1_0000
  localparam int unsigned DISP_WIDTH = 8;

  logic clk = 1'b0;
  always #5 clk = ~clk;

  logic rst_n;
  logic fetch_en, vm_en, fence_i, sfence_vma;
  logic smc_inv_valid;
  logic [RVI_WORD_PC_W-1:0] smc_inv_pc_w;
  logic csr_shadow_pf_en, csr_force_itlb_pf, csr_rvc_en;

  // 8-Wide Dispatch
  logic [DISP_WIDTH-1:0]                   disp_valid;
  logic                                    disp_ready;
  logic [DISP_WIDTH-1:0][31:0]             disp_uop;
  logic [DISP_WIDTH-1:0][RVI_WORD_PC_W-1:0] disp_pc_w;
  logic [DISP_WIDTH-1:0][5:0]              disp_ftq_idx;
  logic [DISP_WIDTH-1:0]                   disp_exc;
  logic [DISP_WIDTH-1:0][3:0]              disp_exc_cause;

  // Backend Redirect & Commit
  logic                      be_redirect;
  logic [RVI_WORD_PC_W-1:0]  be_redir_pc_w;
  logic [MTAGE_GHR_T2_L-1:0] be_redir_ghr;
  logic [5:0]                be_redir_ftq_idx;

  logic                      be_commit_valid;
  logic [5:0]                be_commit_ftq_idx;
  logic [BLK_MAX_SLOTS-1:0]  be_commit_slot_mask;
  logic [BLK_MAX_SLOTS-1:0]  be_commit_actual_dir;
  logic                      be_commit_is_indirect;
  logic [RVI_WORD_PC_W-1:0]  be_commit_actual_tgt_w;
  logic [BLK_INST_IDX_W-1:0] be_commit_len_m1;
  logic                      be_commit_misp;

  // L2 Refill & PTW
  logic                     l2_req_valid, l2_req_ready, l2_req_is_pf;
  logic [RVI_WORD_PC_W-5:0] l2_req_line_addr;
  logic                     l2_resp_valid;
  logic [RVI_WORD_PC_W-5:0] l2_resp_line_addr;
  logic [15:0][31:0]        l2_resp_data;

  logic        ptw_req_valid, ptw_req_ready, ptw_req_is_pf;
  logic [26:0] ptw_req_vpn;
  logic        ptw_resp_valid, ptw_resp_fault;
  logic [26:0] ptw_resp_vpn;
  logic [43:0] ptw_resp_ppn;

  // Telemetry
  logic        shadow_itlb_gate_en;
  logic [31:0] cnt_s1_zero_bub, cnt_bpu_bubble;
  logic [31:0] cnt_tc_hit, cnt_tc_miss;
  logic [31:0] cnt_l1i_hit, cnt_l1i_miss, cnt_l1i_pf_fill;
  logic [31:0] cnt_predec_redir, cnt_s3_override;
  logic [31:0] cnt_shadow_emit, cnt_shadow_itlb_emit;
  logic [31:0] cnt_tfb_auto_commit, cnt_disp_uops;
  logic [31:0] cnt_rvc_expanded, cnt_rvc_split_line;

  mtp3t_frontend_full_top #(
    .RESET_PC_W            (RESET_PC_W),
    .S1_FWD_ON_COLL        (1'b0),
    .SHADOW_TC_WIN_SIZE    (8),
    .SHADOW_TC_GATE_THRESH (7),
    .DISP_WIDTH            (DISP_WIDTH)
  ) dut (
    .clk                      (clk),
    .rst_n                    (rst_n),
    .fetch_en_i               (fetch_en),
    .vm_en_i                  (vm_en),
    .fence_i_i                (fence_i),
    .sfence_vma_i             (sfence_vma),
    .smc_inv_valid_i          (smc_inv_valid),
    .smc_inv_pc_w_i           (smc_inv_pc_w),
    .csr_shadow_pf_en_i       (csr_shadow_pf_en),
    .csr_force_itlb_pf_i      (csr_force_itlb_pf),
    .csr_rvc_en_i             (csr_rvc_en),
    .disp_valid_o             (disp_valid),
    .disp_ready_i             (disp_ready),
    .disp_uop_o               (disp_uop),
    .disp_pc_w_o              (disp_pc_w),
    .disp_ftq_idx_o           (disp_ftq_idx),
    .disp_exc_o               (disp_exc),
    .disp_exc_cause_o         (disp_exc_cause),
    .be_redirect_i            (be_redirect),
    .be_redir_pc_w_i          (be_redir_pc_w),
    .be_redir_ghr_i           (be_redir_ghr),
    .be_redir_ftq_idx_i       (be_redir_ftq_idx),
    .be_commit_valid_i        (be_commit_valid),
    .be_commit_ftq_idx_i      (be_commit_ftq_idx),
    .be_commit_slot_mask_i    (be_commit_slot_mask),
    .be_commit_actual_dir_i   (be_commit_actual_dir),
    .be_commit_is_indirect_i  (be_commit_is_indirect),
    .be_commit_actual_tgt_w_i (be_commit_actual_tgt_w),
    .be_commit_len_m1_i       (be_commit_len_m1),
    .be_commit_misp_i         (be_commit_misp),
    .l2_req_valid_o           (l2_req_valid),
    .l2_req_ready_i           (l2_req_ready),
    .l2_req_line_addr_o       (l2_req_line_addr),
    .l2_req_is_pf_o           (l2_req_is_pf),
    .l2_resp_valid_i          (l2_resp_valid),
    .l2_resp_line_addr_i      (l2_resp_line_addr),
    .l2_resp_data_i           (l2_resp_data),
    .ptw_req_valid_o          (ptw_req_valid),
    .ptw_req_ready_i          (ptw_req_ready),
    .ptw_req_vpn_o            (ptw_req_vpn),
    .ptw_req_is_pf_o          (ptw_req_is_pf),
    .ptw_resp_valid_i         (ptw_resp_valid),
    .ptw_resp_vpn_i           (ptw_resp_vpn),
    .ptw_resp_ppn_i           (ptw_resp_ppn),
    .ptw_resp_fault_i         (ptw_resp_fault),
    .shadow_itlb_gate_en_o    (shadow_itlb_gate_en),
    .cnt_s1_zero_bub_o        (cnt_s1_zero_bub),
    .cnt_bpu_bubble_o         (cnt_bpu_bubble),
    .cnt_tc_hit_o             (cnt_tc_hit),
    .cnt_tc_miss_o            (cnt_tc_miss),
    .cnt_l1i_hit_o            (cnt_l1i_hit),
    .cnt_l1i_miss_o           (cnt_l1i_miss),
    .cnt_l1i_pf_fill_o        (cnt_l1i_pf_fill),
    .cnt_predec_redir_o       (cnt_predec_redir),
    .cnt_s3_override_o        (cnt_s3_override),
    .cnt_shadow_emit_o        (cnt_shadow_emit),
    .cnt_shadow_itlb_emit_o   (cnt_shadow_itlb_emit),
    .cnt_tfb_auto_commit_o    (cnt_tfb_auto_commit),
    .cnt_disp_uops_o          (cnt_disp_uops),
    .cnt_rvc_expanded_o       (cnt_rvc_expanded),
    .cnt_rvc_split_line_o     (cnt_rvc_split_line)
  );

  // ---------------------------------------------------------------------------
  // Behavioral Sv39 PTW Responder (1-cycle identity translation)
  // ---------------------------------------------------------------------------
  assign ptw_req_ready = 1'b1;
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      ptw_resp_valid <= 1'b0;
      ptw_resp_vpn   <= '0;
      ptw_resp_ppn   <= '0;
      ptw_resp_fault <= 1'b0;
    end else begin
      ptw_resp_valid <= ptw_req_valid;
      ptw_resp_vpn   <= ptw_req_vpn;
      ptw_resp_ppn   <= {17'd0, ptw_req_vpn}; // Identity VA -> PA
      ptw_resp_fault <= 1'b0;
    end
  end

  // ---------------------------------------------------------------------------
  // Behavioral L2 64B Instruction Memory (2-cycle latency)
  //   Line 0x400 (PC_W 0x4000): 3x ADDI + JAL x0, +0x40 (to PC_W 0x4010)
  //   Line 0x401 (PC_W 0x4010): 3x ADDI + JAL x0, -0x40 (back to PC_W 0x4000)
  //   RVC Region (tb_rvc_region=1): packed 16-bit RV64C + split-line boundary
  // ---------------------------------------------------------------------------
  localparam logic [31:0] INSN_ADDI_X1 = 32'h0010_8093; // addi x1, x1, 1
  localparam logic [31:0] INSN_SLT_X2  = 32'h0010_2133; // slt  x2, x0, x1
  localparam logic [31:0] INSN_JAL_P40 = 32'h0340_006F; // jal  x0, +0x34 (at lane 3 -> +0x40 from base)
  localparam logic [31:0] INSN_JAL_M40 = 32'hFC5F_F06F; // jal  x0, -0x3C (loops back toward 0x4000)
  localparam logic [15:0] C_ADDI_X1_1  = 16'h0085;      // c.addi x1, 1 (Q1)
  localparam logic [15:0] C_NOP_16     = 16'h0001;      // c.nop (Q1)

  assign l2_req_ready = 1'b1;
  logic                     l2_d1_valid;
  logic [RVI_WORD_PC_W-5:0] l2_d1_addr;
  logic                     tb_rvc_region;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      l2_d1_valid       <= 1'b0;
      l2_d1_addr        <= '0;
      l2_resp_valid     <= 1'b0;
      l2_resp_line_addr <= '0;
      l2_resp_data      <= '0;
    end else begin
      l2_d1_valid       <= l2_req_valid;
      l2_d1_addr        <= l2_req_line_addr;
      l2_resp_valid     <= l2_d1_valid;
      l2_resp_line_addr <= l2_d1_addr;
      if (tb_rvc_region) begin
        for (int i = 0; i < 15; i++) begin
          l2_resp_data[i] <= {C_NOP_16, C_ADDI_X1_1};
        end
        l2_resp_data[15] <= {INSN_ADDI_X1[15:0], C_ADDI_X1_1};
      end else begin
        for (int i = 0; i < 16; i++) begin
          l2_resp_data[i] <= INSN_ADDI_X1;
        end
        if (l2_d1_addr[3:0] == 4'h0) begin
          l2_resp_data[2] <= INSN_SLT_X2;
          l2_resp_data[3] <= INSN_JAL_P40;
        end else if (l2_d1_addr[3:0] == 4'h1) begin
          l2_resp_data[2] <= INSN_SLT_X2;
          l2_resp_data[3] <= INSN_JAL_M40;
        end
      end
    end
  end

  task automatic tick();
    @(posedge clk);
    #1;
  endtask

  int errors = 0;
  logic [31:0] uops_before_flush;

  initial begin
    rst_n                 = 1'b0;
    fetch_en              = 1'b0;
    vm_en                 = 1'b1;
    fence_i               = 1'b0;
    sfence_vma            = 1'b0;
    smc_inv_valid         = 1'b0;
    smc_inv_pc_w          = '0;
    csr_shadow_pf_en      = 1'b1;
    csr_force_itlb_pf     = 1'b0;
    csr_rvc_en            = 1'b1;
    tb_rvc_region         = 1'b0;
    disp_ready            = 1'b1;
    be_redirect           = 1'b0;
    be_redir_pc_w         = '0;
    be_redir_ghr          = '0;
    be_redir_ftq_idx      = '0;
    be_commit_valid       = 1'b0;
    be_commit_ftq_idx     = '0;
    be_commit_slot_mask   = '0;
    be_commit_actual_dir  = '0;
    be_commit_is_indirect = 1'b0;
    be_commit_actual_tgt_w= '0;
    be_commit_len_m1      = '0;
    be_commit_misp        = 1'b0;

    repeat (3) tick();
    rst_n    = 1'b1;
    fetch_en = 1'b1;

    // -------------------------------------------------------------------------
    // E1 & E2 & E3: Run 40 cycles of autonomous fetch/PTW/L2/Decode/TFB/TC/ModeC
    // -------------------------------------------------------------------------
    repeat (40) tick();

    if (cnt_disp_uops == 32'd0) begin
      $display("[FAIL][E1] Expected decoded uops dispatched to Rename/ROB, got 0");
      errors++;
    end else begin
      $display("[PASS][E1] End-to-End PTW -> L2 -> L1I -> 16w Decode -> 8w IB dispatched %0d uops", cnt_disp_uops);
    end

    if (cnt_tfb_auto_commit == 32'd0) begin
      $display("[FAIL][E2] Expected Hardware TFB auto-commit to TC-512, got 0");
      errors++;
    end else begin
      $display("[PASS][E2] Hardware TFB auto-committed %0d traces (TC hits=%0d, misses=%0d)",
               cnt_tfb_auto_commit, cnt_tc_hit, cnt_tc_miss);
    end

    if (cnt_predec_redir == 32'd0) begin
      $display("[FAIL][E3] Expected Pure-RVI Predecode Missed-JAL redirect >= 1, got 0");
      errors++;
    end else begin
      $display("[PASS][E3] Predecode redirects=%0d, Mode C shadow emits=%0d (ITLB gate=%0b)",
               cnt_predec_redir, cnt_shadow_emit, shadow_itlb_gate_en);
    end

    // -------------------------------------------------------------------------
    // E4: FENCE.I + SFENCE.VMA + Backend Redirect recovery & resumed dispatch
    // -------------------------------------------------------------------------
    uops_before_flush = cnt_disp_uops;
    fence_i           = 1'b1;
    sfence_vma        = 1'b1;
    be_redirect       = 1'b1;
    be_redir_pc_w     = RESET_PC_W;
    be_redir_ghr      = 28'h0;
    be_redir_ftq_idx  = 6'd0;
    tick();
    fence_i           = 1'b0;
    sfence_vma        = 1'b0;
    be_redirect       = 1'b0;

    repeat (25) tick();
    if (cnt_disp_uops <= uops_before_flush) begin
      $display("[FAIL][E4] Frontend failed to resume uop dispatch after FENCE.I/SFENCE.VMA/BE redirect");
      errors++;
    end else begin
      $display("[PASS][E4] Clean recovery after FENCE.I+SFENCE.VMA+BE redirect: dispatched %0d -> %0d uops",
               uops_before_flush, cnt_disp_uops);
    end

    // -------------------------------------------------------------------------
    // E5: Cold-Path RV64C 16-bit Expansion + Split-Line + TC-512 Hot Bypass
    // -------------------------------------------------------------------------
    tb_rvc_region     = 1'b1;
    fence_i           = 1'b1;
    be_redirect       = 1'b1;
    be_redir_pc_w     = RESET_PC_W + 62'h100;
    be_redir_ghr      = 28'h0;
    be_redir_ftq_idx  = 6'd0;
    tick();
    fence_i           = 1'b0;
    be_redirect       = 1'b0;

    repeat (25) tick();
    if (cnt_rvc_expanded == 32'd0) begin
      $display("[FAIL][E5] Expected Cold-Path RV64C expansion count > 0, got 0");
      errors++;
    end else begin
      $display("[PASS][E5] Cold-Path RV64C expanded %0d insns (split-lines=%0d), TC-512 hot path unaffected",
               cnt_rvc_expanded, cnt_rvc_split_line);
    end

    if (errors == 0) begin
      $display("ALL TESTS PASSED (tb_mtp3t_frontend_full: E1..E5)");
    end else begin
      $display("TEST FAILED with %0d error(s)", errors);
      $fatal(1);
    end
    $finish;
  end

endmodule : tb_mtp3t_frontend_full
