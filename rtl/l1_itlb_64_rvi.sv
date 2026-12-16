// =============================================================================
// Module      : l1_itlb_64_rvi
// Description : 64-Entry (16 Sets x 4 Ways) Pure 32-bit RVI L1 ITLB (Sv39 4KiB)
//               - Pure 4-byte aligned word PC: pc_w[61:0] -> VPN = pc_w[36:10] (27b)
//               - Supports 1-cycle SFENCE.VMA invalidation
//               - Supports Mode C Shadow Prefetcher gated L1 ITLB prefetch
//               - Standard Ready/Valid PTW miss refill interface
// Target      : 3.0 GHz (333 ps), Synthesizable SystemVerilog-2012/2017
// =============================================================================

module l1_itlb_64_rvi
  import mtp3t_rvi_pkg::*;
#(
  parameter int unsigned SETS = 16,
  parameter int unsigned WAYS = 4
) (
  input  logic                      clk,
  input  logic                      rst_n,

  input  logic                      sfence_vma_i,       // 1-cycle flush
  input  logic                      vm_en_i,            // 0 = bare metal (identity map), 1 = Sv39

  // Demand Fetch Translation Request
  input  logic                      req_valid_i,
  input  logic [RVI_WORD_PC_W-1:0]  req_pc_w_i,
  output logic                      resp_valid_o,
  output logic                      resp_hit_o,
  output logic [RVI_WORD_PC_W-1:0]  resp_paddr_w_o,
  output logic                      resp_page_fault_o,

  // Mode C Gated L1 ITLB Prefetch Request
  input  logic                      pf_itlb_valid_i,
  input  logic [RVI_WORD_PC_W-1:0]  pf_itlb_pc_w_i,

  // Page Table Walker (PTW) Refill Interface
  output logic                      ptw_req_valid_o,
  input  logic                      ptw_req_ready_i,
  output logic [26:0]               ptw_req_vpn_o,
  output logic                      ptw_req_is_pf_o,

  input  logic                      ptw_resp_valid_i,
  input  logic [26:0]               ptw_resp_vpn_i,
  input  logic [43:0]               ptw_resp_ppn_i,
  input  logic                      ptw_resp_fault_i,

  // Telemetry
  output logic [31:0]               cnt_itlb_hit_o,
  output logic [31:0]               cnt_itlb_miss_o
);

  localparam int unsigned IDX_W = $clog2(SETS); // 4
  localparam int unsigned VPN_W = 27;
  localparam int unsigned TAG_W = VPN_W - IDX_W; // 23

  typedef struct packed {
    logic               valid;
    logic [TAG_W-1:0]   tag;
    logic [43:0]        ppn;
    logic               fault;
  } itlb_entry_t;

  itlb_entry_t tlb_mem [0:SETS-1][0:WAYS-1];
  logic [1:0]  repl_ptr_q [0:SETS-1];

  // Outstanding PTW tracking
  logic        ptw_busy_q;
  logic [26:0] ptw_vpn_q;
  logic        ptw_is_pf_q;

  // Lookup decoding (4KiB page -> pc[11:0] offset -> pc_w[9:0] word offset)
  logic [VPN_W-1:0] req_vpn, pf_vpn;
  logic [IDX_W-1:0] req_idx, pf_idx;
  logic [TAG_W-1:0] req_tag, pf_tag;

  assign req_vpn = req_pc_w_i[36:10];
  assign req_idx = req_vpn[IDX_W-1:0];
  assign req_tag = req_vpn[VPN_W-1:IDX_W];

  assign pf_vpn  = pf_itlb_pc_w_i[36:10];
  assign pf_idx  = pf_vpn[IDX_W-1:0];
  assign pf_tag  = pf_vpn[VPN_W-1:IDX_W];

  logic        hit_comb, pf_hit_comb;
  logic [43:0] hit_ppn_comb;
  logic        hit_fault_comb;

  always_comb begin
    hit_comb       = 1'b0;
    hit_ppn_comb   = '0;
    hit_fault_comb = 1'b0;
    for (int w = 0; w < WAYS; w++) begin
      if (tlb_mem[req_idx][w].valid && (tlb_mem[req_idx][w].tag == req_tag)) begin
        hit_comb       = 1'b1;
        hit_ppn_comb   = tlb_mem[req_idx][w].ppn;
        hit_fault_comb = tlb_mem[req_idx][w].fault;
      end
    end

    pf_hit_comb = 1'b0;
    for (int w = 0; w < WAYS; w++) begin
      if (tlb_mem[pf_idx][w].valid && (tlb_mem[pf_idx][w].tag == pf_tag)) begin
        pf_hit_comb = 1'b1;
      end
    end
  end

  // Combinational translation response (or identity map when vm_en_i == 0)
  assign resp_valid_o      = req_valid_i && !sfence_vma_i;
  assign resp_hit_o        = !vm_en_i ? 1'b1 : hit_comb;
  assign resp_paddr_w_o    = !vm_en_i ? req_pc_w_i : {8'd0, hit_ppn_comb, req_pc_w_i[9:0]};
  assign resp_page_fault_o = vm_en_i && hit_comb && hit_fault_comb;

  assign ptw_req_valid_o   = ptw_busy_q;
  assign ptw_req_vpn_o     = ptw_vpn_q;
  assign ptw_req_is_pf_o   = ptw_is_pf_q;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      ptw_busy_q      <= 1'b0;
      ptw_vpn_q       <= '0;
      ptw_is_pf_q     <= 1'b0;
      cnt_itlb_hit_o  <= 32'd0;
      cnt_itlb_miss_o <= 32'd0;
      for (int s = 0; s < SETS; s++) begin
        repl_ptr_q[s] <= 2'd0;
        for (int w = 0; w < WAYS; w++) begin
          tlb_mem[s][w] <= '0;
        end
      end
    end else if (sfence_vma_i) begin
      ptw_busy_q <= 1'b0;
      for (int s = 0; s < SETS; s++) begin
        for (int w = 0; w < WAYS; w++) begin
          tlb_mem[s][w].valid <= 1'b0;
        end
      end
    end else begin
      // Telemetry
      if (req_valid_i && vm_en_i) begin
        if (hit_comb) begin
          cnt_itlb_hit_o <= cnt_itlb_hit_o + 32'd1;
        end else begin
          cnt_itlb_miss_o <= cnt_itlb_miss_o + 32'd1;
        end
      end

      // Launch PTW request (Demand priority > Mode C Prefetch)
      if (!ptw_busy_q && vm_en_i) begin
        if (req_valid_i && !hit_comb) begin
          ptw_busy_q  <= 1'b1;
          ptw_vpn_q   <= req_vpn;
          ptw_is_pf_q <= 1'b0;
        end else if (pf_itlb_valid_i && !pf_hit_comb) begin
          ptw_busy_q  <= 1'b1;
          ptw_vpn_q   <= pf_vpn;
          ptw_is_pf_q <= 1'b1;
        end
      end else if (ptw_busy_q && ptw_req_ready_i && ptw_resp_valid_i) begin
        ptw_busy_q <= 1'b0;
      end else if (ptw_resp_valid_i) begin
        ptw_busy_q <= 1'b0;
      end

      // Refill TLB on PTW response
      if (ptw_resp_valid_i) begin
        logic [IDX_W-1:0] fill_idx;
        logic [TAG_W-1:0] fill_tag;
        logic [1:0]       way;
        fill_idx = ptw_resp_vpn_i[IDX_W-1:0];
        fill_tag = ptw_resp_vpn_i[VPN_W-1:IDX_W];
        way      = repl_ptr_q[fill_idx];

        tlb_mem[fill_idx][way].valid <= 1'b1;
        tlb_mem[fill_idx][way].tag   <= fill_tag;
        tlb_mem[fill_idx][way].ppn   <= ptw_resp_ppn_i;
        tlb_mem[fill_idx][way].fault <= ptw_resp_fault_i;
        repl_ptr_q[fill_idx]         <= repl_ptr_q[fill_idx] + 2'd1;
      end
    end
  end

endmodule : l1_itlb_64_rvi
