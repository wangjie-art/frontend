// =============================================================================
// Filelist : SEMANTAGE-MTP-192 3.0 GHz Multi-Level Overriding Frontend RTL
// Order    : Packages -> SRAM Primitives -> SPE Submodules -> Multi-Level FE
// =============================================================================

// 1. Architecture Packages
rtl/semantage_pkg.sv
rtl/semantage_mtp_pkg.sv
rtl/semantage_fe_pkg.sv

// 2. Technology-Independent & 3.0 GHz Banked 1RW SRAM Wrappers
rtl/semantage_sram_1rw.sv
rtl/semantage_sram_2bank_1rw.sv

// 3. Semantic Provenance Engine (SPE: PPU + CRCU + IFFU) & Legacy Core Blocks
rtl/semantage_ppu.sv
rtl/semantage_crcu.sv
rtl/semantage_iffu.sv
rtl/semantage_gehl_bank.sv
rtl/semantage_spe.sv
rtl/semantage_loop.sv
rtl/semantage_tage_core.sv
rtl/semantage_top.sv
rtl/semantage_macro_engine.sv
rtl/semantage_mtp_arbiter.sv
rtl/semantage_mtp_top.sv

// 4. Production 3.0 GHz Multi-Level Frontend + Lookahead FTQ + Shadow Prefetcher
rtl/semantage_ras_crcu.sv
rtl/semantage_uftb_s1.sv
rtl/semantage_main_ftb_s2.sv
rtl/semantage_tage_3ghz_s3.sv
rtl/semantage_shadow_prefetcher.sv
rtl/semantage_lookahead_ftq.sv
rtl/semantage_fe_3ghz_top.sv
