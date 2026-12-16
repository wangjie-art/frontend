# SEMANTAGE-MTP-192 & MTP-3T-TC-3G+: 3.0 GHz Standalone RV64 Frontend (Rev 4.0)

Production-oriented synthesizable RTL, cycle-accurate frontend/BPU models, SPEC CPU2006 & CBP2025 full-trace results, 7nm (N7) analytical STA, and microarchitecture specifications for **SEMANTAGE** and the **MTP-3T-TC-3G+ Standalone RV64 3.0 GHz Frontend (Rev 4.0, RVA23-Ready Cold-Path RVC + 64e FA ITLB)**.

## Rev 4.0 Standalone Full Frontend (`mtp3t_frontend_full_top.sv`)

- **Core Architecture**: **3-Taken `32I/6C` macro-blocks** (`<= 32` insns / `128 B = 2 × 64B` per FTQ entry; TC-512 Bank A+B covers 1–32 uops 1:1 with **100% fixed 32-bit internal uops** and 12c hot-path recovery), **Cold-Path RVC Isolation** (`rvi_c_expander.sv`, 1-cycle pipelined 16→32 expander + split-line residual buffer + `csr_rvc_en_i` bypass strictly on L1I miss path, `13c → 14c` cold latency, zero perturbation to TC-512/BPU critical path), and **64-Entry Fully-Associative Sv39 L1 ITLB** (`l1_itlb_64_rvi.sv`, 63-bit Tree-PLRU).
- **17-File Synthesizable RTL (`filelist_mtp3t_full.f`, 280/280 ports statically audited)**:
  - **Core (`mtp3t_fe_3g_plus_top.sv`)**: True 0-bubble S1→S0 direct drive, 2-way uFTB-512, `3.500 KiB` single-cycle S1 Mini-TAGE, S2 MainFTB-8K, strict 1R1W 2-Entry ASB ahead S3 FSM, `64 KiB` 512-entry decoded Trace Cache (`tc_512_rvi.sv`), 16-lane pure-RVI predecode feedback (`rvi_predec_fb.sv`), and Mode C `10.22 KiB` Macro-Twig Shadow Prefetcher (`rvi_shadow_pf.sv`, Hop 1–3 L1I + 256-window `< 85.15%` TC-hit-rate adaptive L1 ITLB gate).
  - **Full-Frontend Closure**: 64-entry Lookahead FTQ (`rvi_ftq_64.sv`), 1R1W S3 SEMANTAGE+SPE+SemITTAGE-4K+32-RAS core (`rvi_s3_pred_core.sv`), **64-entry Fully-Associative Sv39 L1 ITLB** (`l1_itlb_64_rvi.sv`), 32 KiB 4-way single-bank L1I + 4-entry non-blocking MSHR (`l1i_32k_rvi.sv`), **Cold-Path RV64C Expander** (`rvi_c_expander.sv`), and 16-wide pure-RVI decoder + hardware TFB + 64-entry dual-path IBuf (`rvi_decode_tfb_ib.sv`).
- **Verified Pure IBuf Intake Performance (CBP2025 8 Real Traces, 16W IBuf, No Dispatch Cap)**:
  - **All-8 Geomean IPC**: `XS_KMH_V3` **4.2008** → `Rev3_RVI` **6.2680** → **`Rev4_FA_RVC` 6.3978 (+2.07% vs Rev 3.0, +52.30% vs XiangShan Kunminghu V3)**.
  - **Cloud-3 (`infra_9/11/12`) Geomean IPC**: `XS_KMH_V3` **3.2117** → `Rev3_RVI` **4.0127** → **`Rev4_FA_RVC` 4.2455 (+5.80% vs Rev 3.0, +32.19% vs XS V3)**, cutting Cloud-3 avg `L1I_MPKI` by **-27.03%** (`3.0098 → 2.1961`) and `ITLB_MPKI` by **-16.05%** (`0.2423 → 0.2034`).
  - **7nm (N7 SSG) Analytical STA**: Limiting path remains S0→S1 zero-bubble loop (`292 ps / 298 ps`, `+6 ps` slack, `≈ 3.06 GHz`); 64e FA ITLB (`244 ps`, `+54 ps`) and parallel-prefix `rvi_c_expander` (`238 ps`, `+60 ps`) add **0 ps** to Fmax.
- **TC-512 Semantic Summary Sideband (`+4.125 KiB`, `512 × 66b` `u_spe_sideband` 1R1W SRAM)**:
  - Closes the SPE (PPU + CRCU) provenance loop on TC-512 hot hits (`{slt_rd_mask[31:0], load_rd_mask[31:0], call_valid, ret_valid}` extracted at `rvi_decode_tfb_ib`, stored on TFB commit, and muxed with cold-path `rvi_predec_fb` into `rvi_s3_pred_core`).
  - **8-Trace CBP2025 Closed-Loop SPE Evaluation (`10M` insns/trace, C++17)**:
    - **SPE Coverage**: `1.25%–38.63%` (Cold-Only) → **`100.00%`** (Closed-Loop).
    - **All-8 Geomean**: S3 MPKI `3.7662 → 2.3303` (**-38.13%**), IBuf IPC `6.3425 → 7.6025` (**+19.87%**).
    - **Cloud-3 (`infra_9/11/12`) Geomean**: S3 MPKI `13.3824 → 6.7501` (**-49.56%**), IBuf IPC `3.9485 → 5.4580` (**+38.23%**).
- **Full Spec & End-to-End Verification**:
  - Detailed Rev 4.0 HTML Spec: `docs/mtp3t_tc_3g_plus_rvi_uarch_spec.html` (Section 12)
  - End-to-End Testbench (E1–E5): `tb/tb_mtp3t_frontend_full.sv`
  ```bash
  verilator --binary --sv --timing -Wall -Wno-UNUSED -Wno-UNDRIVEN \
    -f filelist_mtp3t_full.f tb/tb_mtp3t_frontend_full.sv \
    --top-module tb_mtp3t_frontend_full -o obj_dir/Vfull && ./obj_dir/Vfull
  ```

## Legacy v1/v2 Architecture Highlights (`semantage_fe_3ghz_top.sv`)

- **Multi-Level 3.0 GHz Overriding Pipeline (`333 ps` target)**:
  - **S1 (`semantage_uftb_s1.sv`)**: 256-entry 4-way Micro-FTB (`1c`, zero-bubble taken loop).
  - **S2 (`semantage_main_ftb_s2.sv`)**: 4096-entry 4-way MainFTB + 32-entry Hardware RAS + 1024-entry ITTAGE (`2c`, 1-cycle override).
  - **S3 (`semantage_tage_3ghz_s3.sv`)**: Single-Copy 37-Bank SEMANTAGE-MTP (`At-Least 2-Taken`, `MAX_COND=4, MAX_TAKEN=2`) + Path B Async Decode-Stage **SPE** (`PPU + CRCU + IFFU`, `lag=3` zero-penalty) (`3c`, 2-cycle override).
- **64-Entry Lookahead FTQ (`semantage_lookahead_ftq.sv`)**: Multi-Segment Trace Descriptor with **Slot-Level Intra-Block Partial Rollback** (preserves valid prefix slots on Slot 1/2/3 mispredictions instead of flushing the entire 2-Taken block).
- **Gated Macro-Twig Shadow Prefetcher (`semantage_shadow_prefetcher.sv`)**: `10.219 KiB` Route-B macro engine decoupled from BPU critical path, walking 5+ hops (~58–59 insns) ahead of Fetch with **Hop 1–2 Direct ITLB gating** (eliminating deep-hop ITLB thrashing observed on `403.gcc`).
- **Strict Silicon Budget**: Total BPU storage `189.661 KiB` (`179.442 KiB` Micro + `10.219 KiB` Macro) under the `192.000 KiB` ceiling; `SEMANTAGE-64` at `63.869 KiB` (`-1,400 bits` vs. official 64 KiB TAGE-SC-L).

## Repository Layout

| Directory / File | Description |
| :--- | :--- |
| `rtl/` | 22 synthesizable SystemVerilog-2012/2017 modules (`semantage_fe_3ghz_top.sv` + S1/S2/S3, Lookahead FTQ, Shadow Prefetcher, SPE `PPU/CRCU/IFFU`, 2-Bank 1RW SRAM wrappers, MTP arbiter) |
| `tb/` | Self-checking SystemVerilog testbenches (`tb_semantage_fe_3ghz.sv`, `tb_semantage_mtp_smoke.sv`, `tb_semantage_smoke.sv`) |
| `constraints/` | 3.0 GHz (`333 ps`) synthesis & timing constraints (`semantage_fe_3ghz.sdc`) |
| `filelist.f` | Ordered SystemVerilog compile filelist for Verilator / VCS / Xcelium |
| `docs/semantage_fe_3ghz_arch.html` | Offline interactive 3.0 GHz Frontend architecture whitepaper (interactive SVG block diagram, 4-scenario cycle-by-cycle pipeline timeline, SPEC06 A/B/C tables, RTL index) |
| `docs/papers/` | Full bilingual SEMANTAGE papers in both Markdown and PDF (`SEMANTAGE_RV64_Paper_ZH.{md,pdf}`, `SEMANTAGE_RV64_Paper_EN.{md,pdf}`) |
| `sim/src/` | QEMU 11.2.0 RV64 plugin C++ models (`SEMANTAGE-64/192`, `SEMANTAGE-MTP-192`, `3.0 GHz FE v1/v2`, `Lookahead FTQ + Shadow Prefetcher`, and clean Official TAGE-SC-L baselines) |
| `sim/results/` | Curated SPEC CPU2006 full-trace `.txt` evaluation reports (`6.025B` core + `11.861B` 6-workload generalization) |

## Key Verified SPEC CPU2006 Results (RV64, QEMU 11.2.0)

### 1. Single-Branch SEMANTAGE (6 Workloads, 11.861B User Instructions)

| Predictor | Storage | `perlbench+gcc` MPKI (6.025B) | 6-Workload Geomean vs. Official | Total Misp. Eliminated |
| :--- | :---: | :---: | :---: | :---: |
| **SEMANTAGE-64** | 63.869 KiB (-1,400 b) | **2.7529** (-1.01%) | **-0.75%** (4/6 wins) | -236,572 |
| **SEMANTAGE-192** | 191.192 KiB | **2.2684** (-1.50%) | **-2.19%** (5/6 wins, `-4.18%` gobmk, `-3.29%` sjeng) | -821,526 |

### 2. SEMANTAGE-MTP-192 & 3.0 GHz Frontend (`400.perlbench` 1.984B + `403.gcc` 4.041B)

- **SEMANTAGE-MTP-192 v2 (`189.661 KiB`)**: Combined **`2.3251 MPKI`** (`-13.86%` vs. `MPC-TwigNet v0.8.B0` `2.6993`), `11.59 / 11.25 insns/blk`, `1.41 / 1.50 taken/blk`.
- **3.0 GHz Multi-Level Frontend v2 (`ppu_lag=3`)**: Pure-FE fetch bandwidth `8.08 / 7.45 insns/cyc`; 14-cycle misprediction IPC **`6.458 / 5.067`** (`-0.03% / -0.02%` vs. ideal `lag=0`).
- **Lookahead FTQ + Macro-Twig Shadow Prefetcher (`ppu_lag=3`, 32 KiB L1I / 256 KiB L2I / 64e ITLB)**:
  - `400.perlbench`: L1I MPKI `5.8079 → 2.1897 (-62.30%)`, ITLB MPKI `0.6837 → 0.1789 (-73.84% vs. Demand, -9.21% vs. FDIP)`, IPC `4.395 → 5.524 (+25.69%)`.
  - `403.gcc`: L1I MPKI `3.4148 → 1.3348 (-60.91% vs. Demand, -2.70% vs. FDIP)`, L2I MPKI `0.1772 → 0.0931 (-47.50%)`, IPC `4.144 → 4.669 (+12.68%)`; Partial Rollback preserved `79.6M` instructions across `7.28M` blocks.
