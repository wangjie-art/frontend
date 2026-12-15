# SEMANTAGE-MTP-192 — 3.0 GHz Production Frontend RTL

Production-grade, synthesizable SystemVerilog-2012/2017 RTL implementing the **3.0 GHz Multi-Level Overriding Frontend** for **SEMANTAGE-MTP-192** (`At-Least 2-Taken`, `MAX_COND=4`, `MAX_TAKEN=2`, `<= 192.000 KiB`) with **Lookahead FTQ (Slot-Level Intra-Block Partial Rollback)** and **Gated Macro-Twig Shadow Prefetcher**.

## 1. Frozen 3.0 GHz Microarchitecture Specification (`333 ps` Period)

| Stage / Subsystem | Module | Structure & Physical Design | Latency / Role |
| :--- | :--- | :--- | :--- |
| **S1 Micro-FTB** | `semantage_uftb_s1.sv` | `uFTB-256` (64×4 FF/RegFile, 4 per-`dir_mask` exit slots) | **1c Zero-Bubble** next-PC loop |
| **S2 Main-FTB** | `semantage_main_ftb_s2.sv` | `MainFTB-4K` (2×512 banked 1RW SRAM + WCB-8) + `RAS-32` + `ITTAGE-1K` | **2c (+1c Override)** target & RAS fix |
| **S3 Direction Core** | `semantage_tage_3ghz_s3.sv` | Single-Copy 37-Bank `SEMANTAGE-MTP` (`179.442 KiB`, 4-slot wide) + Path B Async `SPE` (`PPU+CRCU+IFFU`, `ppu_lag=3`) | **3c (+2c Override)** high-accuracy 2-Taken seal |
| **Lookahead FTQ** | `semantage_lookahead_ftq.sv` | 64-entry Multi-Segment Trace Descriptor FIFO | **Slot-Level Partial Rollback** on backend mispredict |
| **Shadow Prefetcher** | `semantage_shadow_prefetcher.sv` | Route-B `Macro-Twig` (`10.219 KiB`), autonomous 1-hop/cycle Walker (`Hop 1..8`) | **ITLB-Gated** run-ahead prefetch (`Hop 1..2` ITLB+L1I+L2I; `Hop 3` L1I+L2I; `Hop 4..8`/Fork L2I only) |
| **3.0 GHz SRAM** | `semantage_sram_2bank_1rw.sv` | 2-bank half-depth 1RW SRAM + 8-entry Write-Coalescing Buffer (`WCB-8`) | `< 160 ps` `tAA`, zero 1RW read/write port starvation |
| **Frontend Top** | `semantage_fe_3ghz_top.sv` | Integrated PC Gen + S1/S2/S3 Override + Lookahead FTQ + Shadow Walker | Top-level synthesizable IP (`189.661 KiB` BPU+Macro core) |

## 2. Verified QEMU 6.025B SPEC CPU2006 Performance (`400.perlbench` + `403.gcc`)

- **Direction Core (`SEMANTAGE-MTP-192` v2, `189.661 KiB`)**: Combined **`2.3251 MPKI`** (`-13.86%` vs `MPC-TwigNet v0.8.B0` `2.6993`), Whole-Block 0-Misp **`98.99%` / `95.99%`**, `11.59 / 11.25 insns/blk`, `1.41 / 1.50 taken/blk`.
- **3.0 GHz Frontend (`ppu_lag=3`)**: Pure-FE Bandwidth **`8.08 / 7.45 insns/cyc`**, Path B End-to-End 14c IPC **`6.458 / 5.067`** (`-0.02% ~ -0.03%` vs zero-lag ideal).
- **Lookahead FTQ + Shadow Prefetcher (32 KiB L1I / 256 KiB L2I / 64e ITLB)**:
  - `400.perlbench`: L1I MPKI `-62.30%`, ITLB MPKI `-73.84%` vs Demand (`-9.21%` ITLB vs FDIP), IPC **`+25.69%`** (`4.395 -> 5.524`), `9.07M` valid pre-slot insns preserved via Partial Rollback.
  - `403.gcc`: L1I MPKI `-60.91%`, L2I MPKI `-47.50%`, ITLB MPKI `-78.66%` vs Demand (`-2.70%` L1I vs FDIP), IPC **`+12.68%`** (`4.144 -> 4.669`), `79.61M` valid pre-slot insns preserved.

## 3. Synthesis & Simulation

- **Physical Constraints**: `constraints/semantage_fe_3ghz.sdc` (`333 ps` clock period, `25 ps` setup uncertainty, critical `S1_UFTB_LOOP` / `S2_MFTB_OV` / `S3_TAGE_SPE` path groups, relaxed multi-cycle training on Shadow Walker).
- **VCS / Verilator / Xcelium Compile**:
  ```bash
  vcs -sverilog -full64 -f filelist.f tb/tb_semantage_fe_3ghz.sv -top tb_semantage_fe_3ghz -R
  # or
  verilator --binary --sv -f filelist.f tb/tb_semantage_fe_3ghz.sv --top-module tb_semantage_fe_3ghz
  ```
