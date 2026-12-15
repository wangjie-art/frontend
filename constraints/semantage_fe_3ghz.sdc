# =============================================================================
# SDC Constraints : semantage_fe_3ghz_top
# Target Frequency: 3.0 GHz (Period = 0.333 ns / 333 ps)
# Technology Node : N5 / N3 High-Performance Standard Cell + 1RW SRAM Compiler
# =============================================================================

set_units -time ns -capacitance pF

# 1. Primary 3.0 GHz Core Clock (333 ps period, 50% duty cycle)
create_clock -name fe_clk -period 0.333 -waveform {0.000 0.1665} [get_ports clk]

# Clock uncertainty (PLL jitter + clock tree skew + OCV margin = 25 ps)
set_clock_uncertainty -setup 0.025 [get_clocks fe_clk]
set_clock_uncertainty -hold  0.012 [get_clocks fe_clk]
set_clock_transition         0.020 [get_clocks fe_clk]

# 2. Asynchronous Reset False Path
set_false_path -from [get_ports rst_n]
set_false_path -from [get_ports boot_pc_i[*]]

# 3. Module Boundary I/O Budgets (Reserve 65 ps external launch/capture budget)
set_input_delay  -clock fe_clk -max 0.065 [remove_from_collection [all_inputs] [get_ports {clk rst_n}]]
set_input_delay  -clock fe_clk -min 0.015 [remove_from_collection [all_inputs] [get_ports {clk rst_n}]]
set_output_delay -clock fe_clk -max 0.065 [all_outputs]
set_output_delay -clock fe_clk -min 0.010 [all_outputs]

# 4. Critical-Path Stage Budgets (333 ps - 25 ps unc - 43 ps FF = ~265 ps logic)
# S1 uFTB-256 -> PC Gen Loop (Must close in 1 cycle with zero bubble)
group_path -name S1_UFTB_LOOP -from [get_cells u_uftb_s1/*] -to [get_cells pc_q*] -weight 5

# S2 MainFTB-4K Banked 1RW SRAM Read -> Tag Compare -> S2 Override
group_path -name S2_MFTB_OV   -from [get_cells u_main_ftb_s2/*] -to [get_cells pc_q*] -weight 4

# S3 Single-Copy 37-Bank TAGE + Path B SPE Fusion -> 2-Taken Arbiter -> S3 Override
group_path -name S3_TAGE_SPE  -from [get_cells u_tage_s3/*] -to [get_cells u_tage_s3/resp_o*] -weight 4

# 5. Off-Critical-Path Relaxation: Backend Training & Shadow Prefetcher
# Shadow Prefetcher runs asynchronously off the critical fetch loop;
# allow relaxed multi-cycle setup on training graph writes if needed.
set_multicycle_path -setup 2 -from [get_ports commit_i*] -to [get_cells u_shadow_pf/shape_tbl*]
set_multicycle_path -hold  1 -from [get_ports commit_i*] -to [get_cells u_shadow_pf/shape_tbl*]
set_multicycle_path -setup 2 -from [get_ports commit_i*] -to [get_cells u_shadow_pf/direct_tbl*]
set_multicycle_path -hold  1 -from [get_ports commit_i*] -to [get_cells u_shadow_pf/direct_tbl*]
set_multicycle_path -setup 2 -from [get_ports commit_i*] -to [get_cells u_shadow_pf/fork_tbl*]
set_multicycle_path -hold  1 -from [get_ports commit_i*] -to [get_cells u_shadow_pf/fork_tbl*]
