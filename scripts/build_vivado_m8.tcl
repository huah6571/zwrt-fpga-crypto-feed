# SPDX-License-Identifier: MIT
# Official Xilinx Vivado ML Standard 2024.2 Non-Project Batch Flow for G7615 V1 (Milestone 8)
set part_name "xc7a100tfgg676-1"
set out_dir   "build/vivado_m8"
file mkdir $out_dir
set_param general.maxThreads 8

set rtl_files [list \
    rtl/phy/gtp_startup.sv \
    rtl/phy/gtp_rx_guard.sv \
    rtl/phy/pcs_2500basex_idle.sv \
    rtl/phy/gtp_2500basex_phy.sv \
    rtl/phy/crc32_eth16.sv \
    rtl/phy/eth_mac_2500.sv \
    rtl/crypto/aes_sbox.sv \
    rtl/crypto/aes_keyexp.sv \
    rtl/crypto/aes_core.sv \
    rtl/crypto/ghash_core.sv \
    rtl/crypto/aes_gcm_core.sv \
    rtl/crypto/chacha20_core.sv \
    rtl/crypto/poly1305_core.sv \
    rtl/crypto/chacha20_poly1305_core.sv \
    rtl/crypto/aead_engine.sv \
    rtl/ctrl/key_table.sv \
    rtl/ctrl/m2_crypto_cdc.sv \
    rtl/ctrl/m4_ctrl_regs.sv \
    rtl/ctrl/m4_frame_engine.sv \
    rtl/mode_b/mode_b_cdc_ring.sv \
    rtl/mode_b/mode_b_reorder_ring.sv \
    rtl/mode_b/mode_b_engine.sv \
    rtl/mode_a/aead_arbiter_3way.sv \
    rtl/mode_a/peer_cfg_cdc.sv \
    rtl/mode_a/mode_a_engine.sv \
    rtl/top/g7615_m4_dual_top.sv \
]

read_verilog -sv $rtl_files
read_xdc rtl/phy/g7615_vivado_m8.xdc

synth_design -top g7615_m4_dual_top -part $part_name \
    -directive PerformanceOptimized -retiming \
    -fsm_extraction one_hot

opt_design -directive Explore
place_design -directive Explore
phys_opt_design -directive Explore
route_design -directive Explore

set wns [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -setup]]
if {$wns < 0.000} {
    puts "INFO: Running post-route phys_opt_design (pre-opt WNS = $wns ns)..."
    phys_opt_design -directive Explore
}

report_clocks -file "$out_dir/clocks.rpt"
report_utilization -file "$out_dir/utilization.rpt"
report_utilization -hierarchical -file "$out_dir/utilization_hier.rpt"
report_io -file "$out_dir/io.rpt"
report_drc -file "$out_dir/drc.rpt"
report_timing_summary -delay_type min_max -report_unconstrained \
    -check_timing_verbose -max_paths 10 -file "$out_dir/timing_summary.rpt"

write_checkpoint -force "$out_dir/post_route.dcp"
set wns [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -setup]]
set whs [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -hold]]
puts [format "=== VIVADO_SIGNOFF: WNS = %.3f ns | WHS = %.3f ns ===" $wns $whs]
if {$wns < 0.000 || $whs < 0.000} {
    error "TIMING_CLOSURE_FAILED: WNS=$wns ns, WHS=$whs ns"
}

write_bitstream -force -bin_file "$out_dir/g7615_m4_dual.bit"
puts "=== VIVADO_BITSTREAM_READY: $out_dir/g7615_m4_dual.bin ==="
