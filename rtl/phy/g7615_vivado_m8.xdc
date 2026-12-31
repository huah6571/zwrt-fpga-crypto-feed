# SPDX-License-Identifier: MIT
# ZTE G7615 V1 — Xilinx Artix-7 XC7A100T-FGG676-1 (Milestone 8 Vivado 2024.2 Signoff)
# Bank 216 Channel 0 ONLY (CPU/NPU XMAC0 / HW Port 5, 2500BASE-X 3.125 Gbps).
# CRITICAL BOARD & OPTICAL SAFETY:
#   - Bank 213 optical mini-OLT quad MUST remain completely uninstantiated.
#   - All unused IOBs MUST float (Pullnone) to match passive board state.

set_property CFGBVS VCCO [current_design]
set_property CONFIG_VOLTAGE 3.3 [current_design]
set_property BITSTREAM.CONFIG.UNUSEDPIN Pullnone [current_design]
set_property BITSTREAM.GENERAL.COMPRESS FALSE [current_design]

# Bank 216 MGTREFCLK0 (125.000 MHz differential reference clock)
set_property PACKAGE_PIN F11 [get_ports refp]
set_property PACKAGE_PIN E11 [get_ports refn]

# Bank 216 Channel 0 GTP transceiver differential pairs (GTPE2_CHANNEL_X0Y4)
set_property PACKAGE_PIN B11 [get_ports rxp]
set_property PACKAGE_PIN A11 [get_ports rxn]
set_property PACKAGE_PIN B7  [get_ports txp]
set_property PACKAGE_PIN A7  [get_ports txn]

# Primary & transceiver clocks (PLLE2_BASE auto-derives 125.000 MHz crypto_clk)
create_clock -period 8.000 -name gt_refclk [get_ports refp]
create_clock -period 8.000 -name init_clk  [get_pins u_phy/u_gtp_ch0/RXOUTCLK]
create_clock -period 6.400 -name line_clk  [get_pins u_phy/u_gtp_ch0/TXOUTCLK]

# Bound multi-bit Gray-code pointer datapath skew (< 1 line_clk cycle = 6.0 ns)
set_max_delay -datapath_only 6.000 -from [get_cells -hier -filter {NAME =~ *rx_wr_g_reg*}] -to [get_cells -hier -filter {NAME =~ *rx_wr_g_c1_reg*}]
set_max_delay -datapath_only 6.000 -from [get_cells -hier -filter {NAME =~ *rx_rd_g_reg*}] -to [get_cells -hier -filter {NAME =~ *rx_rd_g_l1_reg*}]
set_max_delay -datapath_only 6.000 -from [get_cells -hier -filter {NAME =~ *tx_wr_g_reg*}] -to [get_cells -hier -filter {NAME =~ *tx_wr_g_l1_reg*}]
set_max_delay -datapath_only 6.000 -from [get_cells -hier -filter {NAME =~ *tx_rd_g_reg*}] -to [get_cells -hier -filter {NAME =~ *tx_rd_g_c1_reg*}]

# Asynchronous clock domain groups (all CDC paths use Gray/toggle/handshake syncs)
set_clock_groups -asynchronous \
    -group [get_clocks gt_refclk] \
    -group [get_clocks init_clk] \
    -group [get_clocks line_clk] \
    -group [get_clocks -of_objects [get_pins u_crypto_pll/CLKOUT0]]
