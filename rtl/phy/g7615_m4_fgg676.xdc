# ZTE G7615 V1 — Xilinx Artix-7 XC7A100T-FGG676-1 (Milestone 4 Dual-Mode Mode A + Mode B)
# Verified Bank 216 Channel 0 ONLY (CPU/NPU XMAC0 / HW Port 5, 2500BASE-X).
# IMPORTANT: Do NOT constrain or instantiate any Bank 213 optical quad pins!

# 125 MHz MGTREFCLK0 (Bank 216)
set_property PACKAGE_PIN F11 [get_ports refp]
set_property PACKAGE_PIN E11 [get_ports refn]

# Bank 216 Ch0 SerDes (3.125 Gbps 2500BASE-X)
set_property PACKAGE_PIN B11 [get_ports rxp]
set_property PACKAGE_PIN A11 [get_ports rxn]
set_property PACKAGE_PIN B7  [get_ports txp]
set_property PACKAGE_PIN A7  [get_ports txn]

# Primary clocks
create_clock -period 8.000  -name init_clk   [get_nets init_clk]
create_clock -period 6.400  -name line_clk   [get_nets line_clk]
create_clock -period 10.000 -name crypto_clk [get_nets crypto_clk]
