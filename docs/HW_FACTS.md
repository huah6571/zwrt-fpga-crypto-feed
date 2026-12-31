# ZTE G7615 V1 — Verified Hardware Facts

Verified directly against stock backup firmware and live ZWRT 7.3.10 (`357a899b0b`):

- **Board VID**: `57` (`0x39`), `G7615 V1.3`
- **SoC**: ZX279132 (4× Cortex-A53 without ARMv8 AES instructions + ZFP NPU + BTTL SEC `12000000.crypto` @ 200 MHz)
- **FPGA**: Xilinx Artix-7 `XC7A100T-FGG676` (`IDCODE 0x03631093`, unencrypted eFUSE, raw bitstream `3,825,788` bytes, sync `0xAA995566` at `0x30`)
- **Active FPGA High-Speed Link**:
  - SoC side: `XMAC0` / `Uni SerDes lane 0` (`phy@16100000` cell `0`, `ethernet-pcs@1a000000`), NPU `HW Port 5`, mode `2500base-x` (3.125 Gbps 8b/10b)
  - FPGA side: **Bank 216 Channel 0 ONLY** (`refp=F11`, `refn=E11` @ 125 MHz; `rxp=B11`, `rxn=A11`; `txp=B7`, `txn=A7`)
  - **SAFETY**: Bank 213 connects to the optical FTTR mini-OLT BOB — NEVER instantiate or drive Bank 213 pins!
- **Other SoC Ports**:
  - `HW Port 0`: `pon` (10G PON WAN)
  - `HW Port 2/3/4`: `lan2/lan3/lan4` (SMAC1–3 GE PHY)
  - `HW Port 6`: `lan1` (`XMAC1` / `Uni SerDes lane 1` / `ethernet-pcs@1b000000` → RTL8221B-VB-CG 2.5G PHY)
- **NPU Frame Size Limit**: `maxmtu = 1970` bytes (BMU normal buffer pool — no 9 KB jumbo frames)
- **FPGA Config / Control GPIOs** (from U-Boot board table + live DT):
  - `GPIO 63`: `FPGA_CFG_PROG_B` (active low reset)
  - `GPIO 24`: `FPGA_CFG_CLK` (`CCLK`, muxed with `spi1` SCK)
  - `GPIO 22`: `FPGA_CFG_DATA` (`DIN`, muxed with `spi1` MOSI)
  - `GPIO 28`: `FPGA_CFG_DONE` (`DONE`, high when configured)
  - `GPIO 31`: `INIT_B` / `PON_BEN` (conflict on active PON — be careful!)
  - `GPIO 66`: `FPGA_RST_N` (user logic reset, active low)
  - `GPIO 6`: `LED_OLT_G`
- **Hardware SPI**: `spi@14f05000` (`zte,zx279133-ssp`, currently `disabled` in stock ZWRT DT)
- **Stock Register SPI Protocol (`spi0.0`)**:
  - Read: TX `[0x00|(addr>>8)&0x7F, addr&0xFF, 0x00]`, RX 4B BE data
  - Write: TX `[0x80|(addr>>8)&0x7F, addr&0xFF, d3, d2, d1, d0, 0x00]`
