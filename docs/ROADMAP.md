# G7615 V1 Dual-Path FPGA Accelerator Roadmap (From Zero)

Single XC7A100T bitstream combining:
- **Mode A (NPU ↔ FPGA, zero-CPU)**: 4-VLAN anti-hairpin (`VLAN 100/102` outbound encrypt, `VLAN 101/103` inbound decrypt) for WireGuard / SS-2022 UDP over `fpga0` (`HW Port 5 / XMAC0`, `2500base-x`).
- **Mode B (CPU ↔ FPGA, batched AF_XDP)**: `EtherType 0x88B5` frames (≤ 1920B, 64-frame burst respecting `maxmtu 1970`) providing pipelined AES-128/256-GCM & ChaCha20-Poly1305 offload to `mihomo-zte` / `sing-box-zte`.
- **Dual Control Plane**: Hardware SPI Slave + in-band `EtherType 0x88B6` management frames sharing one 512-slot Key/Peer BRAM register bus.

## Milestones
- **M0**: Clean workspace, fresh ZWRT `next` clone, openXC7 + Verilator + Icarus Verilog installed, `xc7a100tfgg676-1` sanity bitstream built.
- **M1**: Expose `HW Port 5 / XMAC0` as `fpga0` in ZWRT + fast hardware SPI loader (`fpga-load`) + minimal 2500BASE-X Swap-MAC loopback RTL (≥ 2.3 Gbps).
- **M2**: Shared pipelined AES-128/256-GCM (~20 Gbps @ 156.25 MHz) & ChaCha20-Poly1305 (8+ Gbps) + 512-slot Key BRAM with NIST/RFC 8439 KAT verification.
- **M3**: Mode B `0x88B5` batched AEAD engine + `AF_XDP` Go `cipher.AEAD` SDK for `mihomo` / `sing-box`.
- **M4**: Mode A 4-VLAN NPU zero-CPU WireGuard / SS-2022 UDP tunnel engine.
- **M5**: Coexistence QoS TX arbiter (`0x88B6` > Mode A > Mode B) + watchdog fallback to CPU/BTTL SEC.
