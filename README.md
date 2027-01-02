# ZWRT Artix-7 XC7A100T Dual-Mode AEAD Crypto Feed (`zwrt-fpga-crypto-feed`)

Open-source external OpenWrt / [ZWRT](https://github.com/fxfall/ZWRT) feed and full SystemVerilog RTL repository that repurposes the onboard **Xilinx Artix-7 XC7A100T-2FGG676** FPGA on **ZTE ZX279132** optical routers (**ZXHN G7615v1**, **ZXHN G100**) into a **125 MHz dual-mode hardware AEAD cryptographic accelerator** over the internal **2500BASE-X (`XMAC0` / `fpga0`)** SerDes link.

> **100% Opt-In & Non-Invasive Design (Upstream ZWRT Friendly)**
> - Preserves upstream `mode=olt` and `companion_fttr_enable=1` defaults on G7615 / G100 when uninstalled.
> - Zero modifications to `zx279132-zte-g7615.dts`, `zx279132-zte-g100.dts`, `pon-onus.mk`, `zte_g100*.mk`, or `luci-app-prism`.
> - Zero driver logic embedded inside `package/kernel/nnp/src/` — `kmod-zte-fpga-accel` is a standalone out-of-tree kernel module binding through a minimal RCU-safe `EXPORT_SYMBOL_GPL` hook (`nnp_fpga_ext.h`).
> - Full SystemVerilog RTL, Vivado 2024.2 reproducible build flow, testbenches, KAT vectors, and Go proxy SDK included.

> [!WARNING]
> **Hardware Revision Compatibility / 硬件批次兼容性说明 (Xilinx vs. Pango 紫光同创)**
> - **Supported / 已支持**：All 6 ZWRT ZX279132 FPGA gateways (**ZTE G7615v1, G100, G7615A, G301, ZTE HX5-FM1Pro, CMDC HX5-FM1Pro**) equipped with **Xilinx Artix-7 `XC7A100T-2FGG676`** (stock firmware uses `fpga_firmware.bin`).
> - **Not Yet Supported / 暂不支持**：Hardware revisions equipped with **Pango Micro (紫光同创) Logos-2 `PG2L100H` / `PG2L50H`** (stock firmware uses `fpga_firmware_zg.bin` or `fpga_firmware_zg_5.bin`). Bitstreams are **not** interchangeable between Xilinx 7-Series and Pango Logos-2.
> - **Safety & Porting**：The loader verifies the Xilinx sync word (`0xAA995566`) and `XC7A100T` IDCODE (`0x03631093`) before streaming, and `zte-fpga-crypto.init` verifies live `2500BASE-X` `0x88B6` control-plane liveness (Automatic Fail-Safe Standby: on Pango `PG2L100H` batches, `fpga0` is brought down and the FPGA is held safely in `standby` reset while BTTL SEC + NPU + CPU run undisturbed). All core AEAD & Mode A/B logic (`rtl/crypto/`, `rtl/mode_a/`, `rtl/mode_b/`, `rtl/ctrl/`) is standard vendor-neutral SystemVerilog — community ports to `PG2L100H` only need to adapt `rtl/phy/` (Pango HSST SerDes + PLL + pin constraints) in Pango Design Suite (PDS).

---

## Hardware Architecture & Silicon Signoff (M8 · Vivado 2024.2)

- **Dual-Mode Coexistence on a Single Bitstream (`g7615_m4_dual.bin`, `3,825,788 B`)**:
  - **Mode B (`0x88B5`)**: 125 MHz batched AEAD coprocessor for `mihomo` / `sing-box` (500 key slots `0..499`, 6-lane AES-128/256-GCM, 2-lane ChaCha20 + 82-DSP48E1 Poly1305, 16-slot hardware out-of-order reorder ring, 1 MiB zero-copy cached mmap Arena `/dev/zte-fpga-crypto`, up to 64 KiB multi-fragment continuation).
  - **Mode A (`0x8100`)**: 4-VLAN NPU hardware tunnel offload (`WireGuard Type-4` & `Shadowsocks-2022 UDP`, key slots `500..507`) coordinated with `nftables` + ZX279132 NPU flowtable.
  - **Control Plane (`0x88B6`)**: Register read/write, live throughput/packet/drop telemetry, and slot-511 hardware KAT self-test.
  - **Optical Safety**: Downstream FTTR optical transceiver (**GTP Bank 213**) is **100% uninstantiated (`0 bits / 0 wires`)**; only **Bank 216 Ch0 (`GTPE2_CHANNEL_X0Y4`)** internal 2500BASE-X link to ZX279132 XMAC0 is active.

| Metric | Vivado 2024.2 Post-Route Signoff |
|---|---|
| Target Silicon | `xc7a100tfgg676-2` (Artix-7 100T) |
| Clocks (68,325 Endpoints, **0 Failing**) | `crypto_clk_u` **125.00 MHz** (WNS `0.000 ns`) · `line_clk` **156.25 MHz** (WNS `+0.305 ns`) · `init_clk` **125.00 MHz** (WNS `+2.803 ns`) |
| Slice LUTs / Registers | `31,566 / 63,400` (`49.79%`) · `27,275 / 126,800` (`21.51%`) |
| Block RAM / DSP48E1 | `51.5 / 135` (`38.15%`: 26 RAMB36E1 + 51 RAMB18E1) · `82 / 240` (`34.17%`) |
| Routing & DRC | `56,337` nets · `890,468` PIPs · `349,450` wire segments · `0 overlaps` · `0 DRC errors` |
| Vectorless Power & Thermal | **1.053 W** (`0.955 W` dynamic + `0.098 W` static) · Junction **27.8 °C** |
| Bitstream SHA-256 (`firmware/g7615_m4_dual.bin`) | `f2fece9835b767c063dc9764ccf56e78bf05c421918817c89662ac3171c11654` |

### Real Post-Route Silicon Die Maps (`post_route.dcp`)

| Full-Chip Placement (`3200×3360`) | Vector Interconnect Routing (`349,450` Wires) | Upper-Right Core Zoom (`26 px/Tile`) |
|---|---|---|
| ![Placement](docs/images/xc7a100t_m8_silicon_placement.png) | ![Routing](docs/images/xc7a100t_m8_silicon_routing.png) | ![Core Zoom](docs/images/xc7a100t_m8_core_zoom.png) |

---

## Repository Structure

```text
zwrt-fpga-crypto-feed/
├── packages/
│   ├── kernel/zte-fpga-accel/      # Out-of-tree kmod-zte-fpga-accel (/dev/zte-fpga-crypto)
│   ├── net/zte-fpga-crypto/        # fpgactl, fpga-load, init script, Mode A NPU setup, bitstream
│   ├── luci/luci-app-zte-fpga/     # LuCI 25.12 Web UI (Overview, Mode A Peers, Diagnostics, KAT)
│   ├── luci/luci-app-openclash-fpga/    # FPGA + BTTL SEC + NPU adapted OpenClash (auto-bound to Mihomo FPGA core)
│   └── net/prism-core-zte-fpga/    # prism-core-mihomo-fpga & prism-core-singbox-fpga (GitHub Release downloads)
├── zwrt-hooks/
│   ├── 001-fpga-olt-opt-in-crypto-mode.patch   # Opt-in fpga_mode=crypto sysfs (keeps mode=olt default)
│   └── 002-nnp-export-fpga-ext-hooks.patch     # Minimal RCU-safe nnp_fpga_ext.h export + passive fpga0
├── rtl/                            # Complete SystemVerilog RTL (AES-GCM, ChaCha20-Poly1305, Mode A/B, 2500BASE-X GTP PHY)
├── sim/                            # SystemVerilog testbenches & NIST/RFC8439/M7 continuation KAT vectors
├── scripts/                        # Vivado 2024.2 TCL build, bit2bin, apply-zwrt-hooks.sh
├── firmware/                       # Signed-off g7615_m4_dual.bin, SHA256SUMS, Vivado reports
├── proxy-sdk/                      # Go cipher.AEAD SDK (fpgacrypto & go-zx279133-sec)
├── patches/                        # Reproducible Go patches for mihomo-zte & sing-box-zte
└── docs/                           # HW_FACTS.md, ROADMAP.md, UHD silicon die maps
```

---

## Quick Start: Integrating into Upstream `fxfall/ZWRT`

### 1. Clone this feed & apply minimal opt-in kernel hooks to your ZWRT tree

```bash
git clone https://github.com/huah6571/zwrt-fpga-crypto-feed.git
./zwrt-fpga-crypto-feed/scripts/apply-zwrt-hooks.sh --apply /path/to/ZWRT
```

*(To verify without modifying files first, pass `--check`; to cleanly revert, pass `--revert`.)*

### 2. Register the external feed in `ZWRT/feeds.conf.default`

```bash
cd /path/to/ZWRT
echo 'src-git zte_fpga https://github.com/huah6571/zwrt-fpga-crypto-feed.git' >> feeds.conf.default
./scripts/feeds update zte_fpga
./scripts/feeds install -a -p zte_fpga
```

### 3. Enable opt-in packages in `make menuconfig` (for G7615v1 or G100)

```text
Kernel modules -> Network Devices -> <*> kmod-zte-fpga-accel
ZTE            -> <*> zte-fpga-crypto
LuCI           -> 3. Applications -> <*> luci-app-zte-fpga
Network        -> Routing and Redirection -> <*> prism-core-mihomo-fpga   (optional)
Network        -> Routing and Redirection -> <*> prism-core-singbox-fpga  (optional)
```

Then build normally (`make -j$(nproc)`). Upstream `luci-app-prism` works drop-in with zero modifications — `prism-core-*-fpga` installs `/usr/bin/mihomo` / `/usr/bin/sing-box` and defaults to `PRISM_FPGA_OFFLOAD=auto` (ChaCha20-Poly1305 on FPGA + AES-GCM dual-engine SEC/FPGA).

---

## Rebuilding the Bitstream from Open-Source RTL

### Simulation (Icarus Verilog / Verilator)

```bash
make sim-m2   # AES-128/256-GCM & ChaCha20-Poly1305 KATs
make sim-m3   # Mode B 0x88B5 framing & 64 KiB continuation
make sim-m4   # Mode A 4-VLAN + Mode B dual-mode coexistence
```

### Synthesis, P&R & Bitstream Generation (Xilinx Vivado 2024.2)

```bash
source /tools/Xilinx/Vivado/2024.2/settings64.sh
vivado -mode batch -source scripts/build_vivado_m8.tcl
python3 scripts/bit2bin.py build/vivado_m8/g7615_m4_dual.bit firmware/g7615_m4_dual.bin
```

---

## Bug Fixes Included in `v2.1.0`

1. **Fixed >28 KiB multi-fragment AEAD kernel crash (`BUG: scheduling while atomic`)**: Removed `preempt_disable()` around `schedule_hrtimeout_range()`, expanded sliding window to 40 slots with 64-bit `BIT_ULL()` pending mask, added `drain_tx()` on timeout/error paths, and switched `zte_fpga_ioctl_reap()` to non-interruptible `wait_event()` to prevent premature slot corruption.
2. **Fixed truncated/mismatched RX frame status integrity**: `zte_fpga_fast_rx()` now explicitly fails all jobs (`status = 0xfe`) and zeroes decrypt outputs when an unexpected frame length or job count matches an in-flight `batch_id`.
3. **RCU-safe out-of-tree `kmod-zte-fpga-accel` lifecycle**: Unregisters the NAPI RX callback with `synchronize_rcu()` before freeing DMA/Arena memory, enabling safe hot-unload without coupling to `nnp` internals.
4. **Restored strict upstream `mode=olt` & FTTR defaults**: Removed accidental default `crypto` fallback in `zx279132-fpga-olt.c` and fixed misplaced `crypto_fw_name` initialization in the firmware error branch; FTTR isolation (`companion_fttr_enable=0` & stale `fttr0`/`mini-olt` cleanup) now activates strictly opt-in via `zte-fpga-crypto` (`uci-defaults` + `init.d` + `prerm` restore).
