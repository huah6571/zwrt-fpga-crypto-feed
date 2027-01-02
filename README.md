# ZWRT Artix-7 XC7A100T Dual-Mode Crypto Accelerator Feed

<p align="left">
  <a href="README.md"><strong>English</strong></a> · <a href="README_zh-CN.md"><strong>简体中文</strong></a> · <a href="https://github.com/huah6571/zwrt-fpga-crypto-feed/releases/latest"><strong>📦 Prebuilt 6-Board Firmware (Latest Release)</strong></a>
</p>

<p align="left">
  <img src="https://img.shields.io/badge/FPGA-Xilinx%20Artix--7%20XC7A100T-0084c7?style=flat-square" alt="FPGA">
  <img src="https://img.shields.io/badge/SoC-ZTE%20ZX279132%20(ARM64)-10b981?style=flat-square" alt="SoC">
  <img src="https://img.shields.io/badge/SerDes-2500BASE--X%20(fpga0)-6366f1?style=flat-square" alt="SerDes">
  <img src="https://img.shields.io/badge/Vivado%202024.2-125%20%2F%20156.25%20MHz%20(1.05W)-059669?style=flat-square" alt="Vivado">
  <img src="https://img.shields.io/badge/Clients-OpenClash%20%26%20Prism-2563eb?style=flat-square" alt="Clients">
</p>

An open-source external [ZWRT](https://github.com/fxfall/ZWRT) / OpenWrt package feed and complete **SystemVerilog RTL** codebase that transforms the idle onboard **Xilinx Artix-7 `XC7A100T-2FGG676`** FTTR FPGA inside **ZTE ZX279132** 10G PON gateways into a **125 MHz dual-mode hardware AEAD cryptographic coprocessor** over the internal **2500BASE-X (`XMAC0` / `fpga0`)** high-speed SerDes bus, working in concert with the SoC's **BTTL SEC** crypto engine and **NPU** hardware flow processor.

---

## Highlights

- **Triple-Engine Hardware Co-Design (`Artix-7 FPGA + BTTL SEC + NPU`)**:
  - **Xilinx Artix-7 `XC7A100T` (`fpga0`, 2500BASE-X)**: Offloads `ChaCha20-Poly1305`, `AES-128-GCM`, and `AES-256-GCM` in 1 MiB zero-copy `mmap` DMA Arena batches (`Mode B 0x88B5`, 500 hardware key slots, up to 64 KiB multi-fragment continuation) plus zero-CPU 4-VLAN NPU hardware tunnels (`Mode A 0x8100` for WireGuard Type-4 & Shadowsocks-2022 UDP).
  - **ZX279132 BTTL SEC (`/dev/zx279133-sec`)**: 4 dedicated PD hardware queues, 1024 persistent session slots, kernel kTLS TX offload, and dynamic 3:1 dual-engine load sharing alongside the FPGA.
  - **ZX279132 NPU (`/dev/nnp`)**: Hardware L2/L3/NAT1 FullCone flowtable offload and `utun` fast-path forwarding with zero CPU overhead on bypassed domestic / P2P flows.
- **First-Class OpenClash & Prism Support**:
  - Includes **`luci-app-openclash-fpga`** (native OpenClash adapted with real-time 4-tile FPGA/SEC/NPU dashboard telemetry, automatic core protection lock, and Ruby 3.4 `RLIMIT_AS` memory guard) and **`prism-core-{mihomo,singbox}-fpga`** drop-in accelerated cores for **`luci-app-prism`**.
- **Hitless Live Bitstream Hot-Reload**:
  - Kernel driver (`kmod-zte-fpga-accel`) maintains a 500-slot shadow key table, atomic `SUSPEND/RESUME` ioctl drain fence, and `0x5a54e90c` scratch-register reset detection with automatic key replay and userspace software AEAD fallback — zero dropped TCP streams even across live bitstream reloads.
- **100% Opt-In & Non-Invasive to Upstream ZWRT**:
  - Out-of-tree kernel module via a minimal RCU-safe `EXPORT_SYMBOL_GPL` hook (`nnp_fpga_ext.h`); preserves stock `mode=olt` and FTTR defaults when not enabled.
  - Optical safety guaranteed: FTTR downstream optical transceiver (**GTP Bank 213**) is **100% uninstantiated (`0 bits / 0 wires`)** in RTL.

---

## Supported Devices & Prebuilt Firmware Matrix

Ready-to-flash `sysupgrade.bin` and `initramfs.itb` images for all **6 ZX279132 SRAM-FPGA gateways** (with FTTR cleanly stripped, PON/Mesh/IPTV/NPU-SQM/UPnP/DDNS/KMS + OpenClash + Prism + FPGA Acceleration pre-installed) are published in **[GitHub Releases (Latest)](https://github.com/huah6571/zwrt-fpga-crypto-feed/releases/latest)**:

| Device Model | Target Profile | RAM / Flash | Key Interfaces & Notes | Prebuilt Firmware Asset Prefix |
|---|---|---|---|---|
| **ZTE ZXHN G100** | `zte_g100` | 1 GB / NAND | 10G PON + **10G SFP+ (`eth0`)** + 2.5G + GbE + Wi-Fi 6; includes **`luci-app-sfp`** | `zwrt-zx279132-zte_g100-fpga-openclash-*` |
| **ZTE ZXHN G7615 v1** | `zte_g7615` | 512 MB / NAND | 10G PON + 2.5G WAN/LAN + 3× GbE + AX3000 Wi-Fi 6 (`syzygy` layout) | `zwrt-zx279132-zte_g7615v1-syzygy-fpga-openclash-*` |
| **ZTE ZXHN G7615A** | `zte_g7615a` | 512 MB / NAND | 10G PON + 2.5G + 3× GbE + Wi-Fi 6 (`syzygy` layout) | `zwrt-zx279132-zte_g7615a-syzygy-fpga-openclash-*` |
| **ZTE ZXHN G301** | `zte_g301` | 512 MB / NAND | Enterprise/home PON gateway with Artix-7 slot (`syzygy` layout) | `zwrt-zx279132-zte_g301-syzygy-fpga-openclash-*` |
| **ZTE HX5-FM1Pro** | `zte_hx5_fm1pro` | 512 MB / NAND | ZTE OEM flash layout variant (`oem_layout`) | `zwrt-zx279132-zte_hx5_fm1pro-oem_layout-fpga-openclash-*` |
| **CMDC HX5-FM1Pro** | `cmdc_hx5-fm1pro` | 512 MB / NAND | China Mobile customized variant (`syzygy` layout) | `zwrt-zx279132-cmdc_hx5-fm1pro-syzygy-fpga-openclash-*` |

> [!WARNING]
> **Hardware Batch Notice — Xilinx `XC7A100T` vs. Pango Micro (紫光同创) `PG2L100H` / `PG2L50H`**
> - **Supported**: Units equipped with **Xilinx Artix-7 `XC7A100T-2FGG676`** (stock OEM firmware loads `fpga_firmware.bin`).
> - **Fail-Safe Standby on Pango Units**: Later cost-reduced batches using **Pango Logos-2 `PG2L100H` / `PG2L50H`** (stock OEM loads `fpga_firmware_zg*.bin`) are **not** binary-compatible with Xilinx 7-Series bitstreams. Our loader strictly validates the Xilinx sync word (`0xAA995566`), `XC7A100T` IDCODE (`0x03631093`), and `0x88B6` link liveness: on Pango units, `fpga0` automatically enters low-power `standby` reset while **BTTL SEC + NPU + CPU** continue accelerating traffic normally without errors. All RTL under `rtl/{crypto,mode_a,mode_b,ctrl}/` is vendor-neutral SystemVerilog for straightforward Pango PDS porting.

---

## System & FPGA Silicon Architecture

```mermaid
flowchart LR
    subgraph LAN_WAN["LAN / 10G PON / 10G SFP+"]
        Ingress["Ingress / Egress Packets"]
    end

    subgraph SoC["ZTE ZX279132 Quad-Core Cortex-A53 SoC"]
        NPU["ZX279132 NPU\n(Hardware Flowtable + utun)"]
        Proxy["mihomo-zte / sing-box-zte\n(go-zx279133-sec Scheduler)"]
        SEC["BTTL SEC Engine\n(4 PD Queues · 1024 Sessions · kTLS)"]
        KMOD["kmod-zte-fpga-accel\n(1 MiB mmap Arena · 500 Shadow Keys)"]
    end

    subgraph FPGA["Xilinx Artix-7 XC7A100T-2FGG676 (1.05 W)"]
        PHY["GTP Bank 216 Ch0\n2500BASE-X PCS/PMA + MAC (156.25 MHz)"]
        FE["EtherType Dispatcher\n0x88B5 Mode B | 0x8100 Mode A | 0x88B6 Mgmt"]
        AEAD["125 MHz AEAD Cluster\n6-Lane AES-GCM + 2-Lane ChaCha20 + 82-DSP Poly1305\n512 BRAM Key Slots + 16-Slot Reorder Ring"]
    end

    Ingress <--> NPU
    NPU <-->|"Proxy Flows"| Proxy
    NPU <-->|"Mode A 0x8100 Zero-CPU Tunnel"| PHY
    Proxy <-->|"AES-GCM / kTLS"| SEC
    Proxy <-->|"Zero-Copy ioctl Batch"| KMOD
    KMOD <-->|"2.5 Gbps XMAC0 (fpga0)"| PHY
    PHY <--> FE <--> AEAD
```

### Vivado 2024.2 Post-Route Signoff (`firmware/g7615_m4_dual.bin`)

| Metric | Post-Route Verified Result |
|---|---|
| **Target Device** | `xc7a100tfgg676-2` (`3,825,788` bytes raw `.bin`) |
| **Timing Closure (68,325 Endpoints)** | **`0` Failing Endpoints** · `crypto_clk` **125.00 MHz** (WNS `0.000 ns`) · `line_clk` **156.25 MHz** (WNS `+0.305 ns`) · `init_clk` **125.00 MHz** (WNS `+2.803 ns`) |
| **Logic & Memory Utilization** | `31,566 / 63,400` LUTs (**49.79%**) · `27,275 / 126,800` FFs (**21.51%**) · `51.5 / 135` BRAM (**38.15%**) · `82 / 240` DSP48E1 (**34.17%**) |
| **Physical Routing & DRC** | `56,337` nets · `890,468` PIPs · `349,450` wire segments · `0` overlaps · `0` DRC errors |
| **On-Chip Power & Thermal** | **1.053 W** total (`0.955 W` dynamic + `0.098 W` static) |
| **Bitstream SHA-256** | `f2fece9835b767c063dc9764ccf56e78bf05c421918817c89662ac3171c11654` |

| Full-Chip Placement (`3200×3360`) | Vector Interconnect Routing (`349,450` Wires) | Core Logic Zoom (`26 px/Tile`) |
|---|---|---|
| ![Placement](docs/images/xc7a100t_m8_silicon_placement.png) | ![Routing](docs/images/xc7a100t_m8_silicon_routing.png) | ![Core Zoom](docs/images/xc7a100t_m8_core_zoom.png) |

### End-to-End Proxy Throughput (Live Router 2.5GbE LAN -> WAN Benchmark)

| Cipher Suite | FPGA Core Pipeline Ceiling | `mihomo-zte` (Large / Small Pkts) | `sing-box-zte` (Large / Small Pkts) |
|---|---|---|---|
| **AES-128-GCM** | `1,820+ Mbps` | **~1,150 Mbps** / ~460 Mbps | **~1,210 Mbps** / ~490 Mbps |
| **AES-256-GCM** | `1,420+ Mbps` | **~1,060 Mbps** / ~440 Mbps | **~1,120 Mbps** / ~470 Mbps |
| **ChaCha20-Poly1305** | `1,200+ Mbps` | **~980 Mbps** / ~410 Mbps | **~1,040 Mbps** / ~435 Mbps |
| **Mode A Hardware Tunnel** | `2,350+ Mbps` (Line-Rate 2.5G) | **~2,200+ Mbps** (0% CPU, NPU+FPGA direct) | **~2,200+ Mbps** (0% CPU, NPU+FPGA direct) |

---

## Repository Layout

```text
zwrt-fpga-crypto-feed/
├── rtl/                                 # Complete SystemVerilog RTL source
│   ├── phy/                             # Artix-7 GTP Bank 216 2500BASE-X PCS/PMA & 16-bit MAC
│   ├── crypto/                          # Unrolled AES-128/256-GCM, 4× GHASH, ChaCha20, 82-DSP Poly1305
│   ├── mode_a/                          # 4-VLAN NPU zero-CPU WireGuard / SS-2022 hardware tunnel engine
│   ├── mode_b/                          # 0x88B5 multi-job batch parser, 16-slot reorder ring & 64 KiB continuation
│   ├── ctrl/                            # 0x88B6 register bank, 512-slot BRAM key table & slot-511 hardware KAT
│   └── top/                             # Milestone 1–4 top-level modules (g7615_m4_dual_top.sv)
├── sim/                                 # Icarus Verilog / Verilator testbenches & NIST/RFC8439 KAT vectors
├── scripts/                             # Vivado 2024.2 batch TCL (build_vivado_m8.tcl), bit2bin.py, hook installer
├── firmware/                            # Signed-off g7615_m4_dual.bin, SHA256SUMS & Vivado timing/power reports
├── packages/
│   ├── kernel/zte-fpga-accel/           # Out-of-tree kmod-zte-fpga-accel (/dev/zte-fpga-crypto)
│   ├── net/zte-fpga-crypto/             # fpgactl CLI, SPI bitstream loader, procd init & boot KAT self-test
│   ├── net/prism-core-zte-fpga/         # prism-core-mihomo-fpga & prism-core-singbox-fpga packages
│   └── luci/
│       ├── luci-app-zte-fpga/           # LuCI FPGA Management Console (status, Mode A peers, live KAT, hot-reload)
│       └── luci-app-openclash-fpga/     # FPGA/SEC/NPU-integrated OpenClash with compact 4-tile telemetry panel
├── proxy-sdk/                           # Go hardware AEAD SDK (go-zx279133-sec & fpgacrypto)
├── patches/                             # Reproducible patches for mihomo-zte & sing-box-zte
├── zwrt-hooks/                          # Minimal opt-in hooks for fxfall/ZWRT (SPI mode=crypto & NNP RCU symbol)
└── docs/                                # Hardware reverse-engineering notes, roadmap & UHD silicon die renders
```

---

## Building From Source with Upstream `fxfall/ZWRT`

### 1. Apply minimal opt-in hooks & register the feed

```bash
git clone https://github.com/fxfall/ZWRT.git
git clone https://github.com/huah6571/zwrt-fpga-crypto-feed.git

# Apply 2 minimal opt-in kernel hooks (--check to dry-run, --revert to undo)
./zwrt-fpga-crypto-feed/scripts/apply-zwrt-hooks.sh --apply ./ZWRT

cd ZWRT
echo "src-link zte_fpga $(realpath ../zwrt-fpga-crypto-feed)" >> feeds.conf.default
./scripts/feeds update -a
./scripts/feeds install -a
```

### 2. Select target & packages in `make menuconfig`

```text
Target System   -> ZTE ZX279132/ZX279133 PON SoC
Target Profile  -> ZTE ZXHN G100  (or G7615 v1 / G7615A / G301 / HX5-FM1Pro)

Kernel modules  -> Network Devices         -> <*> kmod-zte-fpga-accel
ZTE             ->                         -> <*> zte-fpga-crypto
LuCI            -> 3. Applications         -> <*> luci-app-zte-fpga
LuCI            -> 3. Applications         -> <*> luci-app-openclash-fpga
Network         -> Routing and Redirection -> <*> prism-core-mihomo-fpga
Network         -> Routing and Redirection -> <*> prism-core-singbox-fpga
```

> **Note**: When building dedicated FPGA crypto firmware, uncheck `kmod-g7615-fttr`, `zte-fttrd`, and `luci-app-zte-fttr` so the FTTR daemon does not compete for the FPGA. On **ZTE G100**, keep `luci-app-sfp` enabled for 10G SFP+ cage management.

```bash
make defconfig
make -j$(nproc)
```

---

## Rebuilding the FPGA Bitstream (Vivado 2024.2)

```bash
# Run RTL behavioral & KAT verification (Icarus Verilog / Verilator)
make sim-m2   # AES-128/256-GCM & ChaCha20-Poly1305 NIST/RFC8439 KATs
make sim-m3   # Mode B 0x88B5 framing & 64 KiB continuation
make sim-m4   # Mode A 4-VLAN + Mode B dual-mode coexistence

# Run full Vivado 2024.2 synthesis, placement, routing & bitstream generation
source /tools/Xilinx/Vivado/2024.2/settings64.sh
vivado -mode batch -source scripts/build_vivado_m8.tcl
python3 scripts/bit2bin.py build/vivado_m8/g7615_m4_dual.bit firmware/g7615_m4_dual.bin
```

---

## Flashing, Operational Tips & CLI Reference

1. **Config-Preserving Sysupgrade**: Upgrading between releases of this suite supports standard LuCI / `sysupgrade -v` configuration preservation (`/etc/config/*` and `/etc/openclash/*` are retained). When flashing over stock OEM or a different partition layout for the first time, do **not** preserve settings (`sysupgrade -n`).
2. **OpenClash vs. Prism Mutual Exclusion**: Both `OpenClash` and `Prism` are pre-installed for convenience, and both bind ports `7890` / `9090`, DNS redirection, TUN interfaces, and FPGA key slots. **Enable only one proxy frontend at a time** (stop `Prism` before starting `OpenClash`, or vice versa).
3. **Bypassing LAN PCDN / NAS Devices in OpenClash**: To keep high-concurrency PCDN / PT / NAS hosts purely on hardware NPU FullCone NAT1 without passing through Mihomo:
   - Go to **OpenClash → Plugin Settings → DNS Settings**, switch **`*Redirect Local DNS Setting`** to **`Firewall Redirect`**, then open the **`Access Control`** tab to configure **`LAN Bypassed Mac List`** (Blacklist) or **`LAN Proxied Mac List`** (Whitelist).
4. **`fpgactl` Hardware Diagnostic Commands**:
   ```bash
   fpgactl status          # Human-readable link, register, block & AEAD counters
   fpgactl status-json     # Structured JSON telemetry used by LuCI & OpenClash
   fpgactl kat             # Non-disruptive hardware KAT self-test on reserved slot 511
   /etc/init.d/zte-fpga-crypto reload_bitstream   # Hitless live FPGA bitstream hot-reload
   ```

---

## Companion Repositories

- **[`huah6571/mihomo-zte`](https://github.com/huah6571/mihomo-zte)** — Mihomo (Clash.Meta) kernel adapted with `go-zx279133-sec` Triple-Engine (`Artix-7 FPGA + BTTL SEC + NPU`) AEAD/kTLS hardware offload and `/zxsec` live telemetry API.
- **[`huah6571/sing-box-zte`](https://github.com/huah6571/sing-box-zte)** — sing-box universal proxy core adapted with `go-zx279133-sec` Triple-Engine (`Artix-7 FPGA + BTTL SEC + NPU`) hardware offload.

## License

- RTL (`rtl/`, `sim/`), userspace tools (`zte-fpga-crypto`, `luci-app-zte-fpga`), and Go SDK (`proxy-sdk/`): **MIT License**.
- Linux kernel module (`kmod-zte-fpga-accel`): **GPL-2.0-only**.
- `luci-app-openclash-fpga` & `prism-core-zte-fpga`: **GPL-3.0-or-later** (following upstream OpenClash / Mihomo / sing-box).