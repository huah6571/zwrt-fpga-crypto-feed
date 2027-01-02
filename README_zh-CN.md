# ZWRT Artix-7 XC7A100T 双模硬件加解密加速 Feed (`zwrt-fpga-crypto-feed`)

<p align="left">
  <a href="README.md"><strong>English</strong></a> · <a href="README_zh-CN.md"><strong>简体中文</strong></a> · <a href="https://github.com/huah6571/zwrt-fpga-crypto-feed/releases/latest"><strong>📦 下载 6 款机型预编译完整刷机固件 (Latest Release)</strong></a>
</p>

<p align="left">
  <img src="https://img.shields.io/badge/FPGA-Xilinx%20Artix--7%20XC7A100T-0084c7?style=flat-square" alt="FPGA">
  <img src="https://img.shields.io/badge/SoC-ZTE%20ZX279132%20(ARM64)-10b981?style=flat-square" alt="SoC">
  <img src="https://img.shields.io/badge/SerDes-2500BASE--X%20(fpga0)-6366f1?style=flat-square" alt="SerDes">
  <img src="https://img.shields.io/badge/Vivado%202024.2-125%20%2F%20156.25%20MHz%20(1.05W)-059669?style=flat-square" alt="Vivado">
  <img src="https://img.shields.io/badge/客户端-OpenClash%20%26%20Prism-2563eb?style=flat-square" alt="Clients">
</p>

本项目是面向 [ZWRT](https://github.com/fxfall/ZWRT) / OpenWrt 的开源外部软件源（External Feed）与完整 **SystemVerilog RTL** 硬件工程：将中兴 **ZX279132** 万兆光猫主板上原本用于 FTTR 从光猫组网、平时闲置的 **Xilinx Artix-7 `XC7A100T-2FGG676`** 独立 FPGA 芯片，通过主板内部 **2500BASE-X (`XMAC0` / `fpga0`)** 高速 SerDes 总线重定义为 **125 MHz 双模硬件 AEAD 密码协处理器**，并与主控芯片内置的 **BTTL SEC** 硬件加密引擎及 **NPU** 网络处理器形成三擎协同加速架构。

---

## 核心特性

- **三擎硬件协同加速（`Artix-7 FPGA + BTTL SEC + NPU`）**：
  - **Xilinx Artix-7 `XC7A100T` (`fpga0`, 2500BASE-X)**：通过 `1 MiB` 零拷贝 `mmap` DMA 共享内存池（`Mode B 0x88B5`，500 个硬件 BRAM 密钥槽，支持高达 `64 KiB` 超大包跨帧分片续传）全硬件卸载 `ChaCha20-Poly1305`、`AES-128-GCM` 与 `AES-256-GCM`；同时支持 **零 CPU 介入** 的 4-VLAN NPU 硬件直通极速隧道（`Mode A 0x8100`，支持 `WireGuard Type-4` 与 `Shadowsocks-2022 UDP`）。
  - **ZX279132 BTTL SEC (`/dev/zx279133-sec`)**：4 路独立 PD 硬件队列、1024 会话槽、内核 `kTLS TX` 硬件卸载，与 FPGA 按动态负载 3:1 双引擎并发分流 AES-GCM。
  - **ZX279132 NPU (`/dev/nnp`)**：全锥形 NAT1（FullCone）硬件流表卸载与 `utun` 极速转发，国内直连与 P2P / PCDN 流量全程零 CPU 占用。
- **原生适配 OpenClash 与 Prism 双客户端**：
  - 内置 **`luci-app-openclash-fpga`**（深度适配三擎硬件加速的 OpenClash，概览页集成亮/暗多主题自适应的紧凑四宫格实时硬件遥测面板、专用内核保护锁与 Ruby 3.4 `RLIMIT_AS` 内存保护）以及无缝兼容原生 **`luci-app-prism`** 的 **`prism-core-{mihomo,singbox}-fpga`** 加速内核包。
- **不断流热重载比特流（Hitless Live Hot-Reload）**：
  - 内核驱动 `kmod-zte-fpga-accel` 内置 500 槽影子密钥表、`SUSPEND/RESUME` 原子排空栅栏与 `0x5a54e90c` 复位哨兵自动回放机制，配合用户态无缝回退软解密——即使在大流量下载中途在线热更新 FPGA 比特流或重启 FPGA 服务，代理长连接 **0 断流**。
- **100% 显式可选（Opt-In）且对 ZWRT 主线零侵入**：
  - 独立树外内核模块通过极简 RCU 安全符号 `nnp_fpga_ext.h` 对接，不开启时完整保留上游默认 `mode=olt` 与 FTTR 行为。
  - **光口物理级安全隔离**：RTL 顶层完全未例化下行 FTTR 光模块收发器（**GTP Bank 213 `0 bits / 0 wires`**），绝不触发下行激光器。

---

## 支持设备矩阵与预编译固件下载

以下 **6 款搭载 SRAM FPGA 的 ZX279132 光猫机型** 完整刷机固件（均已彻底剥离冗余 FTTR 服务，默认集成 **PON 光口接入、Mesh 组网、IPTV 专网、ZTE 智能 NPU SQM、UPnP、DDNS、KMS 服务器、OpenClash、Prism 与 FPGA 硬件加速控制台**）已在 **[GitHub Releases (Latest)](https://github.com/huah6571/zwrt-fpga-crypto-feed/releases/latest)** 发布：

| 设备型号 | 编译 Target | 内存 / 闪存 | 硬件接口与专属特性 | Release 固件文件名前缀 |
|---|---|---|---|---|
| **中兴 ZXHN G100** | `zte_g100` | 1 GB / NAND | 10G PON + **10G SFP+ 万兆口 (`eth0`)** + 2.5G + 千兆 + Wi-Fi 6；**完整保留 `luci-app-sfp` 光模块管理** | `zwrt-zx279132-zte_g100-fpga-openclash-*` |
| **中兴 ZXHN G7615 v1** | `zte_g7615` | 512 MB / NAND | 10G PON + 2.5G 网口 + 3× 千兆 + AX3000 Wi-Fi 6（`syzygy` 分区） | `zwrt-zx279132-zte_g7615v1-syzygy-fpga-openclash-*` |
| **中兴 ZXHN G7615A** | `zte_g7615a` | 512 MB / NAND | 10G PON + 2.5G 网口 + 3× 千兆 + Wi-Fi 6（`syzygy` 分区） | `zwrt-zx279132-zte_g7615a-syzygy-fpga-openclash-*` |
| **中兴 ZXHN G301** | `zte_g301` | 512 MB / NAND | 政企/家庭融合 PON 网关（`syzygy` 分区） | `zwrt-zx279132-zte_g301-syzygy-fpga-openclash-*` |
| **中兴 HX5-FM1Pro** | `zte_hx5_fm1pro` | 512 MB / NAND | 中兴原厂分区布局版（`oem_layout`） | `zwrt-zx279132-zte_hx5_fm1pro-oem_layout-fpga-openclash-*` |
| **中移铁通 CMDC HX5-FM1Pro** | `cmdc_hx5-fm1pro` | 512 MB / NAND | 中国移动定制版（`syzygy` 分区） | `zwrt-zx279132-cmdc_hx5-fm1pro-syzygy-fpga-openclash-*` |

> [!WARNING]
> **硬件芯片批次兼容性说明（Xilinx `XC7A100T` vs. 紫光同创 Pango `PG2L100H` / `PG2L50H`）**
> - **直接支持加速**：主板搭载 **Xilinx Artix-7 `XC7A100T-2FGG676`** 的机器（原厂系统加载 `fpga_firmware.bin`）。
> - **紫光同创批次自动安全待机**：部分后期降本批次改用 **紫光同创 Logos-2 `PG2L100H` / `PG2L50H`**（原厂加载 `fpga_firmware_zg*.bin`），两家 FPGA 比特流二进制不通用。本固件加载器内置 Xilinx 同步字（`0xAA995566`）、`XC7A100T` IDCODE（`0x03631093`）与 `0x88B6` 链路存活多重校验：在紫光批次机器刷入后会自动将 `fpga0` 置入低功耗安全 `standby` 状态，**系统绝不报错或死机，且会自动无感回落至 BTTL SEC + NPU 硬件加速正常使用**。仓库内 `rtl/{crypto,mode_a,mode_b,ctrl}/` 全部采用厂商无关的标准 SystemVerilog 编写，仅需在紫光 PDS 工具中适配 `rtl/phy/` SerDes 与引脚约束即可移植。

---

## 系统数据流与 FPGA 硅片架构

```mermaid
flowchart LR
    subgraph LAN_WAN["局域网 LAN / 10G PON / 10G SFP+"]
        Ingress["入站 / 出站报文"]
    end

    subgraph SoC["中兴 ZX279132 四核 Cortex-A53 主控"]
        NPU["ZX279132 NPU\n(硬件流表 NAT1 + utun 快转)"]
        Proxy["mihomo-zte / sing-box-zte\n(go-zx279133-sec 智能调度器)"]
        SEC["BTTL SEC 密码引擎\n(4 PD 队列 · 1024 会话 · kTLS TX)"]
        KMOD["kmod-zte-fpga-accel\n(1 MiB mmap Arena · 500 影子密钥)"]
    end

    subgraph FPGA["Xilinx Artix-7 XC7A100T-2FGG676 (整片功耗 1.05 W)"]
        PHY["GTP Bank 216 Ch0\n2500BASE-X PCS/PMA + MAC (156.25 MHz)"]
        FE["EtherType 硬件分流器\n0x88B5 Mode B | 0x8100 Mode A | 0x88B6 管理"]
        AEAD["125 MHz AEAD 密码阵列\n6 路 AES-GCM + 2 路 ChaCha20 + 82-DSP Poly1305\n512 槽 BRAM 密钥表 + 16 槽乱序重排环"]
    end

    Ingress <--> NPU
    NPU <-->|"代理流量"| Proxy
    NPU <-->|"Mode A 0x8100 零 CPU 硬件隧道"| PHY
    Proxy <-->|"AES-GCM / kTLS"| SEC
    Proxy <-->|"零拷贝批量 ioctl"| KMOD
    KMOD <-->|"2.5 Gbps XMAC0 (fpga0)"| PHY
    PHY <--> FE <--> AEAD
```

### Vivado 2024.2 物理实现签核参数（`firmware/g7615_m4_dual.bin`）

| 指标项 | Vivado 2024.2 布局布线后实测值 |
|---|---|
| **目标硅片型号** | `xc7a100tfgg676-2`（裸二进制比特流 `3,825,788` 字节） |
| **时序收敛（68,325 个时序端点）** | **`0` 违例** · `crypto_clk` **125.00 MHz** (WNS `0.000 ns`) · `line_clk` **156.25 MHz** (WNS `+0.305 ns`) · `init_clk` **125.00 MHz** (WNS `+2.803 ns`) |
| **逻辑与存储资源占用** | LUT `31,566 / 63,400` (**49.79%**) · 触发器 `27,275 / 126,800` (**21.51%**) · BRAM `51.5 / 135` (**38.15%**) · DSP48E1 `82 / 240` (**34.17%**) |
| **物理布线与 DRC 检查** | `56,337` 条网络 · `890,468` 个 PIP 开关 · `349,450` 段金属连线 · `0` 重叠 · `0` DRC 错误 |
| **片上功耗评估** | **总功耗 1.053 W**（动态功耗 `0.955 W` + 静态功耗 `0.098 W`，配原机散热片温升极低） |
| **比特流 SHA-256** | `f2fece9835b767c063dc9764ccf56e78bf05c421918817c89662ac3171c11654` |

| 全芯片单元布局图 (`3200×3360`) | 全芯片真实金属走线图 (`349,450` 段连线) | 右上核心密码阵列高清放大 (`26 px/Tile`) |
|---|---|---|
| ![Placement](docs/images/xc7a100t_m8_silicon_placement.png) | ![Routing](docs/images/xc7a100t_m8_silicon_routing.png) | ![Core Zoom](docs/images/xc7a100t_m8_core_zoom.png) |

### 真机 2.5G 口端到端科学上网实测吞吐量

| 加密算法 | FPGA 核心流水线吞吐上限 | `mihomo-zte` 实测（大包 / 小包） | `sing-box-zte` 实测（大包 / 小包） |
|---|---|---|---|
| **AES-128-GCM** | `1,820+ Mbps` | **~1,150 Mbps** / ~460 Mbps | **~1,210 Mbps** / ~490 Mbps |
| **AES-256-GCM** | `1,420+ Mbps` | **~1,060 Mbps** / ~440 Mbps | **~1,120 Mbps** / ~470 Mbps |
| **ChaCha20-Poly1305** | `1,200+ Mbps` | **~980 Mbps** / ~410 Mbps | **~1,040 Mbps** / ~435 Mbps |
| **Mode A 极速硬件隧道** | `2,350+ Mbps`（2.5G 线速） | **~2,200+ Mbps**（0% CPU，NPU+FPGA 直通） | **~2,200+ Mbps**（0% CPU，NPU+FPGA 直通） |

---

## 仓库目录结构

```text
zwrt-fpga-crypto-feed/
├── rtl/                                 # 完整开源 SystemVerilog RTL 硬件源码
│   ├── phy/                             # Artix-7 GTP Bank 216 2500BASE-X PCS/PMA 与 16-bit MAC
│   ├── crypto/                          # 循环展开 AES-128/256-GCM、4× GHASH、ChaCha20、82-DSP Poly1305
│   ├── mode_a/                          # 4-VLAN NPU 零 CPU WireGuard / SS-2022 硬件隧道引擎
│   ├── mode_b/                          # 0x88B5 多作业批处理解析器、16 槽乱序重排环与 64 KiB 续传状态机
│   ├── ctrl/                            # 0x88B6 管理寄存器组、512 槽 BRAM 密钥表与 511 号槽硬件 KAT 自检
│   └── top/                             # M1~M4 各阶段顶层模块 (g7615_m4_dual_top.sv)
├── sim/                                 # Icarus Verilog / Verilator 仿真测试平台与 NIST/RFC8439 测试向量
├── scripts/                             # Vivado 2024.2 一键综合布线脚本 (build_vivado_m8.tcl)、bit2bin 与钩子安装器
├── firmware/                            # 已签核比特流 g7615_m4_dual.bin、SHA256SUMS 及 Vivado 时序/资源报告
├── packages/
│   ├── kernel/zte-fpga-accel/           # 树外内核驱动 kmod-zte-fpga-accel (/dev/zte-fpga-crypto)
│   ├── net/zte-fpga-crypto/             # fpgactl 管理工具、SPI 加载器、自启动服务与开机 KAT 自检
│   ├── net/prism-core-zte-fpga/         # prism-core-mihomo-fpga 与 prism-core-singbox-fpga 加速内核包
│   └── luci/
│       ├── luci-app-zte-fpga/           # LuCI「FPGA 硬件加速」管理控制台（状态监控、Mode A 对端、在线自检/热重载）
│       └── luci-app-openclash-fpga/     # 深度适配三擎硬件加速与紧凑四宫格遥测面板的 OpenClash
├── proxy-sdk/                           # Go 语言硬件 AEAD 加速 SDK (go-zx279133-sec & fpgacrypto)
├── patches/                             # mihomo-zte 与 sing-box-zte 完整可复现适配补丁
├── zwrt-hooks/                          # 针对 fxfall/ZWRT 的两处极简可选内核钩子补丁
└── docs/                                # 硬件逆向参数文档、演进路线图与超清硅片布局布线渲染图
```

---

## 从源码集成至上游 `fxfall/ZWRT` 编译固件

### 1. 克隆仓库并打入极简可选内核钩子

```bash
git clone https://github.com/fxfall/ZWRT.git
git clone https://github.com/huah6571/zwrt-fpga-crypto-feed.git

# 应用 2 个极简可选内核钩子（可用 --check 预检，--revert 一键回滚）
./zwrt-fpga-crypto-feed/scripts/apply-zwrt-hooks.sh --apply ./ZWRT

cd ZWRT
echo "src-link zte_fpga $(realpath ../zwrt-fpga-crypto-feed)" >> feeds.conf.default
./scripts/feeds update -a
./scripts/feeds install -a
```

### 2. 在 `make menuconfig` 中勾选目标机型与 FPGA 加速套件

```text
Target System   -> ZTE ZX279132/ZX279133 PON SoC
Target Profile  -> ZTE ZXHN G100  （或 G7615 v1 / G7615A / G301 / HX5-FM1Pro）

Kernel modules  -> Network Devices         -> <*> kmod-zte-fpga-accel
ZTE             ->                         -> <*> zte-fpga-crypto
LuCI            -> 3. Applications         -> <*> luci-app-zte-fpga
LuCI            -> 3. Applications         -> <*> luci-app-openclash-fpga
Network         -> Routing and Redirection -> <*> prism-core-mihomo-fpga
Network         -> Routing and Redirection -> <*> prism-core-singbox-fpga
```

> **编译提示**：制作 FPGA 加速专用固件时，请取消勾选 `kmod-g7615-fttr`、`zte-fttrd` 与 `luci-app-zte-fttr` 以免原厂 FTTR 服务抢占 FPGA；编译 **`ZTE G100`** 时请保留勾选 **`luci-app-sfp`** 以支持 10G SFP+ 万兆光模块管理。

```bash
make defconfig
make -j$(nproc)
```

---

## 从开源 RTL 重新综合生成 FPGA 比特流（Vivado 2024.2）

```bash
# 运行 RTL 行为级仿真与标准向量校验（Icarus Verilog / Verilator）
make sim-m2   # AES-128/256-GCM 与 ChaCha20-Poly1305 NIST/RFC8439 标准向量自检
make sim-m3   # Mode B 0x88B5 批量帧与 64 KiB 跨帧分片续传压测
make sim-m4   # Mode A 4-VLAN 硬件隧道 + Mode B 双模并发压测

# 使用 Xilinx Vivado 2024.2 一键综合、布局布线并导出裸二进制比特流
source /tools/Xilinx/Vivado/2024.2/settings64.sh
vivado -mode batch -source scripts/build_vivado_m8.tcl
python3 scripts/bit2bin.py build/vivado_m8/g7615_m4_dual.bit firmware/g7615_m4_dual.bin
```

---

## 刷机、升级与实战使用指南

1. **保留配置升级说明**：同套固件版本迭代可直接在 LuCI「系统 → 备份与升级」勾选 **保留当前配置**（或 `sysupgrade -v`）平滑升级，`/etc/config/*` 与 `/etc/openclash/*` 订阅及节点配置均完整保留。首次从原厂固件或不同分区表固件刷入时，**切勿保留配置**（`sysupgrade -n`）。
2. **`OpenClash` 与 `Prism` 请勿同时开启**：固件同时预装了 `OpenClash` 与 `Prism` 供自由选择，但两者底层均运行代理内核并占用 `7890` / `9090` 端口、DNS 劫持、TUN 虚拟网卡及 FPGA 密钥槽。**同一时刻请仅启用其中一个**（开启 OpenClash 前请先在「服务 → Prism」中停用保存，反之亦然）。
3. **家有 PCDN / NAS / PT 设备的绕过技巧（强烈推荐）**：若局域网内挂有高并发 PCDN 跑量盒子或 PT 下载机，建议将其排除出透明代理以满速直通中兴 NPU 硬件全锥形 NAT1：
   - 进入 **「服务 → OpenClash → 插件设置 → DNS 设置」**，将标红的 **`*本地 DNS 劫持`** 切换为 **`使用防火墙转发`**；
   - 切到 **「访问控制」** 标签页，即可显示 **`局域网访问控制模式`**，选「黑名单模式」并在 **`不走代理的局域网设备 Mac / IP`** 中填入你的 PCDN 设备 MAC 与 IP。
4. **`fpgactl` 常用硬件诊断命令**：
   ```bash
   fpgactl status          # 查看 SerDes 链路、固件版本、AES/ChaCha 块计数与 AEAD 吞吐统计
   fpgactl status-json     # 输出供 LuCI 与 OpenClash 调用的结构化 JSON 状态
   fpgactl kat             # 在预留 511 号槽执行无损硬件全算法 KAT 自检（不影响在线流量）
   /etc/init.d/zte-fpga-crypto reload_bitstream   # 在线不断流热重载 FPGA 比特流
   ```

---

## 配套开源仓库

- **[`huah6571/mihomo-zte`](https://github.com/huah6571/mihomo-zte)** — 集成 `go-zx279133-sec` 三擎硬件加速（`Artix-7 FPGA + BTTL SEC + NPU`）与 `/zxsec` 实时硬件遥测接口的 Mihomo (Clash.Meta) 内核源码。
- **[`huah6571/sing-box-zte`](https://github.com/huah6571/sing-box-zte)** — 集成 `go-zx279133-sec` 三擎硬件加速（`Artix-7 FPGA + BTTL SEC + NPU`）的 sing-box 通用代理内核源码。

## 开源许可协议

- FPGA RTL 硬件源码（`rtl/`、`sim/`）、用户态工具与管理界面（`zte-fpga-crypto`、`luci-app-zte-fpga`）及 Go SDK（`proxy-sdk/`）：**MIT License**。
- Linux 内核驱动模块（`kmod-zte-fpga-accel`）：**GPL-2.0-only**。
- `luci-app-openclash-fpga` 与 `prism-core-zte-fpga`：**GPL-3.0-or-later**（遵循上游 OpenClash / Mihomo / sing-box 协议）。