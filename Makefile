PART         ?= xc7a100tfgg676-1
OPENXC7_DIR  ?= /opt/openxc7
PRJXRAY_DB   ?= $(OPENXC7_DIR)/share/nextpnr/prjxray-db
CHIPDB       ?= $(OPENXC7_DIR)/chipdb/chipdb-xc7a100t.bin
BUILD_DIR    ?= build
XDC          ?= rtl/phy/g7615_fgg676.xdc
M2_XDC       ?= rtl/phy/g7615_m2_fgg676.xdc
M3_XDC       ?= rtl/phy/g7615_m3_fgg676.xdc
M4_XDC       ?= rtl/phy/g7615_m4_fgg676.xdc
PASSIVE_FASM ?= rtl/phy/g7615_passive_pads.fasm

YOSYS         ?= $(OPENXC7_DIR)/bin/yosys
NEXTPNR       ?= $(OPENXC7_DIR)/bin/nextpnr-himbaechel
FASM2FRAMES   ?= $(OPENXC7_DIR)/venv/bin/fasm2frames
XC7FRAMES2BIT ?= $(OPENXC7_DIR)/bin/xc7frames2bit

CC_X86   ?= gcc
CC_ARM64 ?= aarch64-linux-gnu-gcc
CFLAGS   ?= -O2 -Wall -Wextra -Werror

M1_SIM_SRCS = \
	rtl/phy/crc32_eth16.sv \
	rtl/phy/eth_mac_2500.sv \
	rtl/ctrl/ctrl_regs.sv \
	rtl/ctrl/m1_frame_engine.sv \
	sim/tb_m1_loopback.sv

M1_SYN_SRCS = \
	rtl/phy/gtp_startup.sv \
	rtl/phy/gtp_rx_guard.sv \
	rtl/phy/pcs_2500basex_idle.sv \
	rtl/phy/gtp_2500basex_phy.sv \
	rtl/phy/crc32_eth16.sv \
	rtl/phy/eth_mac_2500.sv \
	rtl/ctrl/ctrl_regs.sv \
	rtl/ctrl/m1_frame_engine.sv \
	rtl/top/g7615_m1_loopback_top.sv

AES_SRCS = \
	rtl/crypto/aes_sbox.sv \
	rtl/crypto/aes_keyexp.sv \
	rtl/crypto/aes_core.sv \
	rtl/crypto/ghash_core.sv \
	rtl/crypto/aes_gcm_core.sv

CHACHA_SRCS = \
	rtl/crypto/chacha20_core.sv \
	rtl/crypto/poly1305_core.sv \
	rtl/crypto/chacha20_poly1305_core.sv

M2_CRYPTO_SRCS = \
	$(AES_SRCS) \
	$(CHACHA_SRCS) \
	rtl/crypto/aead_engine.sv \
	rtl/ctrl/key_table.sv \
	rtl/ctrl/m2_ctrl_regs.sv

M2_SYN_SRCS = \
	rtl/phy/gtp_startup.sv \
	rtl/phy/gtp_rx_guard.sv \
	rtl/phy/pcs_2500basex_idle.sv \
	rtl/phy/gtp_2500basex_phy.sv \
	rtl/phy/crc32_eth16.sv \
	rtl/phy/eth_mac_2500.sv \
	rtl/ctrl/m1_frame_engine.sv \
	rtl/ctrl/m2_crypto_cdc.sv \
	$(M2_CRYPTO_SRCS) \
	rtl/top/g7615_m2_crypto_top.sv

M3_SIM_SRCS = \
	$(AES_SRCS) \
	$(CHACHA_SRCS) \
	rtl/crypto/aead_engine.sv \
	rtl/ctrl/key_table.sv \
	rtl/ctrl/m2_crypto_cdc.sv \
	rtl/ctrl/m3_ctrl_regs.sv \
	rtl/ctrl/m3_frame_engine.sv \
	rtl/mode_b/mode_b_cdc_ring.sv \
	rtl/mode_b/mode_b_reorder_ring.sv \
	rtl/mode_b/aead_arbiter.sv \
	rtl/mode_b/mode_b_engine.sv \
	rtl/phy/crc32_eth16.sv \
	rtl/phy/eth_mac_2500.sv

M3_SYN_SRCS = \
	rtl/phy/gtp_startup.sv \
	rtl/phy/gtp_rx_guard.sv \
	rtl/phy/pcs_2500basex_idle.sv \
	rtl/phy/gtp_2500basex_phy.sv \
	$(M3_SIM_SRCS) \
	rtl/top/g7615_m3_modeb_top.sv

M4_CORE_SRCS = \
	$(AES_SRCS) \
	$(CHACHA_SRCS) \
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
	rtl/phy/crc32_eth16.sv \
	rtl/phy/eth_mac_2500.sv

M4_SIM_SRCS = \
	$(M4_CORE_SRCS) \
	rtl/ctrl/spi_slave_regs.sv

M4_SYN_SRCS = \
	rtl/phy/gtp_startup.sv \
	rtl/phy/gtp_rx_guard.sv \
	rtl/phy/pcs_2500basex_idle.sv \
	rtl/phy/gtp_2500basex_phy.sv \
	$(M4_CORE_SRCS) \
	rtl/top/g7615_m4_dual_top.sv

.PHONY: all sim-sanity bit-sanity sim-m1 bit-m1 sim-m2 bit-m2 sim-m3 bit-m3 sim-m4 bit-m4 host-x86 host-arm64 go-sdk clean

all: sim-sanity bit-sanity sim-m1 bit-m1 sim-m2 bit-m2 host-x86 host-arm64

sim-sanity:
	@mkdir -p $(BUILD_DIR)/sim
	iverilog -g2012 -o $(BUILD_DIR)/sim/tb_sanity sim/sanity_counter.sv sim/tb_sanity.sv
	vvp $(BUILD_DIR)/sim/tb_sanity
	verilator --binary --timing --sv -Wall -Wno-DECLFILENAME \
		-Mdir $(BUILD_DIR)/verilator_sanity \
		--top-module tb_sanity \
		sim/sanity_counter.sv sim/tb_sanity.sv
	$(BUILD_DIR)/verilator_sanity/Vtb_sanity

bit-sanity:
	@mkdir -p $(BUILD_DIR)/sanity
	printf 'read_verilog -sv rtl/top/sanity_top.sv\nsynth_xilinx -flatten -top sanity_top -family xc7 -json %s/sanity.json\ncheck -assert\n' "$(BUILD_DIR)/sanity" > $(BUILD_DIR)/sanity/sanity.ys
	$(YOSYS) -q -s $(BUILD_DIR)/sanity/sanity.ys
	$(NEXTPNR) \
		--chipdb $(CHIPDB) \
		--device $(PART) \
		--json $(BUILD_DIR)/sanity/sanity.json \
		--report $(BUILD_DIR)/sanity/sanity.rpt \
		-o xdc=$(XDC) \
		-o fasm=$(BUILD_DIR)/sanity/sanity.raw.fasm \
		--freq 156.25 \
		--seed 1
	cat $(BUILD_DIR)/sanity/sanity.raw.fasm $(PASSIVE_FASM) > $(BUILD_DIR)/sanity/sanity.fasm
	$(FASM2FRAMES) --db-root $(PRJXRAY_DB)/artix7 --part $(PART) \
		$(BUILD_DIR)/sanity/sanity.fasm $(BUILD_DIR)/sanity/sanity.frames
	$(XC7FRAMES2BIT) --part_name $(PART) \
		--part_file $(PRJXRAY_DB)/artix7/$(PART)/part.yaml \
		--frm_file $(BUILD_DIR)/sanity/sanity.frames \
		--output_file $(BUILD_DIR)/sanity/sanity.bit
	python3 scripts/bit2bin.py $(BUILD_DIR)/sanity/sanity.bit $(BUILD_DIR)/sanity/sanity.bin

sim-m1:
	@mkdir -p $(BUILD_DIR)/sim
	iverilog -g2012 -Wall -o $(BUILD_DIR)/sim/tb_m1_loopback $(M1_SIM_SRCS)
	vvp $(BUILD_DIR)/sim/tb_m1_loopback
	verilator --binary --timing --sv -Wall -Wno-DECLFILENAME \
		-Mdir $(BUILD_DIR)/verilator_m1 \
		--top-module tb_m1_loopback \
		$(M1_SIM_SRCS)
	$(BUILD_DIR)/verilator_m1/Vtb_m1_loopback

bit-m1:
	@mkdir -p $(BUILD_DIR)/m1
	printf 'read_verilog -sv %s\nsynth_xilinx -flatten -top g7615_m1_loopback_top -family xc7 -json %s/g7615_m1_loopback.json\ncheck -assert\n' "$(M1_SYN_SRCS)" "$(BUILD_DIR)/m1" > $(BUILD_DIR)/m1/m1.ys
	$(YOSYS) -q -s $(BUILD_DIR)/m1/m1.ys
	$(NEXTPNR) \
		--chipdb $(CHIPDB) \
		--device $(PART) \
		--json $(BUILD_DIR)/m1/g7615_m1_loopback.json \
		--report $(BUILD_DIR)/m1/g7615_m1_loopback.rpt \
		-o xdc=$(XDC) \
		-o fasm=$(BUILD_DIR)/m1/g7615_m1_loopback.raw.fasm \
		--freq 156.25 \
		--seed 1
	cat $(BUILD_DIR)/m1/g7615_m1_loopback.raw.fasm $(PASSIVE_FASM) > $(BUILD_DIR)/m1/g7615_m1_loopback.fasm
	$(FASM2FRAMES) --db-root $(PRJXRAY_DB)/artix7 --part $(PART) \
		$(BUILD_DIR)/m1/g7615_m1_loopback.fasm $(BUILD_DIR)/m1/g7615_m1_loopback.frames
	$(XC7FRAMES2BIT) --part_name $(PART) \
		--part_file $(PRJXRAY_DB)/artix7/$(PART)/part.yaml \
		--frm_file $(BUILD_DIR)/m1/g7615_m1_loopback.frames \
		--output_file $(BUILD_DIR)/m1/g7615_m1_loopback.bit
	python3 scripts/bit2bin.py $(BUILD_DIR)/m1/g7615_m1_loopback.bit $(BUILD_DIR)/m1/g7615_m1_loopback.bin

sim-m2:
	@mkdir -p $(BUILD_DIR)/sim
	/usr/bin/python3 scripts/gen_m2_kats.py
	iverilog -g2012 -Wall -o $(BUILD_DIR)/sim/tb_aes_gcm $(AES_SRCS) sim/tb_aes_gcm.sv
	vvp $(BUILD_DIR)/sim/tb_aes_gcm
	verilator --binary --timing --sv -Wall -Wno-DECLFILENAME \
		-Mdir $(BUILD_DIR)/verilator_aes_gcm --top-module tb_aes_gcm \
		$(AES_SRCS) sim/tb_aes_gcm.sv
	$(BUILD_DIR)/verilator_aes_gcm/Vtb_aes_gcm
	iverilog -g2012 -Wall -o $(BUILD_DIR)/sim/tb_chacha_poly $(CHACHA_SRCS) sim/tb_chacha_poly.sv
	vvp $(BUILD_DIR)/sim/tb_chacha_poly
	verilator --binary --timing --sv -Wall -Wno-DECLFILENAME \
		-Mdir $(BUILD_DIR)/verilator_chacha_poly --top-module tb_chacha_poly \
		$(CHACHA_SRCS) sim/tb_chacha_poly.sv
	$(BUILD_DIR)/verilator_chacha_poly/Vtb_chacha_poly
	iverilog -g2012 -Wall -o $(BUILD_DIR)/sim/tb_m2_aead $(M2_CRYPTO_SRCS) sim/tb_m2_aead.sv
	vvp $(BUILD_DIR)/sim/tb_m2_aead
	verilator --binary --timing --sv -Wall -Wno-DECLFILENAME \
		-Mdir $(BUILD_DIR)/verilator_m2_aead --top-module tb_m2_aead \
		$(M2_CRYPTO_SRCS) sim/tb_m2_aead.sv
	$(BUILD_DIR)/verilator_m2_aead/Vtb_m2_aead
	iverilog -g2012 -Wall -o $(BUILD_DIR)/sim/tb_m2_cdc $(M2_CRYPTO_SRCS) rtl/ctrl/m2_crypto_cdc.sv sim/tb_m2_cdc.sv
	vvp $(BUILD_DIR)/sim/tb_m2_cdc
	verilator --binary --timing --sv -Wall -Wno-DECLFILENAME \
		-Mdir $(BUILD_DIR)/verilator_m2_cdc --top-module tb_m2_cdc \
		$(M2_CRYPTO_SRCS) rtl/ctrl/m2_crypto_cdc.sv sim/tb_m2_cdc.sv
	$(BUILD_DIR)/verilator_m2_cdc/Vtb_m2_cdc

bit-m2:
	@mkdir -p $(BUILD_DIR)/m2
	printf 'read_verilog -sv %s\nsynth_xilinx -flatten -top g7615_m2_crypto_top -family xc7 -json %s/g7615_m2_crypto.json\ncheck -assert\n' "$(M2_SYN_SRCS)" "$(BUILD_DIR)/m2" > $(BUILD_DIR)/m2/m2.ys
	$(YOSYS) -q -s $(BUILD_DIR)/m2/m2.ys
	$(NEXTPNR) \
		--threads 8 \
		--chipdb $(CHIPDB) \
		--device $(PART) \
		--json $(BUILD_DIR)/m2/g7615_m2_crypto.json \
		--report $(BUILD_DIR)/m2/g7615_m2_crypto.rpt \
		-o xdc=$(M2_XDC) \
		-o fasm=$(BUILD_DIR)/m2/g7615_m2_crypto.raw.fasm \
		--ignore-rel-clk \
		--freq 156.25 \
		--seed 4 \
		--placer-heap-beta 0.57 \
		--placer-heap-congestion-spread \
		--placer-heap-congestion-weight 1.1 \
		--placer-heap-timingweight 40 \
		--router2-slack-order \
		--router2-bb-budget
	cat $(BUILD_DIR)/m2/g7615_m2_crypto.raw.fasm $(PASSIVE_FASM) > $(BUILD_DIR)/m2/g7615_m2_crypto.fasm
	$(FASM2FRAMES) --db-root $(PRJXRAY_DB)/artix7 --part $(PART) \
		$(BUILD_DIR)/m2/g7615_m2_crypto.fasm $(BUILD_DIR)/m2/g7615_m2_crypto.frames
	$(XC7FRAMES2BIT) --part_name $(PART) \
		--part_file $(PRJXRAY_DB)/artix7/$(PART)/part.yaml \
		--frm_file $(BUILD_DIR)/m2/g7615_m2_crypto.frames \
		--output_file $(BUILD_DIR)/m2/g7615_m2_crypto.bit
	python3 scripts/bit2bin.py $(BUILD_DIR)/m2/g7615_m2_crypto.bit $(BUILD_DIR)/m2/g7615_m2_crypto.bin

host-x86:
	@mkdir -p $(BUILD_DIR)/host-x86
	$(CC_X86) $(CFLAGS) -o $(BUILD_DIR)/host-x86/fpga-load host/fpga-load.c
	$(CC_X86) $(CFLAGS) -o $(BUILD_DIR)/host-x86/fpgactl   host/fpgactl.c

host-arm64:
	@mkdir -p $(BUILD_DIR)/host-arm64
	$(CC_ARM64) $(CFLAGS) -static -o $(BUILD_DIR)/host-arm64/fpga-load host/fpga-load.c
	$(CC_ARM64) $(CFLAGS) -static -o $(BUILD_DIR)/host-arm64/fpgactl   host/fpgactl.c

clean:
	rm -rf $(BUILD_DIR)

sim-m3:
	@mkdir -p $(BUILD_DIR)/sim
	/usr/bin/python3 scripts/gen_m3_vectors.py
	iverilog -g2012 -Wall -o $(BUILD_DIR)/sim/tb_m3_modeb $(M3_SIM_SRCS) sim/tb_m3_modeb.sv
	vvp $(BUILD_DIR)/sim/tb_m3_modeb
	verilator --binary --timing --sv -Wall -Wno-DECLFILENAME \
		-Mdir $(BUILD_DIR)/verilator_m3 --top-module tb_m3_modeb \
		$(M3_SIM_SRCS) sim/tb_m3_modeb.sv
	$(BUILD_DIR)/verilator_m3/Vtb_m3_modeb

bit-m3:
	@mkdir -p $(BUILD_DIR)/m3
	printf 'read_verilog -sv %s\nsynth_xilinx -flatten -top g7615_m3_modeb_top -family xc7 -json %s/g7615_m3_modeb.json\ncheck -assert\n' "$(M3_SYN_SRCS)" "$(BUILD_DIR)/m3" > $(BUILD_DIR)/m3/m3.ys
	$(YOSYS) -q -s $(BUILD_DIR)/m3/m3.ys
	$(NEXTPNR) \
		--threads 8 \
		--chipdb $(CHIPDB) \
		--device $(PART) \
		--json $(BUILD_DIR)/m3/g7615_m3_modeb.json \
		--report $(BUILD_DIR)/m3/g7615_m3_modeb.rpt \
		-o xdc=$(M3_XDC) \
		-o fasm=$(BUILD_DIR)/m3/g7615_m3_modeb.raw.fasm \
		--ignore-rel-clk \
		--freq 156.25 \
		--seed 8 \
		--placer-heap-beta 0.58 \
		--placer-heap-congestion-spread \
		--placer-heap-congestion-weight 1.05 \
		--placer-heap-timingweight 50 \
		--router2-slack-order \
		--router2-bb-budget
	cat $(BUILD_DIR)/m3/g7615_m3_modeb.raw.fasm $(PASSIVE_FASM) > $(BUILD_DIR)/m3/g7615_m3_modeb.fasm
	$(FASM2FRAMES) --db-root $(PRJXRAY_DB)/artix7 --part $(PART) \
		$(BUILD_DIR)/m3/g7615_m3_modeb.fasm $(BUILD_DIR)/m3/g7615_m3_modeb.frames
	$(XC7FRAMES2BIT) --part_name $(PART) \
		--part_file $(PRJXRAY_DB)/artix7/$(PART)/part.yaml \
		--frm_file $(BUILD_DIR)/m3/g7615_m3_modeb.frames \
		--output_file $(BUILD_DIR)/m3/g7615_m3_modeb.bit
	python3 scripts/bit2bin.py $(BUILD_DIR)/m3/g7615_m3_modeb.bit $(BUILD_DIR)/m3/g7615_m3_modeb.bin

go-sdk:
	@mkdir -p $(BUILD_DIR)/host-x86 $(BUILD_DIR)/host-arm64
	cd proxy-sdk/go/fpgacrypto && GOPROXY=off go test -v -race ./...
	cd proxy-sdk/go/fpgacrypto && GOPROXY=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ../../../$(BUILD_DIR)/host-x86/fpgacrypto-demo ./cmd/fpgacrypto-demo
	cd proxy-sdk/go/fpgacrypto && GOPROXY=off CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o ../../../$(BUILD_DIR)/host-arm64/fpgacrypto-demo ./cmd/fpgacrypto-demo

sim-m4:
	@mkdir -p $(BUILD_DIR)/sim
	/usr/bin/python3 scripts/gen_m3_vectors.py
	/usr/bin/python3 scripts/gen_m4_vectors.py
	iverilog -g2012 -Wall -o $(BUILD_DIR)/sim/tb_m4_dual $(M4_SIM_SRCS) sim/tb_m4_dual.sv
	vvp $(BUILD_DIR)/sim/tb_m4_dual
	verilator --binary --timing --sv -Wall -Wno-DECLFILENAME \
		-Mdir $(BUILD_DIR)/verilator_m4 --top-module tb_m4_dual \
		$(M4_SIM_SRCS) sim/tb_m4_dual.sv
	$(BUILD_DIR)/verilator_m4/Vtb_m4_dual

bit-m4:
	@mkdir -p $(BUILD_DIR)/m4
	printf 'read_verilog -sv %s\nsynth_xilinx -flatten -top g7615_m4_dual_top -family xc7 -json %s/g7615_m4_dual.json\ncheck -assert\n' "$(M4_SYN_SRCS)" "$(BUILD_DIR)/m4" > $(BUILD_DIR)/m4/m4.ys
	$(YOSYS) -q -s $(BUILD_DIR)/m4/m4.ys
	sed -e 's/6.400/6.050/' -e 's/10.000/9.350/' $(M4_XDC) > $(BUILD_DIR)/m4/m4_pnr.xdc
	stdbuf -oL -eL $(NEXTPNR) \
		--threads 6 \
		--chipdb $(CHIPDB) \
		--device $(PART) \
		--json $(BUILD_DIR)/m4/g7615_m4_dual.json \
		--report $(BUILD_DIR)/m4/g7615_m4_dual.rpt \
		-o xdc=$(BUILD_DIR)/m4/m4_pnr.xdc \
		-o fasm=$(BUILD_DIR)/m4/g7615_m4_dual.raw.fasm \
		--ignore-rel-clk \
		--freq 156.25 \
		--seed 6 \
		--placer-heap-critexp 3 \
		--placer-heap-beta 0.56 \
		--placer-heap-congestion-spread \
		--placer-heap-congestion-weight 1.25 \
		--placer-heap-timingweight 80 \
		--router2-slack-order \
		--router2-bb-budget \
		--router2-bb-expand-max 28 \
		--router2-cong-mult 1.35 > $(BUILD_DIR)/m4/nextpnr.log 2>&1 || true
	python3 -c 'import json,os,sys; assert os.path.getsize("$(BUILD_DIR)/m4/g7615_m4_dual.raw.fasm")>0; f=json.load(open("$(BUILD_DIR)/m4/g7615_m4_dual.rpt"))["fmax"]; ok=all(any(c in k and v["achieved"]>=t for k,v in f.items()) for c,t in [("init_clk",125.0),("line_clk",156.25),("crypto_clk",100.0)]); print("M4 STA Fmax:", {k:round(v["achieved"],2) for k,v in f.items()}); sys.exit(0 if ok else 1)'
	cat $(BUILD_DIR)/m4/g7615_m4_dual.raw.fasm $(PASSIVE_FASM) > $(BUILD_DIR)/m4/g7615_m4_dual.fasm
	$(FASM2FRAMES) --db-root $(PRJXRAY_DB)/artix7 --part $(PART) \
		$(BUILD_DIR)/m4/g7615_m4_dual.fasm $(BUILD_DIR)/m4/g7615_m4_dual.frames
	$(XC7FRAMES2BIT) --part_name $(PART) \
		--part_file $(PRJXRAY_DB)/artix7/$(PART)/part.yaml \
		--frm_file $(BUILD_DIR)/m4/g7615_m4_dual.frames \
		--output_file $(BUILD_DIR)/m4/g7615_m4_dual.bit
	python3 scripts/bit2bin.py $(BUILD_DIR)/m4/g7615_m4_dual.bit $(BUILD_DIR)/m4/g7615_m4_dual.bin
