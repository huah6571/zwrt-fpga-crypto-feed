#!/usr/bin/env bash
set -euo pipefail
cd /home/ubuntu/g7615-fpga-task/g7615-fpga-accel
mkdir -p build/m4 build/m4_s6 build/m4_s9
rm -f build/m4/M7_BIT_DONE build/m4/M7_BIT_FAIL

echo "[$(date +%H:%M:%S)] Running Yosys synthesis..."
make -n bit-m4 | head -n 3 | bash
sed -e 's/6.400/6.050/' -e 's/10.000/9.350/' rtl/phy/g7615_m4_fgg676.xdc > build/m4/m4_pnr.xdc

run_seed() {
    local s=$1
    local d="build/m4_s${s}"
    stdbuf -oL -eL /opt/openxc7/bin/nextpnr-himbaechel \
        --threads 6 \
        --chipdb /opt/openxc7/chipdb/chipdb-xc7a100t.bin \
        --device xc7a100tfgg676-1 \
        --json build/m4/g7615_m4_dual.json \
        --report "${d}/rpt.json" \
        -o xdc=build/m4/m4_pnr.xdc \
        -o fasm="${d}/raw.fasm" \
        --ignore-rel-clk \
        --freq 156.25 \
        --seed "${s}" \
        --placer-heap-critexp 3 \
        --placer-heap-beta 0.56 \
        --placer-heap-congestion-spread \
        --placer-heap-congestion-weight 1.25 \
        --placer-heap-timingweight 80 \
        --router2-slack-order \
        --router2-bb-budget \
        --router2-bb-expand-max 28 \
        --router2-cong-mult 1.35 > "${d}/nextpnr.log" 2>&1 || true
    python3 - "${d}" << 'PY'
import json, os, sys
d = sys.argv[1]
fasm = os.path.join(d, "raw.fasm")
rpt  = os.path.join(d, "rpt.json")
if not (os.path.exists(fasm) and os.path.getsize(fasm) > 0 and os.path.exists(rpt)):
    sys.exit(1)
f = json.load(open(rpt))["fmax"]
ok = all(any(c in k and v["achieved"] >= t for k, v in f.items())
         for c, t in [("init_clk", 125.0), ("line_clk", 156.25), ("crypto_clk", 100.0)])
print(f"[{d}] STA Fmax:", {k: round(v["achieved"], 2) for k, v in f.items()}, "PASS=", ok)
sys.exit(0 if ok else 1)
PY
}

echo "[$(date +%H:%M:%S)] Launching 2-seed parallel nextpnr race (seed 6 & seed 9)..."
run_seed 6 &
P6=$!
run_seed 9 &
P9=$!

WIN=""
while true; do
    if ! kill -0 $P6 2>/dev/null; then
        if wait $P6; then WIN="build/m4_s6"; kill $P9 2>/dev/null || true; break; fi
        P6=""
    fi
    if [ -n "${P9}" ] && ! kill -0 $P9 2>/dev/null; then
        if wait $P9; then WIN="build/m4_s9"; [ -n "${P6}" ] && kill $P6 2>/dev/null || true; break; fi
        P9=""
    fi
    if [ -z "${P6}" ] && [ -z "${P9}" ]; then
        break
    fi
    sleep 2
done

if [ -z "${WIN}" ]; then
    echo "Fallback seed 12..."
    mkdir -p build/m4_s12
    run_seed 12 && WIN="build/m4_s12"
fi

if [ -z "${WIN}" ]; then
    touch build/m4/M7_BIT_FAIL
    echo "ALL SEEDS FAILED STA"
    exit 1
fi

echo "[$(date +%H:%M:%S)] Winner: ${WIN}! Packing bitstream..."
cp "${WIN}/raw.fasm" build/m4/g7615_m4_dual.raw.fasm
cp "${WIN}/rpt.json" build/m4/g7615_m4_dual.rpt
cat build/m4/g7615_m4_dual.raw.fasm rtl/phy/g7615_passive_pads.fasm > build/m4/g7615_m4_dual.fasm
/opt/openxc7/venv/bin/fasm2frames --db-root /opt/openxc7/share/nextpnr/prjxray-db/artix7 --part xc7a100tfgg676-1 \
    build/m4/g7615_m4_dual.fasm build/m4/g7615_m4_dual.frames
/opt/openxc7/bin/xc7frames2bit --part_name xc7a100tfgg676-1 \
    --part_file /opt/openxc7/share/nextpnr/prjxray-db/artix7/xc7a100tfgg676-1/part.yaml \
    --frm_file build/m4/g7615_m4_dual.frames \
    --output_file build/m4/g7615_m4_dual.bit
python3 scripts/bit2bin.py build/m4/g7615_m4_dual.bit build/m4/g7615_m4_dual.bin
sha256sum build/m4/g7615_m4_dual.bin | tee build/m4/M7_BIT_DONE
echo "[$(date +%H:%M:%S)] DONE!"
