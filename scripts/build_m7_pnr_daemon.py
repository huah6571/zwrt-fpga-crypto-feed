#!/usr/bin/env python3
import json, os, shutil, subprocess, sys, time

os.chdir("/home/ubuntu/g7615-fpga-task/g7615-fpga-accel")
logf = open("build/m4/m7_pnr_daemon.log", "w", buffering=1)
sys.stdout = logf
sys.stderr = logf

def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

for p in ("build/m4/M7_BIT_DONE", "build/m4/M7_BIT_FAIL"):
    if os.path.exists(p):
        os.remove(p)

# Synthesize if JSON is missing or older than any RTL source
json_path = "build/m4/g7615_m4_dual.json"
rtl_mtime = max(os.path.getmtime(p) for p in [
    "rtl/mode_b/mode_b_cdc_ring.sv",
    "rtl/mode_b/mode_b_engine.sv",
    "rtl/ctrl/m4_ctrl_regs.sv",
    "rtl/top/g7615_m4_dual_top.sv",
])
if (not os.path.exists(json_path)) or os.path.getmtime(json_path) < rtl_mtime:
    log("Running Yosys synthesis...")
    subprocess.check_call(["bash", "-c", "mkdir -p build/m4 && make -n bit-m4 | grep -E 'printf|yosys' | bash"],
                          stdout=logf, stderr=logf)
else:
    log(f"Reusing fresh {json_path} ({os.path.getsize(json_path)} bytes)")

with open("rtl/phy/g7615_m4_fgg676.xdc") as f:
    xdc = f.read().replace("6.400", "5.950").replace("10.000", "9.900")
with open("build/m4/m7_pnr.xdc", "w") as f:
    f.write(xdc)

seeds = [2, 5, 7]
procs = {}
for s in seeds:
    d = f"build/m7_s{s}"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    cmd = [
        "/opt/openxc7/bin/nextpnr-himbaechel",
        "--threads", "4",
        "--chipdb", "/opt/openxc7/chipdb/chipdb-xc7a100t.bin",
        "--device", "xc7a100tfgg676-1",
        "--json", json_path,
        "--report", f"{d}/rpt.json",
        "-o", "xdc=build/m4/m7_pnr.xdc",
        "-o", f"fasm={d}/raw.fasm",
        "--ignore-rel-clk",
        "--freq", "156.25",
        "--seed", str(s),
        "--placer-heap-critexp", "3",
        "--placer-heap-beta", "0.56",
        "--placer-heap-congestion-spread",
        "--placer-heap-congestion-weight", "1.25",
        "--placer-heap-timingweight", "80",
        "--router2-slack-order",
        "--router2-bb-budget",
        "--router2-bb-expand-max", "28",
        "--router2-cong-mult", "1.35",
    ]
    lf = open(f"{d}/nextpnr.log", "w")
    procs[s] = (d, lf, subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT))
    log(f"Launched seed {s} pid={procs[s][2].pid}")

def eval_seed(d):
    fasm = f"{d}/raw.fasm"
    rpt  = f"{d}/rpt.json"
    if not (os.path.exists(fasm) and os.path.getsize(fasm) > 0 and os.path.exists(rpt)):
        return None
    fm = json.load(open(rpt))["fmax"]
    vals = {}
    for c in ("init_clk", "line_clk", "crypto_clk"):
        for k, v in fm.items():
            if c in k:
                vals[c] = round(v["achieved"], 2)
    log(f"[{d}] Fmax = {vals}")
    if vals.get("init_clk", 0) >= 125.0 and vals.get("line_clk", 0) >= 156.25 and vals.get("crypto_clk", 0) >= 88.0:
        return vals
    return None

winner = None
while procs:
    for s in list(procs.keys()):
        d, lf, p = procs[s]
        rc = p.poll()
        if rc is not None:
            lf.close()
            del procs[s]
            vals = eval_seed(d)
            if vals is not None:
                winner = (d, vals)
                break
    if winner is not None:
        for s2, (_, lf2, p2) in list(procs.items()):
            log(f"Terminating remaining seed {s2} pid={p2.pid}")
            p2.terminate()
            lf2.close()
        break
    time.sleep(2)

if winner is None:
    log("Fallback seed 11 (--threads 8)...")
    d = "build/m7_s11"
    os.makedirs(d, exist_ok=True)
    with open(f"{d}/nextpnr.log", "w") as lf:
        subprocess.call([
            "/opt/openxc7/bin/nextpnr-himbaechel",
            "--threads", "8",
            "--chipdb", "/opt/openxc7/chipdb/chipdb-xc7a100t.bin",
            "--device", "xc7a100tfgg676-1",
            "--json", json_path,
            "--report", f"{d}/rpt.json",
            "-o", "xdc=build/m4/m7_pnr.xdc",
            "-o", f"fasm={d}/raw.fasm",
            "--ignore-rel-clk", "--freq", "156.25", "--seed", "11",
            "--placer-heap-beta", "0.58",
            "--placer-heap-congestion-spread",
            "--placer-heap-congestion-weight", "1.15",
            "--placer-heap-timingweight", "65",
            "--router2-slack-order", "--router2-bb-budget",
        ], stdout=lf, stderr=subprocess.STDOUT)
    vals = eval_seed(d)
    if vals is not None:
        winner = (d, vals)

if winner is None:
    open("build/m4/M7_BIT_FAIL", "w").write("FAIL\n")
    log("ALL SEEDS FAILED!")
    sys.exit(1)

win_dir, win_vals = winner
log(f"Packing winner {win_dir} ({win_vals})...")
shutil.copyfile(f"{win_dir}/raw.fasm", "build/m4/g7615_m4_dual.raw.fasm")
shutil.copyfile(f"{win_dir}/rpt.json", "build/m4/g7615_m4_dual.rpt")
with open("build/m4/g7615_m4_dual.fasm", "wb") as out:
    out.write(open("build/m4/g7615_m4_dual.raw.fasm", "rb").read())
    out.write(open("rtl/phy/g7615_passive_pads.fasm", "rb").read())

subprocess.check_call([
    "/opt/openxc7/venv/bin/fasm2frames",
    "--db-root", "/opt/openxc7/share/nextpnr/prjxray-db/artix7",
    "--part", "xc7a100tfgg676-1",
    "build/m4/g7615_m4_dual.fasm", "build/m4/g7615_m4_dual.frames"
], stdout=logf, stderr=logf)
subprocess.check_call([
    "/opt/openxc7/bin/xc7frames2bit",
    "--part_name", "xc7a100tfgg676-1",
    "--part_file", "/opt/openxc7/share/nextpnr/prjxray-db/artix7/xc7a100tfgg676-1/part.yaml",
    "--frm_file", "build/m4/g7615_m4_dual.frames",
    "--output_file", "build/m4/g7615_m4_dual.bit"
], stdout=logf, stderr=logf)
subprocess.check_call(["python3", "scripts/bit2bin.py",
    "build/m4/g7615_m4_dual.bit", "build/m4/g7615_m4_dual.bin"], stdout=logf, stderr=logf)
sha = subprocess.check_output(["sha256sum", "build/m4/g7615_m4_dual.bin"], text=True).strip()
open("build/m4/M7_BIT_DONE", "w").write(f"{sha}\n{json.dumps(win_vals)}\n")
log(f"BITSTREAM READY: {sha}")
