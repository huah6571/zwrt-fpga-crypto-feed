#!/usr/bin/env python3
"""Generate byte-exact Milestone 4 Mode A (WireGuard Type-4 & SS-2022 4-VLAN) + Mode B golden vectors."""
import os, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

OUT_DIR = "sim/kats"
os.makedirs(OUT_DIR, exist_ok=True)

NPU_MAC  = bytes.fromhex("021122334455")
FPGA_MAC = bytes.fromhex("02aabbccddee")
WAN_MAC  = bytes.fromhex("0266778899aa")
LAN_MAC  = bytes.fromhex("02bbccddeeff")

KEY_AES128 = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
KEY_AES256 = bytes.fromhex("feffe9928665731c6d6a8f9467308308112233445566778899aabbccddeeff00")
KEY_CHACHA = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")

def det_bytes(seed: int, n: int) -> bytes:
    return bytes(((seed * 41 + i * 19 + (i >> 2) * 7) & 0xFF) for i in range(n))

def write_hex(name: str, data: bytes):
    with open(os.path.join(OUT_DIR, name), "w") as f:
        for b in data:
            f.write(f"{b:02x}\n")

def ipv4_csum(hdr20: bytes) -> int:
    words = struct.unpack(">10H", hdr20)
    s = sum(words)
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def make_ipv4_pkt(tot_len: int, seed: int) -> bytes:
    assert tot_len >= 20
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0x00, tot_len, 0x2233, 0x4000, 64, 6, 0,
                      bytes([192, 168, 1, 50]), bytes([1, 1, 1, 1]))
    cs = ipv4_csum(hdr)
    hdr = hdr[:10] + struct.pack(">H", cs) + hdr[12:]
    return hdr + det_bytes(seed, tot_len - 20)

def make_ipv6_pkt(tot_len: int, seed: int) -> bytes:
    assert tot_len >= 40
    plen = tot_len - 40
    hdr = struct.pack(">IHBB16s16s", 0x60000000, plen, 17, 64,
                      bytes.fromhex("20010db8000000000000000000000001"),
                      bytes.fromhex("20014860486000000000000000008888"))
    return hdr + det_bytes(seed, plen)

def wrap_vlan(dst_mac: bytes, src_mac: bytes, vid: int, et: int, payload: bytes, pad60: bool = True) -> bytes:
    f = dst_mac + src_mac + struct.pack(">HHH", 0x8100, vid & 0xFFF, et) + payload
    if pad60 and len(f) < 60:
        f += b"\x00" * (60 - len(f))
    return f

def build_mode_a_enc(proto: int, aead, inner_ip: bytes, pad16: bool,
                     wan_mac: bytes, fpga_mac: bytes, out_vid: int,
                     sip: bytes, dip: bytes, sport: int, dport: int,
                     ip_id: int, tsid: int, npfx: int, cnt: int) -> bytes:
    pt = inner_ip
    if pad16 and (len(pt) % 16 != 0):
        pt += b"\x00" * (16 - (len(pt) % 16))
    if proto == 0:
        tun_hdr = struct.pack("<BBHIQ", 4, 0, 0, tsid & 0xFFFFFFFF, cnt)
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", cnt)
        ct_tag = aead.encrypt(nonce, pt, b"")
    else:
        tun_hdr = struct.pack(">QQ", tsid, cnt)
        nonce = struct.pack(">IQ", npfx, cnt)
        ct_tag = aead.encrypt(nonce, pt, tun_hdr)
    udp_len = 8 + 16 + len(ct_tag)
    ip_len = 20 + udp_len
    ip_h0 = struct.pack(">BBHHHBBH4s4s", 0x45, 0x00, ip_len, ip_id & 0xFFFF, 0, 64, 17, 0, sip, dip)
    ip_h = ip_h0[:10] + struct.pack(">H", ipv4_csum(ip_h0)) + ip_h0[12:]
    udp_h = struct.pack(">HHHH", sport, dport, udp_len, 0)
    return wrap_vlan(wan_mac, fpga_mac, out_vid, 0x0800, ip_h + udp_h + tun_hdr + ct_tag)
def retag_to_inbound(enc_frame: bytes, in_vid: int, rsid: int, proto: int) -> bytes:
    # Rewrite Dst=FPGA_MAC, Src=NPU_MAC, VID=in_vid, UDP sport/dport swapped, and rsid
    ip_udp = bytearray(enc_frame[18:])
    sport, dport = struct.unpack_from(">HH", ip_udp, 20)
    struct.pack_into(">HH", ip_udp, 20, dport, sport)
    if proto == 0:
        struct.pack_into("<I", ip_udp, 28 + 4, rsid & 0xFFFFFFFF)
    else:
        struct.pack_into(">Q", ip_udp, 28, rsid)
    return wrap_vlan(FPGA_MAC, NPU_MAC, in_vid, 0x0800, bytes(ip_udp))


def wrap_mb_frame(batch_id: int, jobs: list, req: bool = True) -> bytes:
    dst = FPGA_MAC if req else NPU_MAC
    src = NPU_MAC  if req else FPGA_MAC
    flags = 0x00 if req else 0x80
    hdr = dst + src + struct.pack(">HHHBBH", 0x88B5, 0xF701, batch_id, len(jobs), flags, 0)
    f = hdr + b"".join(jobs)
    if len(f) < 60:
        f += b"\x00" * (60 - len(f))
    return f

def make_mb_job(key_id, op_alg, nonce, aad, data, tag, ctx, status=0):
    hdr = struct.pack(">HBBHH12sI", key_id, op_alg, status, len(aad), len(data), nonce, ctx)
    pad_len = (- (len(aad) + len(data))) & 7
    return hdr + aad + data + tag + (b"\x00" * pad_len)

def main():
    cc = ChaCha20Poly1305(KEY_CHACHA)
    g128 = AESGCM(KEY_AES128)
    g256 = AESGCM(KEY_AES256)
    sip, dip = bytes([10, 0, 0, 2]), bytes([203, 0, 113, 88])
    svh = ["// Auto-generated Milestone 4 golden vector lengths"]

    def save_vec(tag: str, buf: bytes):
        write_hex(f"{tag}.hex", buf)
        svh.append(f"localparam integer LEN_{tag.upper()} = {len(buf)};")

    # Peer 0: WireGuard (VLAN 100->102, 101->103, ChaCha20, pad16=1, tsid=0xCAFE0001, rsid=0xBEEF0001)
    # 1) 40B IPv4 TCP ACK (cnt=0, tx_ip_id=0x1000) -> 60B L2 padded input & output!
    ip4_40 = make_ipv4_pkt(40, 11)
    save_vec("m4_wg_ack40_in", wrap_vlan(FPGA_MAC, NPU_MAC, 100, 0x0800, ip4_40))
    wg0_enc = build_mode_a_enc(0, cc, ip4_40, True, WAN_MAC, FPGA_MAC, 102, sip, dip, 51820, 51820, 0x1000, 0xCAFE0001, 0, 0)
    save_vec("m4_wg_ack40_enc", wg0_enc)
    save_vec("m4_wg_ack40_dec_in", retag_to_inbound(wg0_enc, 101, 0xBEEF0001, 0))
    save_vec("m4_wg_ack40_dec_out", wrap_vlan(LAN_MAC, FPGA_MAC, 103, 0x0800, ip4_40))

    # 2) 88B IPv6 packet over WireGuard (cnt=1, tx_ip_id=0x1001) -> auto-restores 0x86DD!
    ip6_88 = make_ipv6_pkt(88, 22)
    save_vec("m4_wg_v6_in", wrap_vlan(FPGA_MAC, NPU_MAC, 100, 0x86DD, ip6_88))
    wg1_enc = build_mode_a_enc(0, cc, ip6_88, True, WAN_MAC, FPGA_MAC, 102, sip, dip, 51820, 51820, 0x1001, 0xCAFE0001, 0, 1)
    save_vec("m4_wg_v6_enc", wg1_enc)
    save_vec("m4_wg_v6_dec_in", retag_to_inbound(wg1_enc, 101, 0xBEEF0001, 0))
    save_vec("m4_wg_v6_dec_out", wrap_vlan(LAN_MAC, FPGA_MAC, 103, 0x86DD, ip6_88))

    # 3) 1400B MTU IPv4 over WireGuard (cnt=2, tx_ip_id=0x1002)
    ip4_1400 = make_ipv4_pkt(1400, 33)
    save_vec("m4_wg_1400_in", wrap_vlan(FPGA_MAC, NPU_MAC, 100, 0x0800, ip4_1400))
    wg2_enc = build_mode_a_enc(0, cc, ip4_1400, True, WAN_MAC, FPGA_MAC, 102, sip, dip, 51820, 51820, 0x1002, 0xCAFE0001, 0, 2)
    save_vec("m4_wg_1400_enc", wg2_enc)
    save_vec("m4_wg_1400_dec_in", retag_to_inbound(wg2_enc, 101, 0xBEEF0001, 0))
    save_vec("m4_wg_1400_dec_out", wrap_vlan(LAN_MAC, FPGA_MAC, 103, 0x0800, ip4_1400))

    # Anti-replay & tampered-tag vectors for Peer 0 (rsid=0xBEEF0001): cnt=5, 3, 100, 36(too old), 37(edge ok), and forged cnt=500
    ip4_64 = make_ipv4_pkt(64, 44)
    dec64_exp = wrap_vlan(LAN_MAC, FPGA_MAC, 103, 0x0800, ip4_64)
    save_vec("m4_wg_rpl_exp", dec64_exp)
    for c_val in (3, 5, 36, 37, 100, 500):
        enc_c = build_mode_a_enc(0, cc, ip4_64, True, WAN_MAC, FPGA_MAC, 102, sip, dip, 51820, 51820, 0x1100, 0xBEEF0001, 0, c_val)
        ib_c = bytearray(retag_to_inbound(enc_c, 101, 0xBEEF0001, 0))
        if c_val == 500:
            ib_c[-1] ^= 0x80  # corrupt Poly1305 tag -> must NOT poison replay window!
        save_vec(f"m4_wg_c{c_val}_in", bytes(ib_c))

    # Peer 1: SS-2022 AES-128-GCM (VLAN 110->102, 101->103, pad16=0, tsid=..0001, rsid=..0002, npfx=0xA1B2C3D4)
    ip4_256 = make_ipv4_pkt(256, 55)
    save_vec("m4_ss128_in", wrap_vlan(FPGA_MAC, NPU_MAC, 110, 0x0800, ip4_256))
    ss1_enc = build_mode_a_enc(1, g128, ip4_256, False, WAN_MAC, FPGA_MAC, 102, sip, dip, 8388, 8388, 0x1003, 0x5522012800000001, 0xA1B2C3D4, 10)
    save_vec("m4_ss128_enc", ss1_enc)
    ss1_ib = build_mode_a_enc(1, g128, ip4_256, False, FPGA_MAC, NPU_MAC, 101, dip, sip, 8388, 8388, 0x2003, 0x5522012800000002, 0xA1B2C3D4, 10)
    save_vec("m4_ss128_dec_in", ss1_ib)
    save_vec("m4_ss128_dec_out", wrap_vlan(LAN_MAC, FPGA_MAC, 103, 0x0800, ip4_256))

    # Peer 2: SS-2022 AES-256-GCM (VLAN 120->102, 101->103, pad16=0, tsid=..0001, rsid=..0002, npfx=0x55667788)
    ip4_1360 = make_ipv4_pkt(1360, 66)
    save_vec("m4_ss256_in", wrap_vlan(FPGA_MAC, NPU_MAC, 120, 0x0800, ip4_1360))
    ss2_enc = build_mode_a_enc(1, g256, ip4_1360, False, WAN_MAC, FPGA_MAC, 102, sip, dip, 9388, 9388, 0x1004, 0x5522025600000001, 0x55667788, 20)
    save_vec("m4_ss256_enc", ss2_enc)
    ss2_ib = build_mode_a_enc(1, g256, ip4_1360, False, FPGA_MAC, NPU_MAC, 101, dip, sip, 9388, 9388, 0x2004, 0x5522025600000002, 0x55667788, 20)
    save_vec("m4_ss256_dec_in", ss2_ib)
    save_vec("m4_ss256_dec_out", wrap_vlan(LAN_MAC, FPGA_MAC, 103, 0x0800, ip4_1360))


    # --- Milestone 7 Mode B 16,383B Multi-Frame Continuation + 32-Job Micro-Batch + Abort ---
    aead_list = [(0, 0, g128), (1, 1, g256), (2, 2, cc)]
    frag_sz = 1792
    tot_sz  = 16383  # 9 * 1792 + 255 = 10 fragments!
    for key_id, alg, aead_obj in aead_list:
        nonce = det_bytes(90 + alg, 12)
        aad   = det_bytes(95 + alg, 13)
        pt    = det_bytes(100 + alg, tot_sz)
        ct_all = aead_obj.encrypt(nonce, pt, aad)
        ct, real_tag = ct_all[:-16], ct_all[-16:]
        bad_tag = bytes([real_tag[0] ^ 0xFF]) + real_tag[1:]
        offsets = list(range(0, tot_sz, frag_sz))
        assert len(offsets) == 10
        for fi, off in enumerate(offsets):
            chunk_pt = pt[off:min(off + frag_sz, tot_sz)]
            chunk_ct = ct[off:min(off + frag_sz, tot_sz)]
            is_first = (fi == 0)
            is_last  = (fi == len(offsets) - 1)
            cont_flags = 0x20 if is_first else (0x40 if is_last else 0x60)
            cur_aad = aad if is_first else b""
            ctx_val = ((tot_sz & 0xFFFF) << 16) | (0x0700 + alg * 16 + fi)
            # Encrypt fragment
            op_e = cont_flags | alg
            erq = wrap_mb_frame(0xA100 + alg * 32 + fi,
                                [make_mb_job(key_id, op_e, nonce, cur_aad, chunk_pt, b"\x00"*16, ctx_val, 0)], True)
            ers = wrap_mb_frame(0xA100 + alg * 32 + fi,
                                [make_mb_job(key_id, op_e, nonce, cur_aad, chunk_ct,
                                             real_tag if is_last else b"\x00"*16, ctx_val, 0)], False)
            save_vec(f"m7_cont_a{alg}_f{fi}_enc_req", erq)
            save_vec(f"m7_cont_a{alg}_f{fi}_enc_rsp", ers)
            # Decrypt fragment (expected tag placed in FIRST fragment's tag slot)
            op_d = 0x80 | cont_flags | alg
            drq = wrap_mb_frame(0xA200 + alg * 32 + fi,
                                [make_mb_job(key_id, op_d, nonce, cur_aad, chunk_ct,
                                             real_tag if is_first else b"\x00"*16, ctx_val, 0)], True)
            drs = wrap_mb_frame(0xA200 + alg * 32 + fi,
                                [make_mb_job(key_id, op_d, nonce, cur_aad, chunk_pt,
                                             real_tag if is_last else b"\x00"*16, ctx_val, 0)], False)
            save_vec(f"m7_cont_a{alg}_f{fi}_dec_req", drq)
            save_vec(f"m7_cont_a{alg}_f{fi}_dec_rsp", drs)
            # Tampered-tag decrypt for ChaCha20 (alg == 2): FIRST has bad_tag, LAST must return status=0x01 + zeroed data/tag!
            if alg == 2:
                brq = wrap_mb_frame(0xA300 + fi,
                                    [make_mb_job(key_id, op_d, nonce, cur_aad, chunk_ct,
                                                 bad_tag if is_first else b"\x00"*16, ctx_val, 0)], True)
                brs = wrap_mb_frame(0xA300 + fi,
                                    [make_mb_job(key_id, op_d, nonce, cur_aad,
                                                 b"\x00"*len(chunk_pt) if is_last else chunk_pt,
                                                 b"\x00"*16, ctx_val, 0x01 if is_last else 0x00)], False)
                save_vec(f"m7_cont_bad_f{fi}_req", brq)
                save_vec(f"m7_cont_bad_f{fi}_rsp", brs)

    # 32-job small-packet micro-batch (32 x 16B mixed AES-128 / AES-256 / ChaCha20 in ONE 0x88B5 frame!)
    req_jobs32, rsp_jobs32 = [], []
    for j in range(32):
        kid, alg, ao = aead_list[j % 3]
        nn = det_bytes(130 + j, 12)
        pt16 = det_bytes(170 + j, 16)
        ct16 = ao.encrypt(nn, pt16, b"")
        dec = (j & 1) == 1
        op = ((0x80 if dec else 0x00) | alg)
        if not dec:
            req_jobs32.append(make_mb_job(kid, op, nn, b"", pt16, b"\x00"*16, 0x3200 + j, 0))
            rsp_jobs32.append(make_mb_job(kid, op, nn, b"", ct16[:16], ct16[16:], 0x3200 + j, 0))
        else:
            req_jobs32.append(make_mb_job(kid, op, nn, b"", ct16[:16], ct16[16:], 0x3200 + j, 0))
            rsp_jobs32.append(make_mb_job(kid, op, nn, b"", pt16, ct16[16:], 0x3200 + j, 0))
    save_vec("m7_batch32_req", wrap_mb_frame(0xA432, req_jobs32, True))
    save_vec("m7_batch32_rsp", wrap_mb_frame(0xA432, rsp_jobs32, False))

    # Aborted FIRST fragment (1792B of 3584B ChaCha20 record)
    nn_ab = det_bytes(211, 12)
    pt_ab = det_bytes(212, 3584)
    ct_ab = cc.encrypt(nn_ab, pt_ab, b"")
    save_vec("m7_abort_first_req", wrap_mb_frame(0xA499,
             [make_mb_job(2, 0x22, nn_ab, b"", pt_ab[:1792], b"\x00"*16, (3584 << 16) | 0x99, 0)], True))
    save_vec("m7_abort_first_rsp", wrap_mb_frame(0xA499,
             [make_mb_job(2, 0x22, nn_ab, b"", ct_ab[:1792], b"\x00"*16, (3584 << 16) | 0x99, 0)], False))

    with open(os.path.join(OUT_DIR, "m4_manifest.svh"), "w") as f:
        f.write("\n".join(svh) + "\n")
    print("Generated M4 vectors:", len(svh) - 1)

if __name__ == "__main__":
    main()
