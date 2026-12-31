#!/usr/bin/env python3
"""Generate Mode B (0x88B5, magic 0xF701) byte-exact wire test vectors."""
import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

OUT_DIR = "sim/kats"
os.makedirs(OUT_DIR, exist_ok=True)

HOST_MAC = bytes.fromhex("021122334455")
FPGA_MAC = bytes.fromhex("02aabbccddee")

KEY_AES128 = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
KEY_AES256 = bytes.fromhex("feffe9928665731c6d6a8f9467308308112233445566778899aabbccddeeff00")
KEY_CHACHA = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")

ALG_MAP = {
    0: (KEY_AES128, AESGCM(KEY_AES128)),
    1: (KEY_AES256, AESGCM(KEY_AES256)),
    2: (KEY_CHACHA, ChaCha20Poly1305(KEY_CHACHA)),
}

def det_bytes(seed: int, n: int) -> bytes:
    return bytes(((seed * 37 + i * 17 + (i >> 3) * 13) & 0xFF) for i in range(n))

def make_job(key_id, alg, decrypt, nonce, aad, data, tag, ctx, status=0):
    op_alg = ((1 if decrypt else 0) << 7) | (alg & 0x0F)
    hdr = struct.pack(">HBBHH12sI", key_id, op_alg, status, len(aad), len(data), nonce, ctx)
    pad_len = (- (len(aad) + len(data))) & 7
    return hdr + aad + data + tag + (b"\x00" * pad_len)

def wrap_frame(batch_id, jobs, flags=0x00, req=True, reserved=0x0000):
    dst, src = (FPGA_MAC, HOST_MAC) if req else (HOST_MAC, FPGA_MAC)
    eth = dst + src + struct.pack(">H", 0x88B5)
    bh = struct.pack(">HHBBH", 0xF701, batch_id, len(jobs), flags if req else (flags | 0x80), reserved)
    return eth + bh + b"".join(jobs)

def write_hex(name, data):
    path = os.path.join(OUT_DIR, name)
    with open(path, "w") as f:
        for b in data:
            f.write(f"{b:02x}\n")

def aead_pair(key_id, alg, aad_len, data_len, seed, batch_id, ctx):
    _, aead = ALG_MAP[alg]
    nonce = det_bytes(seed + 100, 12)
    aad = det_bytes(seed + 1, aad_len)
    pt = det_bytes(seed + 50, data_len)
    ct_tag = aead.encrypt(nonce, pt, aad)
    ct, tag = ct_tag[:data_len], ct_tag[data_len:]
    j_enc_req = make_job(key_id, alg, False, nonce, aad, pt, b"\x00" * 16, ctx, 0)
    j_enc_rsp = make_job(key_id, alg, False, nonce, aad, ct, tag, ctx, 0)
    j_dec_req = make_job(key_id, alg, True, nonce, aad, ct, tag, ctx + 1, 0)
    j_dec_rsp = make_job(key_id, alg, True, nonce, aad, pt, tag, ctx + 1, 0)
    return (
        wrap_frame(batch_id, [j_enc_req], req=True),
        wrap_frame(batch_id, [j_enc_rsp], req=False),
        wrap_frame(batch_id + 1, [j_dec_req], req=True),
        wrap_frame(batch_id + 1, [j_dec_rsp], req=False),
        (nonce, aad, pt, ct, tag),
    )

def main():
    cases = [
        (0, 0),
        (5, 1),
        (13, 15),
        (12, 16),
        (7, 17),
        (16, 64),
        (13, 1440),
        (5, 1850),
    ]
    manifest = []
    bid = 1
    for alg in (0, 1, 2):
        for ci, (al, dl) in enumerate(cases):
            seed = alg * 100 + ci * 7 + 3
            erq, ers, drq, drs, _ = aead_pair(alg, alg, al, dl, seed, bid, 0x1000 + bid)
            assert len(erq) <= 1966 and len(erq) == len(ers) == len(drq) == len(drs)
            tag = f"m3_a{alg}_c{ci}"
            write_hex(f"{tag}_enc_req.hex", erq)
            write_hex(f"{tag}_enc_rsp.hex", ers)
            write_hex(f"{tag}_dec_req.hex", drq)
            write_hex(f"{tag}_dec_rsp.hex", drs)
            manifest.append((tag, len(erq), alg, al, dl))
            bid += 2

    # Negative 1: tampered tag (alg 0, aad 13, data 64)
    _, aead0 = ALG_MAP[0]
    n = det_bytes(201, 12); a = det_bytes(202, 13); p = det_bytes(203, 64)
    ct = aead0.encrypt(n, p, a)
    bad_tag = bytearray(ct[64:]); bad_tag[0] ^= 0x01
    pad = b"\x00" * ((-(13 + 64)) & 7)
    nrq = wrap_frame(0x0201, [make_job(0, 0, True, n, a, ct[:64], bytes(bad_tag), 0xDEAD0001, 0)], req=True)
    nrs = wrap_frame(0x0201, [make_job(0, 0, True, n, a, b"\x00" * 64, b"\x00" * 16, 0xDEAD0001, 1)], req=False)
    write_hex("m3_neg_tag_req.hex", nrq); write_hex("m3_neg_tag_rsp.hex", nrs)

    # Negative 2: tampered ciphertext (alg 2, aad 7, data 33)
    _, aead2 = ALG_MAP[2]
    n2 = det_bytes(211, 12); a2 = det_bytes(212, 7); p2 = det_bytes(213, 33)
    ct2 = aead2.encrypt(n2, p2, a2)
    bad_c2 = bytearray(ct2[:33]); bad_c2[16] ^= 0x80
    crq = wrap_frame(0x0202, [make_job(2, 2, True, n2, a2, bytes(bad_c2), ct2[33:], 0xDEAD0002, 0)], req=True)
    crs = wrap_frame(0x0202, [make_job(2, 2, True, n2, a2, b"\x00" * 33, b"\x00" * 16, 0xDEAD0002, 1)], req=False)
    write_hex("m3_neg_ct_req.hex", crq); write_hex("m3_neg_ct_rsp.hex", crs)

    # Negative 3: empty/invalid key slot 99 (alg 1, aad 5, data 16)
    krq = wrap_frame(0x0203, [make_job(99, 1, False, n, det_bytes(222, 5), det_bytes(223, 16), b"\x00" * 16, 0xDEAD0003, 0)], req=True)
    krs = wrap_frame(0x0203, [make_job(99, 1, False, n, det_bytes(222, 5), b"\x00" * 16, b"\x00" * 16, 0xDEAD0003, 1)], req=False)
    write_hex("m3_neg_key_req.hex", krq); write_hex("m3_neg_key_rsp.hex", krs)

    # Negative 4: bad param key_id=512 (status=2)
    brq = wrap_frame(0x0204, [make_job(512, 0, False, n, det_bytes(232, 5), det_bytes(233, 16), b"\x00" * 16, 0xDEAD0004, 0)], req=True)
    brs = wrap_frame(0x0204, [make_job(512, 0, False, n, det_bytes(232, 5), b"\x00" * 16, b"\x00" * 16, 0xDEAD0004, 2)], req=False)
    write_hex("m3_neg_param_req.hex", brq); write_hex("m3_neg_param_rsp.hex", brs)

    # Batched 8-job mixed-algorithm frame (<= 1966B)
    b_req_jobs, b_rsp_jobs = [], []
    spec = [
        (0, 0, False, 5, 64),
        (1, 1, False, 13, 128),
        (2, 2, False, 7, 100),
        (0, 0, True,  12, 120),
        (1, 1, True,  0, 144),
        (2, 2, True,  16, 85),
        (0, 0, False, 13, 200),
        (2, 2, False, 3, 96),
    ]
    for i, (kid, alg, dec, al, dl) in enumerate(spec):
        _, aead = ALG_MAP[alg]
        nv = det_bytes(300 + i * 5, 12)
        aa = det_bytes(400 + i * 5, al)
        pp = det_bytes(500 + i * 5, dl)
        ct_t = aead.encrypt(nv, pp, aa)
        cc, tt = ct_t[:dl], ct_t[dl:]
        ctx = 0xB0000000 | i
        if not dec:
            b_req_jobs.append(make_job(kid, alg, False, nv, aa, pp, b"\x00" * 16, ctx, 0))
            b_rsp_jobs.append(make_job(kid, alg, False, nv, aa, cc, tt, ctx, 0))
        else:
            b_req_jobs.append(make_job(kid, alg, True, nv, aa, cc, tt, ctx, 0))
            b_rsp_jobs.append(make_job(kid, alg, True, nv, aa, pp, tt, ctx, 0))
    batch_req = wrap_frame(0x0333, b_req_jobs, req=True)
    batch_rsp = wrap_frame(0x0333, b_rsp_jobs, req=False)
    assert len(batch_req) <= 1966 and len(batch_req) == len(batch_rsp), f"batch len {len(batch_req)}"
    write_hex("m3_batch8_req.hex", batch_req)
    write_hex("m3_batch8_rsp.hex", batch_rsp)

    # Generate SVH manifest for tb_m3_modeb.sv
    with open(os.path.join(OUT_DIR, "m3_manifest.svh"), "w") as f:
        f.write(f"// Auto-generated by scripts/gen_m3_vectors.py\n")
        f.write(f"localparam integer M3_NEG_TAG_LEN   = {len(nrq)};\n")
        f.write(f"localparam integer M3_NEG_CT_LEN    = {len(crq)};\n")
        f.write(f"localparam integer M3_NEG_KEY_LEN   = {len(krq)};\n")
        f.write(f"localparam integer M3_NEG_PARAM_LEN = {len(brq)};\n")
        f.write(f"localparam integer M3_BATCH8_LEN    = {len(batch_req)};\n")
        for tag, flen, alg, al, dl in manifest:
            f.write(f"localparam integer LEN_{tag.upper()} = {flen};\n")

    print(f"Generated {len(manifest)} enc/dec pairs + 4 negative + 1 batch8 ({len(batch_req)}B) in {OUT_DIR}/")

if __name__ == "__main__":
    main()
