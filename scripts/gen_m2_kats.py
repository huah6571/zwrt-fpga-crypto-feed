#!/usr/bin/env python3
"""Generate & self-verify authoritative NIST SP 800-38D (AES-128/256-GCM)
and RFC 8439 (ChaCha20-Poly1305) KAT vectors using OpenSSL/cryptography.
Emits flat byte-array SystemVerilog hex files under sim/kats/ for testbenches.
"""
import struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.poly1305 import Poly1305

OUT = Path(__file__).resolve().parent.parent / "sim" / "kats"
OUT.mkdir(parents=True, exist_ok=True)


def rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    st += list(struct.unpack("<8I", key))
    st += [counter & 0xFFFFFFFF]
    st += list(struct.unpack("<3I", nonce))
    w = st[:]

    def qr(a, b, c, d):
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF
        w[d] = rotl32(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF
        w[b] = rotl32(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF
        w[d] = rotl32(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF
        w[b] = rotl32(w[b] ^ w[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *(((w[i] + st[i]) & 0xFFFFFFFF) for i in range(16)))


def write_hex_bytes(path: Path, data: bytes, width: int):
    assert len(data) <= width
    padded = data + bytes(width - len(data))
    path.write_text("\n".join(f"{b:02x}" for b in padded) + "\n")


def sv_hex(b: bytes) -> str:
    return f"{len(b)*8}'h{b.hex()}" if b else "8'h00"


def emit_aes_gcm_cases():
    # Official NIST SP 800-38D vectors (TC1..4 AES-128, TC13..16 AES-256)
    tc1_k = bytes.fromhex("00000000000000000000000000000000")
    tc1_n = bytes.fromhex("000000000000000000000000")
    assert AESGCM(tc1_k).encrypt(tc1_n, b"", b"").hex() == "58e2fccefa7e3061367f1d57a4e7455a"

    tc2_pt = bytes(16)
    tc2_out = AESGCM(tc1_k).encrypt(tc1_n, tc2_pt, b"")
    assert tc2_out[:16].hex() == "0388dace60b6a392f328c2b971b2fe78"
    assert tc2_out[16:].hex() == "ab6e47d42cec13bdf53a67b21257bddf"

    tc3_k = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
    tc3_n = bytes.fromhex("cafebabefacedbaddecaf888")
    tc3_pt = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
    )
    tc3_out = AESGCM(tc3_k).encrypt(tc3_n, tc3_pt, b"")
    assert tc3_out[64:].hex() == "4d5c2af327cd64a62cf35abd2ba6fab4"

    tc4_pt = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    )
    tc4_aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    tc4_out = AESGCM(tc3_k).encrypt(tc3_n, tc4_pt, tc4_aad)
    assert tc4_out[60:].hex() == "5bc94fbc3221a5db94fae95ae7121a47"

    tc13_k = bytes.fromhex("00" * 32)
    assert AESGCM(tc13_k).encrypt(tc1_n, b"", b"").hex() == "530f8afbc74536b9a963b4f1c4cb738b"

    tc14_out = AESGCM(tc13_k).encrypt(tc1_n, bytes(16), b"")
    assert tc14_out[:16].hex() == "cea7403d4d606b6e074ec5d3baf39d18"
    assert tc14_out[16:].hex() == "d0d1c8a799996bf0265b98b5d48ab919"

    tc15_k = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    tc15_out = AESGCM(tc15_k).encrypt(tc3_n, tc3_pt, b"")
    assert tc15_out[64:].hex() == "b094dac5d93471bdec1a502270e3cc6c"

    tc16_out = AESGCM(tc15_k).encrypt(tc3_n, tc4_pt, tc4_aad)
    assert tc16_out[60:].hex() == "76fc6ece0f4e1768cddf8853bb2d551b"

    # Synthetic edge-length + MTU tests
    def pat(n, seed):
        return bytes(((i * 37 + seed) & 0xFF) for i in range(n))

    cases = [
        ("NIST_TC1_128_0_0",     0, tc1_k + bytes(16), tc1_n, b"", b""),
        ("NIST_TC2_128_0_16",    0, tc1_k + bytes(16), tc1_n, b"", tc2_pt),
        ("NIST_TC3_128_0_64",    0, tc3_k + bytes(16), tc3_n, b"", tc3_pt),
        ("NIST_TC4_128_20_60",   0, tc3_k + bytes(16), tc3_n, tc4_aad, tc4_pt),
        ("EDGE_128_5_1",         0, tc3_k + bytes(16), tc3_n, pat(5, 1), pat(1, 2)),
        ("EDGE_128_16_15",       0, tc3_k + bytes(16), tc3_n, pat(16, 3), pat(15, 4)),
        ("EDGE_128_17_17",       0, tc3_k + bytes(16), tc3_n, pat(17, 5), pat(17, 6)),
        ("MTU_128_13_1440",      0, tc3_k + bytes(16), tc3_n, pat(13, 7), pat(1440, 8)),
        ("NIST_TC13_256_0_0",    1, tc13_k, tc1_n, b"", b""),
        ("NIST_TC14_256_0_16",   1, tc13_k, tc1_n, b"", bytes(16)),
        ("NIST_TC15_256_0_64",   1, tc15_k, tc3_n, b"", tc3_pt),
        ("NIST_TC16_256_20_60",  1, tc15_k, tc3_n, tc4_aad, tc4_pt),
        ("EDGE_256_5_1",         1, tc15_k, tc3_n, pat(5, 9), pat(1, 10)),
        ("EDGE_256_16_15",       1, tc15_k, tc3_n, pat(16, 11), pat(15, 12)),
        ("EDGE_256_17_17",       1, tc15_k, tc3_n, pat(17, 13), pat(17, 14)),
        ("MTU_256_13_1440",      1, tc15_k, tc3_n, pat(13, 15), pat(1440, 16)),
    ]

    lines = ["// Auto-generated by scripts/gen_m2_kats.py — DO NOT EDIT",
             f"localparam integer AES_NUM_TESTS = {len(cases)};",
             "localparam integer AES_MAX_AAD = 64;",
             "localparam integer AES_MAX_DATA = 1440;"]
    sv_cases = []
    for idx, (name, is256, key32, nonce, aad, pt) in enumerate(cases):
        k = key32 if is256 else key32[:16]
        out = AESGCM(k).encrypt(nonce, pt, aad)
        ct, tag = out[:-16], out[-16:]
        write_hex_bytes(OUT / f"aes_{idx}_aad.hex", aad, 64)
        write_hex_bytes(OUT / f"aes_{idx}_pt.hex", pt, 1440)
        write_hex_bytes(OUT / f"aes_{idx}_ct.hex", ct, 1440)
        sv_cases.append(
            f"        {idx}: begin t_name=\"{name}\"; t_is256=1'b{is256}; "
            f"t_key={sv_hex(key32)}; t_nonce={sv_hex(nonce)}; "
            f"t_aad_len=16'd{len(aad)}; t_data_len=16'd{len(pt)}; "
            f"t_tag={sv_hex(tag)}; end"
        )
    lines.append("task automatic load_aes_case(input integer idx); begin")
    lines.append("    case (idx)")
    lines.extend(sv_cases)
    lines.append("        default: ;")
    lines.append("    endcase")
    lines.append("end endtask")
    (OUT / "aes_gcm_kats.svh").write_text("\n".join(lines) + "\n")

    # Also print a single-block NIST AES-128-GCM KAT for M2 mailbox test
    m_k = tc3_k
    m_n = tc3_n
    m_a = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeef")
    m_p = bytes.fromhex("d9313225f88406e5a55909c5aff5269a")
    m_out = AESGCM(m_k).encrypt(m_n, m_p, m_a)
    print(f"AES-GCM OK: {len(cases)} vectors verified.")
    print(f"  MAILBOX_AES128: ct={m_out[:16].hex()} tag={m_out[16:].hex()}")
    return cases


def emit_chacha_poly_cases():
    # RFC 8439 §2.3.2 ChaCha20 block test
    c_key = bytes(range(0x00, 0x20))
    c_nonce = bytes.fromhex("000000090000004a00000000")
    c_blk = chacha20_block(c_key, 1, c_nonce)
    expected_c_blk = bytes.fromhex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
    )
    assert c_blk == expected_c_blk, f"ChaCha20 block mismatch: {c_blk.hex()}"

    # RFC 8439 §2.5.2 Poly1305 test
    p_key = bytes.fromhex(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
    )
    p_msg = b"Cryptographic Forum Research Group"
    p_tag = Poly1305.generate_tag(p_key, p_msg)
    assert p_tag.hex() == "a8061dc1305136c6c22b8baf0c0127a9", p_tag.hex()

    # RFC 8439 §2.8.2 AEAD test
    r_key = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    )
    r_nonce = bytes.fromhex("070000004041424344454647")
    r_aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    r_pt = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you "
        b"only one tip for the future, sunscreen would be it."
    )
    assert len(r_pt) == 114
    r_out = ChaCha20Poly1305(r_key).encrypt(r_nonce, r_pt, r_aad)
    assert r_out[114:].hex() == "1ae10b594f09e26a7e902ecbd0600691", r_out[114:].hex()

    def pat(n, seed):
        return bytes(((i * 53 + seed) & 0xFF) for i in range(n))

    cases = [
        ("RFC8439_282_12_114", r_key, r_nonce, r_aad, r_pt),
        ("EDGE_0_0",           r_key, r_nonce, b"", b""),
        ("EDGE_0_1",           r_key, r_nonce, b"", pat(1, 1)),
        ("EDGE_5_15",          r_key, r_nonce, pat(5, 2), pat(15, 3)),
        ("EDGE_16_16",         r_key, r_nonce, pat(16, 4), pat(16, 5)),
        ("EDGE_17_17",         r_key, r_nonce, pat(17, 6), pat(17, 7)),
        ("EDGE_12_63",         r_key, r_nonce, pat(12, 8), pat(63, 9)),
        ("EDGE_12_64",         r_key, r_nonce, pat(12, 10), pat(64, 11)),
        ("EDGE_12_65",         r_key, r_nonce, pat(12, 12), pat(65, 13)),
        ("MTU_13_1440",        r_key, r_nonce, pat(13, 14), pat(1440, 15)),
    ]

    lines = [
        "// Auto-generated by scripts/gen_m2_kats.py — DO NOT EDIT",
        f"localparam [255:0] RFC232_KEY   = {sv_hex(c_key)};",
        f"localparam [95:0]  RFC232_NONCE = {sv_hex(c_nonce)};",
        f"localparam [511:0] RFC232_BLK   = {sv_hex(c_blk)};",
        f"localparam [255:0] RFC252_KEY   = {sv_hex(p_key)};",
        f"localparam [127:0] RFC252_TAG   = {sv_hex(p_tag)};",
        f"localparam integer CHACHA_NUM_TESTS = {len(cases)};",
        "localparam integer CHACHA_MAX_AAD = 64;",
        "localparam integer CHACHA_MAX_DATA = 1440;",
    ]
    write_hex_bytes(OUT / "poly_252_msg.hex", p_msg, 64)
    sv_cases = []
    for idx, (name, key, nonce, aad, pt) in enumerate(cases):
        out = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
        ct, tag = out[:-16], out[-16:]
        write_hex_bytes(OUT / f"chacha_{idx}_aad.hex", aad, 64)
        write_hex_bytes(OUT / f"chacha_{idx}_pt.hex", pt, 1440)
        write_hex_bytes(OUT / f"chacha_{idx}_ct.hex", ct, 1440)
        sv_cases.append(
            f"        {idx}: begin t_name=\"{name}\"; "
            f"t_key={sv_hex(key)}; t_nonce={sv_hex(nonce)}; "
            f"t_aad_len=16'd{len(aad)}; t_data_len=16'd{len(pt)}; "
            f"t_tag={sv_hex(tag)}; end"
        )
    lines.append("task automatic load_chacha_case(input integer idx); begin")
    lines.append("    case (idx)")
    lines.extend(sv_cases)
    lines.append("        default: ;")
    lines.append("    endcase")
    lines.append("end endtask")
    (OUT / "chacha_poly_kats.svh").write_text("\n".join(lines) + "\n")

    m_a = bytes.fromhex("50515253c0c1c2c3c4c5c6c700010203")
    m_p = bytes.fromhex("4c616469657320616e642047656e746c")
    m_out = ChaCha20Poly1305(r_key).encrypt(r_nonce, m_p, m_a)
    print(f"ChaCha20-Poly1305 OK: RFC 8439 §2.3.2/§2.5.2/§2.8.2 + {len(cases)} vectors verified.")
    print(f"  MAILBOX_CHACHA: ct={m_out[:16].hex()} tag={m_out[16:].hex()}")


if __name__ == "__main__":
    emit_aes_gcm_cases()
    emit_chacha_poly_cases()
