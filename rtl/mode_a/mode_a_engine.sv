// SPDX-License-Identifier: MIT
// Milestone 4 Mode A (4-VLAN NPU Zero-CPU Hardware Tunnel Engine, crypto_clk = 100 MHz):
//   - Outbound (e.g. VLAN 100 -> VLAN 102): L2+VLAN+IPv4/IPv6 -> Outer L2+VLAN+IPv4+UDP +
//     WireGuard Type-4 (proto=0) or SS-2022 AEAD-UDP 16B-AAD (proto=1) + Ciphertext + 16B Tag.
//   - Inbound  (e.g. VLAN 101 -> VLAN 103): Outer L2+VLAN+IPv4+UDP+WG/SS2022 ->
//     4-Peer CAM lookup + RFC-6479 64-bit Anti-Replay + AEAD Verify/Decrypt + Pad Strip.
`timescale 1ns/1ps
`default_nettype none

module mode_a_engine (
    input  wire         clk,
    input  wire         rst,
    // Peer session config single-word update from peer_cfg_cdc (crypto_clk)
    input  wire         pword_we,
    input  wire [4:0]   pword_idx,
    input  wire [31:0]  pword_data,
    // RX ring (from mode_a_cdc_ring)
    input  wire         rx_avail,
    input  wire [11:0]  rx_rd_len,
    output reg          rx_re    = 1'b0,
    output reg  [7:0]   rx_raddr = 8'd0,
    input  wire [63:0]  rx_rdata,
    output reg          rx_pop   = 1'b0,
    // TX ring (to mode_a_cdc_ring)
    input  wire         tx_full,
    output reg          tx_we    = 1'b0,
    output reg  [7:0]   tx_waddr = 8'd0,
    output reg  [63:0]  tx_wdata = 64'd0,
    output reg          tx_commit     = 1'b0,
    output reg  [11:0]  tx_commit_len = 12'd0,
    // Shared AEAD arbiter Client 2
    output reg          cmd_valid    = 1'b0,
    input  wire         cmd_ready,
    output reg  [8:0]   cmd_key_id   = 9'd0,
    output reg          cmd_decrypt  = 1'b0,
    output reg  [95:0]  cmd_nonce    = 96'd0,
    output reg  [15:0]  cmd_aad_len  = 16'd0,
    output reg  [15:0]  cmd_data_len = 16'd0,
    output reg  [127:0] cmd_exp_tag  = 128'd0,
    output reg          in_valid     = 1'b0,
    input  wire         in_ready,
    output reg  [127:0] in_data      = 128'd0,
    output reg  [4:0]   in_bytes     = 5'd0,
    output reg          in_is_aad    = 1'b0,
    output reg          in_last      = 1'b0,
    input  wire         out_valid,
    output wire         out_ready,
    input  wire [127:0] out_data,
    input  wire [4:0]   out_bytes,
    input  wire         out_last,
    input  wire         done_valid,
    input  wire [127:0] done_tag,
    input  wire         done_auth_ok,
    // Telemetry pulses (crypto_clk)
    output reg          ma_enc_inc    = 1'b0,
    output reg          ma_dec_inc    = 1'b0,
    output reg          ma_auth_inc   = 1'b0,
    output reg          ma_replay_inc = 1'b0,
    output reg          ma_proto_inc  = 1'b0
);
    (* keep = "true" *) reg [4:0] rst_p = 5'b11111;
    always @(posedge clk) rst_p <= {rst_p[3:0], rst};
    wire rst_r = rst_p[4];
    function automatic [127:0] bswap128(input [127:0] v);
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1)
                bswap128[127 - 8*i -: 8] = v[8*i +: 8];
        end
    endfunction

    function automatic [63:0] bswap64(input [63:0] v);
        integer i;
        begin
            for (i = 0; i < 8; i = i + 1)
                bswap64[63 - 8*i -: 8] = v[8*i +: 8];
        end
    endfunction

    function automatic [63:0] byte_mask64(input [3:0] n);
        integer i;
        begin
            byte_mask64 = 64'd0;
            for (i = 0; i < 8; i = i + 1)
                if (i < n) byte_mask64[8*i +: 8] = 8'hff;
        end
    endfunction

    // 4-Peer Hardware Tunnel Session Table & Anti-Replay State
    reg [3:0]  p_valid, p_proto, p_pad16, p_replay;
    reg [8:0]  p_ekey [0:3], p_dkey [0:3];
    reg [11:0] p_evid_in [0:3], p_evid_out [0:3], p_dvid_in [0:3], p_dvid_out [0:3];
    reg [47:0] p_wan_mac [0:3], p_src_mac [0:3], p_lan_mac [0:3];
    reg [31:0] p_sip [0:3], p_dip [0:3], p_npfx [0:3];
    reg [15:0] p_sport [0:3], p_dport [0:3];
    reg [63:0] p_tsid [0:3], p_rsid [0:3];
    reg [47:0] p_tx_cnt [0:3];
    reg [63:0] p_rmax [0:3], p_rbmap [0:3];
    reg [31:0] p_stg  [0:15];

    integer pi;
    initial begin
        p_valid = 4'd0; p_proto = 4'd0; p_pad16 = 4'd0; p_replay = 4'd0;
        for (pi = 0; pi < 16; pi = pi + 1) p_stg[pi] = 32'd0;
        for (pi = 0; pi < 4; pi = pi + 1) begin
            p_ekey[pi] = 9'd0; p_dkey[pi] = 9'd0;
            p_evid_in[pi] = 12'd0; p_evid_out[pi] = 12'd0;
            p_dvid_in[pi] = 12'd0; p_dvid_out[pi] = 12'd0;
            p_wan_mac[pi] = 48'd0; p_src_mac[pi] = 48'd0; p_lan_mac[pi] = 48'd0;
            p_sip[pi] = 32'd0; p_dip[pi] = 32'd0; p_npfx[pi] = 32'd0;
            p_sport[pi] = 16'd0; p_dport[pi] = 16'd0;
            p_tsid[pi] = 64'd0; p_rsid[pi] = 64'd0;
            p_tx_cnt[pi] = 48'd0; p_rmax[pi] = 64'd0; p_rbmap[pi] = 64'd0;
        end
    end

    // Pipelined RX BRAM streamer & 4-entry 64-bit alignment skid FIFO
    reg         rd_s1 = 1'b0, rd_stream_en = 1'b0, rd_primed = 1'b0;
    reg [7:0]   rd_addr = 8'd0;
    reg [2:0]   rd_off = 3'd0;
    reg [9:0]   rd_words_rem = 10'd0;
    reg [63:0]  rd_prev = 64'd0;
    reg [63:0]  afifo [0:3];
    reg [1:0]   af_wr = 2'd0, af_rd = 2'd0;
    reg [2:0]   af_cnt = 3'd0;
    reg         feed_half = 1'b0;
    reg [63:0]  feed_lo = 64'd0;
    reg [15:0]  feed_raw_rem = 16'd0, feed_tot_rem = 16'd0;
    // Byte-stream TX accumulator (LE bytes -> 64-bit tx_mem words)
    reg [63:0]  tx_acc = 64'd0;
    reg [2:0]   tx_acc_cnt = 3'd0;
    reg [7:0]   tx_widx = 8'd0;
    reg         tx_push_en = 1'b0;
    reg [3:0]   tx_push_n  = 4'd0;
    reg [63:0]  tx_push_d  = 64'd0;
    reg         txp_v = 1'b0;
    reg [3:0]   txp_n = 4'd0;
    reg [63:0]  txp_d = 64'd0;
    wire [63:0]  tx_push_m = txp_d & byte_mask64(txp_n);
    wire [127:0] tx_merged = {64'd0, tx_acc} | ({64'd0, tx_push_m} << {tx_acc_cnt, 3'b000});
    wire [3:0]   tx_sum    = {1'b0, tx_acc_cnt} + txp_n;

    localparam [4:0]
        S_IDLE       = 5'd0,  S_HDR_RD     = 5'd1,  S_CLASSIFY   = 5'd2,
        S_ENC_PREP1  = 5'd3,  S_ENC_PREP2  = 5'd4,  S_ENC_PREP3  = 5'd5,
        S_ENC_HDR_WR = 5'd6,  S_DEC_RPL1   = 5'd7,  S_DEC_RPL2   = 5'd8,
        S_DEC_TAG_RD = 5'd9,  S_DEC_HDR_WR = 5'd10, S_PAY_INIT   = 5'd11,
        S_CMD_WAIT   = 5'd12, S_FEED_AAD   = 5'd13, S_DATA_LOOP  = 5'd14,
        S_TAG_OUT    = 5'd15, S_DEC_L2PAD  = 5'd16, S_WAIT_DONE  = 5'd17,
        S_FLUSH      = 5'd18, S_DROP_PROTO = 5'd19, S_DROP_RPL   = 5'd20,
        S_DROP_AUTH  = 5'd21, S_CAM_MATCH  = 5'd22;

    reg [4:0]   st = S_IDLE;
    reg [3:0]   sub = 4'd0, cap_sub = 4'd0;
    reg         st_data_loop_r = 1'b0;
    reg [11:0]  frame_len = 12'd0;
    reg [63:0]  hw0 = 64'd0, hw1 = 64'd0, hw2 = 64'd0, hw3 = 64'd0;
    reg [63:0]  hw4 = 64'd0, hw5 = 64'd0, hw6 = 64'd0, hw7 = 64'd0;

    wire [47:0] rx_dst_mac   = {hw0[7:0], hw0[15:8], hw0[23:16], hw0[31:24], hw0[39:32], hw0[47:40]};
    wire [47:0] rx_src_mac   = {hw0[55:48], hw0[63:56], hw1[7:0], hw1[15:8], hw1[23:16], hw1[31:24]};
    wire [15:0] rx_tpid      = {hw1[39:32], hw1[47:40]};
    wire [11:0] rx_vid       = {hw1[51:48], hw1[63:56]};
    wire [15:0] rx_inner_et  = {hw2[7:0], hw2[15:8]};
    wire [7:0]  rx_b18       = hw2[23:16];
    wire [15:0] rx_ip4_tlen  = {hw2[39:32], hw2[47:40]};
    wire [15:0] rx_ip6_plen  = {hw2[55:48], hw2[63:56]};
    wire [7:0]  rx_ip4_proto = hw3[31:24];
    wire [15:0] rx_udp_dport = {hw5[7:0], hw5[15:8]};
    wire [15:0] rx_udp_len   = {hw5[23:16], hw5[31:24]};
    wire        rx_wg_hdr_ok = (hw5[55:48] == 8'h04) && (hw5[63:56] == 8'd0) && (hw6[15:0] == 16'd0);
    wire [31:0] rx_wg_rcvr   = hw6[47:16];
    wire [63:0] rx_ss_sid    = {hw5[55:48], hw5[63:56], hw6[7:0], hw6[15:8], hw6[23:16], hw6[31:24], hw6[39:32], hw6[47:40]};
    wire [63:0] rx_cnt_le64  = {hw7[47:0], hw6[63:48]};
    wire [63:0] rx_cnt_be64  = bswap64(rx_cnt_le64);

    // 4-Peer parallel classification
    wire [3:0] enc_hit, dec_hit;
    genvar gi;
    generate
        for (gi = 0; gi < 4; gi = gi + 1) begin : g_cam
            assign enc_hit[gi] = p_valid[gi] && (rx_tpid == 16'h8100) && (rx_vid == p_evid_in[gi]) &&
                (((rx_inner_et == 16'h0800) && (rx_b18[7:4] == 4'd4)) ||
                 ((rx_inner_et == 16'h86dd) && (rx_b18[7:4] == 4'd6)));
            assign dec_hit[gi] = p_valid[gi] && (rx_tpid == 16'h8100) && (rx_vid == p_dvid_in[gi]) &&
                (rx_inner_et == 16'h0800) && (rx_b18 == 8'h45) && (rx_ip4_proto == 8'd17) &&
                (p_proto[gi] ? ((rx_ss_sid == p_rsid[gi]) && ((p_sport[gi] == 16'd0) || (rx_udp_dport == p_sport[gi])))
                             : (rx_wg_hdr_ok && (rx_wg_rcvr == p_rsid[gi][31:0])));
        end
    endgenerate
    // Active packet working latches
    reg [1:0]   sel_peer = 2'd0;
    reg         is_dec = 1'b0, is_v6 = 1'b0;
    reg         cur_proto = 1'b0, cur_replay = 1'b0;
    reg [8:0]   cur_ekey = 9'd0, cur_dkey = 9'd0;
    reg [11:0]  cur_evid_out = 12'd0, cur_dvid_out = 12'd0;
    reg [47:0]  out_dst_mac = 48'd0, out_src_mac = 48'd0;
    reg [31:0]  cur_sip = 32'd0, cur_dip = 32'd0, cur_npfx = 32'd0;
    reg [15:0]  cur_sport = 16'd0, cur_dport = 16'd0;
    reg [63:0]  cur_tsid = 64'd0, cur_cnt = 64'd0;
    reg [15:0]  in_ip_len = 16'd0, padded_len = 16'd0, ct_len = 16'd0;
    reg [15:0]  outer_ip_len = 16'd0, outer_udp_len = 16'd0;
    reg [11:0]  tag_start = 12'd0;
    reg [15:0]  tx_ip_id = 16'h1000, tx_ip_id_cur = 16'd0;
    reg [16:0]  cs_acc = 17'd0;
    reg [15:0]  cs_term;
    wire [16:0] cs_step = {1'b0, cs_acc[15:0]} + {1'b0, cs_term} + {16'd0, cs_acc[16]};
    reg [127:0] aad_reg_128 = 128'd0;

    // 3-stage RFC-6479 Anti-Replay working registers (single 65-bit subtractor + pre-shifted bitmap)
    wire [64:0] rpl_sub_w    = {1'b0, p_rmax[sel_peer]} - {1'b0, cur_cnt};
    reg         rpl_gt       = 1'b0, rpl_hi_nz = 1'b0, rpl_hi_all1 = 1'b0;
    reg [5:0]   rpl_idx      = 6'd0, rpl_sh_pos = 6'd0;
    reg [63:0]  rpl_bmap_cur = 64'd0, rpl_bmap_nx = 64'd0;
    wire [11:0] pay_raw_len  = is_dec ? ct_len[11:0] : in_ip_len[11:0];

    // Parallel AEAD output & inner IP pad-strip state
    reg         dec_first_beat = 1'b0, dec_hdr_ok = 1'b0;
    reg [15:0]  dec_emit_rem = 16'd0;
    reg [5:0]   l2_pad_rem = 6'd0;
    reg         out_hi_v = 1'b0;
    reg [3:0]   out_hi_n = 4'd0;
    reg [63:0]  out_hi_d = 64'd0;
    reg [1:0]   tag_sub = 2'd0;
    reg         done_seen = 1'b0, done_ok_r = 1'b0;
    reg [127:0] done_tag_r = 128'd0;

    // Constant-offset 8:1 aligner
    reg [63:0] aligned_w;
    always @(*) begin
        case (rd_off)
            3'd0: aligned_w = rx_rdata;
            3'd1: aligned_w = {rx_rdata[7:0],  rd_prev[63:8]};
            3'd2: aligned_w = {rx_rdata[15:0], rd_prev[63:16]};
            3'd3: aligned_w = {rx_rdata[23:0], rd_prev[63:24]};
            3'd4: aligned_w = {rx_rdata[31:0], rd_prev[63:32]};
            3'd5: aligned_w = {rx_rdata[39:0], rd_prev[63:40]};
            3'd6: aligned_w = {rx_rdata[47:0], rd_prev[63:48]};
            default: aligned_w = {rx_rdata[55:0], rd_prev[63:56]};
        endcase
    end

    wire [63:0] af_head      = afifo[af_rd];
    wire        raw_le8      = !(|feed_raw_rem[15:4]) && (!feed_raw_rem[3] || (feed_raw_rem[2:0] == 3'd0));
    wire [3:0]  raw_chunk_n  = (feed_raw_rem == 16'd0) ? 4'd0 : (raw_le8 ? feed_raw_rem[3:0] : 4'd8);
    wire [63:0] af_head_m    = (feed_raw_rem == 16'd0) ? 64'd0 : (af_head & byte_mask64(raw_chunk_n));
    wire        tot_le8      = !(|feed_tot_rem[15:4]) && (!feed_tot_rem[3] || (feed_tot_rem[2:0] == 3'd0));
    wire [3:0]  tot_chunk_n  = tot_le8 ? feed_tot_rem[3:0] : 4'd8;
    wire        have_chunk   = (feed_raw_rem == 16'd0) || (af_cnt != 3'd0);
    wire        in_can_acc   = !in_valid || in_ready;
    wire [2:0]  af_reserved  = af_cnt + {2'd0, rx_re} + {2'd0, rd_s1};
    wire        rx_can_issue = rd_stream_en && (rd_words_rem != 10'd0) && (af_reserved < 3'd4);
    assign out_ready = st_data_loop_r && !out_hi_v;
    wire [127:0] out_le_w   = bswap128(out_data);
    wire [3:0]   d_ver_w    = out_data[127:124];
    wire [15:0]  d_tlen_w   = (d_ver_w == 4'd4) ? out_data[111:96] : (16'd40 + out_data[95:80]);
    wire         d_ok_w     = (((d_ver_w == 4'd4) && (d_tlen_w >= 16'd20)) ||
                               ((d_ver_w == 4'd6) && (d_tlen_w >= 16'd40))) && (d_tlen_w <= ct_len);

    wire [15:0]  rem_cap_w  = (!is_dec) ? {11'd0, out_bytes} :
                              (dec_first_beat ? {11'd0, out_bytes} : dec_emit_rem);
    wire [4:0]   eff_b_w    = ({11'd0, out_bytes} <= rem_cap_w) ? out_bytes : rem_cap_w[4:0];
    wire         eff_has_hi = eff_b_w[4] || (eff_b_w[3] && (|eff_b_w[2:0]));
    wire [3:0]   eff_lo_n   = eff_has_hi ? 4'd8 : eff_b_w[3:0];
    wire [3:0]   eff_hi_n   = eff_b_w[4] ? 4'd8 : {1'b0, eff_b_w[2:0]};
    wire [3:0]   l2_push_n  = (|l2_pad_rem[5:3]) ? 4'd8 : {1'b0, l2_pad_rem[2:0]};
    wire [127:0] tag_le_w   = bswap128(done_tag_r);

    wire [31:0]  wg_tsid_le = {cur_tsid[7:0], cur_tsid[15:8], cur_tsid[23:16], cur_tsid[31:24]};
    reg [11:0]   final_tx_len = 12'd0;
    reg          af_pop;
    wire         af_push = rd_s1 && rd_stream_en && rd_primed;

    always @(*) begin
        tx_push_en = 1'b0; tx_push_n = 4'd0; tx_push_d = 64'd0; af_pop = 1'b0;
        cs_term = 16'd0;
        case (st)
            S_ENC_PREP1: cs_term = cur_sip[31:16];
            S_ENC_PREP2: cs_term = cur_sip[15:0];
            S_ENC_PREP3: cs_term = (sub == 4'd0) ? cur_dip[31:16] : cur_dip[15:0];
            S_ENC_HDR_WR: begin
                if (sub == 4'd0)      cs_term = outer_ip_len;
                else if (sub == 4'd1) cs_term = tx_ip_id_cur;
                tx_push_en = 1'b1;
                tx_push_n  = (sub == 4'd7) ? 4'd6 : 4'd8;
                case (sub)
                    4'd0: tx_push_d = bswap64({out_dst_mac, out_src_mac[47:32]});
                    4'd1: tx_push_d = bswap64({out_src_mac[31:0], 16'h8100, 4'd0, cur_evid_out});
                    4'd2: tx_push_d = bswap64({16'h0800, 16'h4500, outer_ip_len, tx_ip_id_cur});
                    4'd3: tx_push_d = bswap64({16'h0000, 16'h4011, ~cs_acc[15:0], cur_sip[31:16]});
                    4'd4: tx_push_d = bswap64({cur_sip[15:0], cur_dip, cur_sport});
                    4'd5: tx_push_d = bswap64({cur_dport, outer_udp_len, 16'h0000,
                                               cur_proto ? cur_tsid[63:48] : 16'h0400});
                    4'd6: tx_push_d = cur_proto ? bswap64({cur_tsid[47:0], cur_cnt[63:48]})
                                                : bswap64({16'h0000, wg_tsid_le, cur_cnt[7:0], cur_cnt[15:8]});
                    default: tx_push_d = cur_proto ? bswap64({cur_cnt[47:0], 16'd0})
                                                   : {16'd0, cur_cnt[63:16]};
                endcase
            end
            S_DEC_HDR_WR: begin
                tx_push_en = 1'b1;
                if (sub == 4'd0) begin
                    tx_push_n = 4'd8; tx_push_d = bswap64({out_dst_mac, out_src_mac[47:32]});
                end else if (sub == 4'd1) begin
                    tx_push_n = 4'd8; tx_push_d = bswap64({out_src_mac[31:0], 16'h8100, 4'd0, cur_dvid_out});
                end else begin
                    tx_push_n = 4'd2; tx_push_d = 64'h0000_0000_0000_0008;
                end
            end
            S_DEC_TAG_RD: if (af_cnt != 3'd0) af_pop = 1'b1;
            S_DATA_LOOP: begin
                if ((feed_tot_rem != 16'd0) && (feed_raw_rem != 16'd0) && (af_cnt != 3'd0)) begin
                    if ((!feed_half && !tot_le8) || in_can_acc) af_pop = 1'b1;
                end
                if (out_hi_v) begin
                    tx_push_en = 1'b1; tx_push_n = out_hi_n; tx_push_d = out_hi_d;
                end else if (out_valid && (eff_lo_n != 4'd0)) begin
                    tx_push_en = 1'b1; tx_push_n = eff_lo_n; tx_push_d = out_le_w[63:0];
                end
            end
            S_TAG_OUT: begin
                tx_push_en = 1'b1; tx_push_n = 4'd8;
                tx_push_d  = (tag_sub == 2'd0) ? tag_le_w[63:0] : tag_le_w[127:64];
            end
            S_DEC_L2PAD: if (l2_pad_rem != 6'd0) begin
                tx_push_en = 1'b1; tx_push_n = l2_push_n; tx_push_d = 64'd0;
            end
            default: ;
        endcase
    end
    reg [3:0]   enc_hit_r = 4'd0, dec_hit_r = 4'd0;
    reg [15:0]  raw_in_iplen_r = 16'd0;
    wire [1:0]  enc_sel = enc_hit_r[0] ? 2'd0 : (enc_hit_r[1] ? 2'd1 : (enc_hit_r[2] ? 2'd2 : 2'd3));
    wire [1:0]  dec_sel = dec_hit_r[0] ? 2'd0 : (dec_hit_r[1] ? 2'd1 : (dec_hit_r[2] ? 2'd2 : 2'd3));
    wire [15:0] raw_in_iplen = (rx_inner_et == 16'h0800) ? rx_ip4_tlen : (16'd40 + rx_ip6_plen);
    wire [1:0]  p_cid = pword_data[1:0];
    wire        p_commit = pword_we && (pword_idx == 5'd16) && pword_data[31];
    wire unused_ma = &{1'b0, out_last, is_v6, tag_start[11], rd_prev[7:0],
                       p_stg[4][15:0], p_stg[8][31:28], p_stg[8][15:12],
                       p_stg[9][31:28], p_stg[9][15:12],
                       hw1[55:52], hw2[31:24], hw3[63:32], hw3[23:0], hw4, hw5[47:32], hw7[63:48]};

    always @(posedge clk) begin
        if (pword_we && !pword_idx[4])
            p_stg[pword_idx[3:0]] <= pword_data;
        if (p_commit) begin
            p_ekey[p_cid]     <= pword_data[16:8];
            p_dkey[p_cid]     <= pword_data[25:17];
            p_evid_in[p_cid]  <= p_stg[8][27:16];
            p_evid_out[p_cid] <= p_stg[8][11:0];
            p_dvid_in[p_cid]  <= p_stg[9][27:16];
            p_dvid_out[p_cid] <= p_stg[9][11:0];
            p_wan_mac[p_cid]  <= {p_stg[0], p_stg[1][31:16]};
            p_src_mac[p_cid]  <= {p_stg[1][15:0], p_stg[2]};
            p_lan_mac[p_cid]  <= {p_stg[3], p_stg[4][31:16]};
            p_sip[p_cid]      <= p_stg[5];
            p_dip[p_cid]      <= p_stg[6];
            p_sport[p_cid]    <= p_stg[7][31:16];
            p_dport[p_cid]    <= p_stg[7][15:0];
            p_tsid[p_cid]     <= {p_stg[10], p_stg[11]};
            p_rsid[p_cid]     <= {p_stg[12], p_stg[13]};
            p_npfx[p_cid]     <= p_stg[14];
            p_tx_cnt[p_cid]   <= {16'd0, p_stg[15]};
            p_rmax[p_cid]     <= 64'd0;
            p_rbmap[p_cid]    <= 64'd0;
        end
        if (rst_r) begin
            p_valid <= 4'd0; p_proto <= 4'd0; p_pad16 <= 4'd0; p_replay <= 4'd0;
            st <= S_IDLE; sub <= 4'd0; cap_sub <= 4'd0; st_data_loop_r <= 1'b0;
            rx_re <= 1'b0; rx_raddr <= 8'd0; rx_pop <= 1'b0;
            tx_we <= 1'b0; tx_waddr <= 8'd0; tx_wdata <= 64'd0;
            tx_commit <= 1'b0; tx_commit_len <= 12'd0;
            cmd_valid <= 1'b0; in_valid <= 1'b0;
            ma_enc_inc <= 1'b0; ma_dec_inc <= 1'b0;
            ma_auth_inc <= 1'b0; ma_replay_inc <= 1'b0; ma_proto_inc <= 1'b0;
            rd_s1 <= 1'b0; rd_stream_en <= 1'b0; rd_words_rem <= 10'd0; rd_primed <= 1'b0;
            af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0;
            feed_half <= 1'b0; feed_raw_rem <= 16'd0; feed_tot_rem <= 16'd0;
            tx_acc <= 64'd0; tx_acc_cnt <= 3'd0; tx_widx <= 8'd0;
            out_hi_v <= 1'b0; done_seen <= 1'b0; done_ok_r <= 1'b0;
            txp_v <= 1'b0; txp_n <= 4'd0; txp_d <= 64'd0;
        end else begin
            if (p_commit) begin
                p_valid[p_cid]  <= pword_data[2];
                p_proto[p_cid]  <= pword_data[3];
                p_pad16[p_cid]  <= pword_data[4];
                p_replay[p_cid] <= pword_data[5];
            end
            rx_re <= 1'b0; rx_pop <= 1'b0; tx_we <= 1'b0; tx_commit <= 1'b0;
            ma_enc_inc <= 1'b0; ma_dec_inc <= 1'b0;
            ma_auth_inc <= 1'b0; ma_replay_inc <= 1'b0; ma_proto_inc <= 1'b0;
            rd_s1 <= rx_re;
            if (done_valid) begin
                done_seen <= 1'b1; done_tag_r <= done_tag; done_ok_r <= done_auth_ok;
            end
            txp_v <= tx_push_en && (tx_push_n != 4'd0);
            txp_n <= tx_push_n; txp_d <= tx_push_d;
            if (txp_v) begin
                if (tx_sum >= 4'd8) begin
                    tx_we <= 1'b1; tx_waddr <= tx_widx; tx_wdata <= tx_merged[63:0];
                    tx_widx <= tx_widx + 8'd1; tx_acc <= tx_merged[127:64]; tx_acc_cnt <= tx_sum[2:0];
                end else begin
                    tx_acc <= tx_merged[63:0]; tx_acc_cnt <= tx_sum[2:0];
                end
            end
            if (rx_can_issue) begin
                rx_re <= 1'b1; rx_raddr <= rd_addr; rd_addr <= rd_addr + 8'd1;
                rd_words_rem <= rd_words_rem - 10'd1;
            end
            if (rd_s1 && rd_stream_en) begin
                rd_prev <= rx_rdata;
                if (!rd_primed) rd_primed <= 1'b1;
                else begin afifo[af_wr] <= aligned_w; af_wr <= af_wr + 2'd1; end
            end
            if (af_pop) af_rd <= af_rd + 2'd1;
            af_cnt <= af_cnt + {2'd0, af_push} - {2'd0, af_pop};
            case (st)
                S_IDLE: begin
                    rd_stream_en <= 1'b0; rd_words_rem <= 10'd0; st_data_loop_r <= 1'b0;
                    af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0;
                    feed_half <= 1'b0; out_hi_v <= 1'b0; done_seen <= 1'b0;
                    tx_acc <= 64'd0; tx_acc_cnt <= 3'd0; tx_widx <= 8'd0;
                    sub <= 4'd0; cap_sub <= 4'd0;
                    if (rx_avail && !tx_full && !rx_pop && !tx_commit) begin
                        frame_len <= rx_rd_len;
                        if (rx_rd_len < 12'd38 || rx_rd_len > 12'd1970) st <= S_DROP_PROTO;
                        else begin rx_re <= 1'b1; rx_raddr <= 8'd0; sub <= 4'd1; st <= S_HDR_RD; end
                    end
                end
                S_HDR_RD: begin
                    if (sub < 4'd8) begin
                        rx_re <= 1'b1; rx_raddr <= {4'd0, sub}; sub <= sub + 4'd1;
                    end
                    if (rd_s1) begin
                        case (cap_sub)
                            4'd0: hw0 <= rx_rdata; 4'd1: hw1 <= rx_rdata;
                            4'd2: hw2 <= rx_rdata; 4'd3: hw3 <= rx_rdata;
                            4'd4: hw4 <= rx_rdata; 4'd5: hw5 <= rx_rdata;
                            4'd6: hw6 <= rx_rdata; default: hw7 <= rx_rdata;
                        endcase
                        if (cap_sub == 4'd7) begin sub <= 4'd0; cap_sub <= 4'd0; st <= S_CAM_MATCH; end
                        else cap_sub <= cap_sub + 4'd1;
                    end
                end
                S_CAM_MATCH: begin
                    enc_hit_r      <= enc_hit;
                    dec_hit_r      <= dec_hit;
                    raw_in_iplen_r <= raw_in_iplen;
                    st             <= S_CLASSIFY;
                end
                S_CLASSIFY: begin
                    if (|enc_hit_r) begin
                        sel_peer <= enc_sel; is_dec <= 1'b0; is_v6 <= (rx_inner_et == 16'h86dd);
                        cur_proto <= p_proto[enc_sel];
                        cur_ekey <= p_ekey[enc_sel]; cur_evid_out <= p_evid_out[enc_sel];
                        out_dst_mac <= (p_wan_mac[enc_sel] != 48'd0) ? p_wan_mac[enc_sel] : rx_src_mac;
                        out_src_mac <= (p_src_mac[enc_sel] != 48'd0) ? p_src_mac[enc_sel] : rx_dst_mac;
                        cur_sip <= p_sip[enc_sel]; cur_dip <= p_dip[enc_sel];
                        cur_sport <= p_sport[enc_sel]; cur_dport <= p_dport[enc_sel];
                        cur_tsid <= p_tsid[enc_sel]; cur_npfx <= p_npfx[enc_sel];
                        cur_cnt <= {16'd0, p_tx_cnt[enc_sel]}; in_ip_len <= raw_in_iplen_r;
                        cs_acc <= 17'h08511;
                        padded_len <= (p_pad16[enc_sel] && (raw_in_iplen_r[3:0] != 4'd0)) ?
                                      ((raw_in_iplen_r + 16'd15) & 16'hfff0) : raw_in_iplen_r;
                        st <= S_ENC_PREP1;
                    end else if (|dec_hit_r) begin
                        sel_peer <= dec_sel; is_dec <= 1'b1;
                        cur_proto <= p_proto[dec_sel]; cur_replay <= p_replay[dec_sel];
                        cur_dkey <= p_dkey[dec_sel]; cur_dvid_out <= p_dvid_out[dec_sel];
                        out_dst_mac <= (p_lan_mac[dec_sel] != 48'd0) ? p_lan_mac[dec_sel] : rx_src_mac;
                        out_src_mac <= (p_src_mac[dec_sel] != 48'd0) ? p_src_mac[dec_sel] : rx_dst_mac;
                        cur_npfx <= p_npfx[dec_sel];
                        cur_cnt <= p_proto[dec_sel] ? rx_cnt_be64 : rx_cnt_le64;
                        aad_reg_128 <= {rx_ss_sid, rx_cnt_be64};
                        ct_len <= rx_udp_len - 16'd40;
                        if ((rx_udp_len < 16'd60) || ((16'd38 + rx_udp_len) > {4'd0, frame_len}))
                            st <= S_DROP_PROTO;
                        else st <= S_DEC_RPL1;
                    end else begin
                        st <= S_DROP_PROTO;
                    end
                end
                S_ENC_PREP1: begin
                    if ((in_ip_len < (is_v6 ? 16'd40 : 16'd20)) ||
                        ((16'd18 + in_ip_len) > {4'd0, frame_len}) || (padded_len > 16'd1888))
                        st <= S_DROP_PROTO;
                    else begin
                        outer_udp_len <= 16'd40 + padded_len;
                        outer_ip_len  <= 16'd60 + padded_len;
                        tx_ip_id_cur  <= tx_ip_id; tx_ip_id <= tx_ip_id + 16'd1;
                        p_tx_cnt[sel_peer] <= cur_cnt[47:0] + 48'd1;
                        cs_acc <= cs_step;
                        st <= S_ENC_PREP2;
                    end
                end
                S_ENC_PREP2: begin
                    cs_acc <= cs_step;
                    st <= S_ENC_PREP3;
                end
                S_ENC_PREP3: begin
                    cs_acc <= cs_step;
                    if (sub == 4'd0) begin
                        sub <= 4'd1;
                    end else begin
                        aad_reg_128 <= {cur_tsid, cur_cnt};
                        final_tx_len <= 12'd78 + padded_len[11:0];
                        sub <= 4'd0; st <= S_ENC_HDR_WR;
                    end
                end
                S_ENC_HDR_WR: begin
                    if (sub <= 4'd2) cs_acc <= cs_step;
                    if (sub < 4'd7) sub <= sub + 4'd1;
                    else begin sub <= 4'd0; st <= S_PAY_INIT; end
                end
                S_DEC_RPL1: begin
                    rpl_gt       <= rpl_sub_w[64];
                    rpl_hi_nz    <= (|rpl_sub_w[63:6]);
                    rpl_hi_all1  <= (&rpl_sub_w[63:6]) && (|rpl_sub_w[5:0]);
                    rpl_idx      <= rpl_sub_w[5:0];
                    rpl_sh_pos   <= 6'd0 - rpl_sub_w[5:0];
                    rpl_bmap_cur <= p_rbmap[sel_peer];
                    tag_start    <= 12'd62 + ct_len[11:0];
                    st           <= S_DEC_RPL2;
                end
                S_DEC_RPL2: begin
                    rpl_bmap_nx <= rpl_gt ? (rpl_hi_all1 ? ((rpl_bmap_cur << rpl_sh_pos) | 64'd1) : 64'd1)
                                          : (rpl_bmap_cur | (64'd1 << rpl_idx));
                    if (cur_replay && !rpl_gt && (rpl_hi_nz || rpl_bmap_cur[rpl_idx]))
                        st <= S_DROP_RPL;
                    else begin
                        af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0; feed_half <= 1'b0;
                        rd_addr <= tag_start[10:3]; rd_off <= tag_start[2:0];
                        rd_primed <= (tag_start[2:0] == 3'd0);
                        rd_words_rem <= 10'd2 + {9'd0, (tag_start[2:0] != 3'd0)};
                        rd_stream_en <= 1'b1; st <= S_DEC_TAG_RD;
                    end
                end
                S_DEC_TAG_RD: if (af_cnt != 3'd0) begin
                    if (!feed_half) begin
                        feed_lo <= af_head; feed_half <= 1'b1;
                    end else begin
                        cmd_exp_tag <= bswap128({af_head, feed_lo}); feed_half <= 1'b0;
                        rd_stream_en <= 1'b0; rd_words_rem <= 10'd0; sub <= 4'd0; st <= S_DEC_HDR_WR;
                    end
                end
                S_DEC_HDR_WR: begin
                    if (sub < 4'd2) sub <= sub + 4'd1;
                    else begin sub <= 4'd0; st <= S_PAY_INIT; end
                end
                S_PAY_INIT: if (!rx_re && !rd_s1) begin
                    af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0; feed_half <= 1'b0;
                    done_seen <= 1'b0; done_ok_r <= 1'b0; out_hi_v <= 1'b0;
                    dec_first_beat <= 1'b1; dec_hdr_ok <= 1'b0; l2_pad_rem <= 6'd0;
                    rd_addr <= is_dec ? 8'd7 : 8'd2;
                    rd_off  <= is_dec ? 3'd6 : 3'd2;
                    rd_primed <= 1'b0;
                    rd_words_rem <= {1'b0, pay_raw_len[11:3]} + ((|pay_raw_len[2:0]) ? 10'd2 : 10'd1);
                    rd_stream_en <= 1'b1;
                    feed_raw_rem <= is_dec ? ct_len : in_ip_len;
                    feed_tot_rem <= is_dec ? ct_len : padded_len;
                    cmd_valid    <= 1'b1;
                    cmd_key_id   <= is_dec ? cur_dkey : cur_ekey;
                    cmd_decrypt  <= is_dec;
                    cmd_nonce    <= cur_proto ? {cur_npfx, cur_cnt} : {32'd0, bswap64(cur_cnt)};
                    cmd_aad_len  <= cur_proto ? 16'd16 : 16'd0;
                    cmd_data_len <= is_dec ? ct_len : padded_len;
                    if (!is_dec) cmd_exp_tag <= 128'd0;
                    st <= S_CMD_WAIT;
                end
                S_CMD_WAIT: if (cmd_valid && cmd_ready) begin
                    cmd_valid <= 1'b0;
                    if (cur_proto) st <= S_FEED_AAD;
                    else begin st_data_loop_r <= 1'b1; st <= S_DATA_LOOP; end
                end
                S_FEED_AAD: if (in_can_acc) begin
                    in_valid <= 1'b1; in_is_aad <= 1'b1; in_last <= 1'b1;
                    in_bytes <= 5'd16; in_data <= aad_reg_128;
                    st_data_loop_r <= 1'b1; st <= S_DATA_LOOP;
                end
                S_DATA_LOOP: begin
                    if (in_valid && in_ready) in_valid <= 1'b0;
                    if ((feed_tot_rem != 16'd0) && have_chunk) begin
                        if ((!feed_half && !tot_le8) || in_can_acc) begin
                            feed_raw_rem <= feed_raw_rem - {12'd0, raw_chunk_n};
                            feed_tot_rem <= feed_tot_rem - {12'd0, tot_chunk_n};
                        end
                        if (!feed_half && !tot_le8) begin
                            feed_lo <= af_head_m; feed_half <= 1'b1;
                        end else if (in_can_acc) begin
                            in_valid <= 1'b1; in_is_aad <= 1'b0; in_last <= tot_le8;
                            in_bytes <= feed_half ? (5'd8 + {1'b0, tot_chunk_n}) : {1'b0, tot_chunk_n};
                            in_data  <= feed_half ? bswap128({af_head_m, feed_lo}) : bswap128({64'd0, af_head_m});
                            feed_half <= 1'b0;
                        end
                    end
                    if (out_hi_v) begin
                        out_hi_v <= 1'b0;
                    end else if (out_valid) begin
                        if (eff_has_hi) begin
                            out_hi_v <= 1'b1; out_hi_n <= eff_hi_n; out_hi_d <= out_le_w[127:64];
                        end
                        if (is_dec) begin
                            if (dec_first_beat) begin
                                dec_first_beat <= 1'b0; dec_hdr_ok <= d_ok_w;
                                dec_emit_rem <= d_ok_w ? (d_tlen_w - 16'd16) : 16'd0;
                                l2_pad_rem   <= (d_ok_w && (d_tlen_w < 16'd42)) ? (6'd42 - d_tlen_w[5:0]) : 6'd0;
                                final_tx_len <= (!d_ok_w || (d_tlen_w < 16'd42)) ? 12'd60 : (12'd18 + d_tlen_w[11:0]);
                                if (d_ver_w == 4'd6) tx_acc[15:0] <= 16'hdd86;
                            end else begin
                                dec_emit_rem <= dec_emit_rem - {11'd0, eff_b_w};
                            end
                        end
                    end
                    if ((feed_tot_rem == 16'd0) && !in_valid && !out_hi_v && !out_valid && done_seen) begin
                        st_data_loop_r <= 1'b0; rd_stream_en <= 1'b0; rd_words_rem <= 10'd0;
                        if (!is_dec) begin tag_sub <= 2'd0; st <= S_TAG_OUT; end
                        else st <= S_WAIT_DONE;
                    end
                end
                S_TAG_OUT: begin
                    if (tag_sub == 2'd0) tag_sub <= 2'd1;
                    else st <= S_FLUSH;
                end
                S_WAIT_DONE: begin
                    if (!done_ok_r) st <= S_DROP_AUTH;
                    else if (!dec_hdr_ok) st <= S_DROP_PROTO;
                    else begin
                        if (rpl_gt)
                            p_rmax[sel_peer] <= cur_cnt;
                        p_rbmap[sel_peer] <= rpl_bmap_nx;
                        st <= (l2_pad_rem != 6'd0) ? S_DEC_L2PAD : S_FLUSH;
                    end
                end
                S_DEC_L2PAD: begin
                    if (l2_pad_rem <= 6'd8) begin l2_pad_rem <= 6'd0; st <= S_FLUSH; end
                    else l2_pad_rem <= l2_pad_rem - 6'd8;
                end
                S_FLUSH: if (!txp_v) begin
                    if (tx_acc_cnt != 3'd0) begin
                        tx_we <= 1'b1; tx_waddr <= tx_widx; tx_wdata <= tx_acc; tx_acc_cnt <= 3'd0;
                    end else begin
                        rx_pop <= 1'b1; tx_commit <= 1'b1; tx_commit_len <= final_tx_len;
                        if (is_dec) ma_dec_inc <= 1'b1; else ma_enc_inc <= 1'b1;
                        st <= S_IDLE;
                    end
                end
                S_DROP_PROTO: begin rx_pop <= 1'b1; ma_proto_inc  <= 1'b1; st <= S_IDLE; end
                S_DROP_RPL:   begin rx_pop <= 1'b1; ma_replay_inc <= 1'b1; st <= S_IDLE; end
                S_DROP_AUTH:  begin rx_pop <= 1'b1; ma_auth_inc   <= 1'b1; st <= S_IDLE; end
                default: st <= S_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
