// SPDX-License-Identifier: MIT
// Milestone 3 top-level (dual-clock, Mode B 0x88B5 + 0x88B6 mgmt + M1 loopback):
//   - init_clk   (125.00 MHz): gtp_startup + PLLE2_ADV input
//   - line_clk   (156.25 MHz): Bank 216 Ch0 2500BASE-X PHY + MAC + m3_frame_engine + m3_ctrl_regs
//   - crypto_clk (100.00 MHz): key_table + aead_engine + aead_arbiter + mode_b_engine
// IMPORTANT: Bank 216 Channel 0 ONLY. Bank 213 optical quad is NEVER touched.
`timescale 1ns/1ps
`default_nettype none

module g7615_m4_dual_top (
    input  wire refp,
    input  wire refn,
    input  wire rxp,
    input  wire rxn,
    output wire txp,
    output wire txn
);
    wire        line_clk, init_clk, line_reset, gtp_link;
    wire [15:0] tx_d, rx_d;
    wire [1:0]  tx_k, rx_k;
    wire        rx_err;

    wire [15:0] rx_tdata, tx_tdata;
    wire [1:0]  rx_tkeep, tx_tkeep;
    wire        rx_tvalid, rx_tlast, rx_tuser_err;
    wire        tx_tvalid, tx_tready, tx_tlast;

    wire        reg_we, loopback_en, swap_mac_en, mode_b_en, mode_a_en, qos_ma_prio;
    wire [15:0] reg_addr;
    wire [31:0] reg_wdata, reg_rdata;
    wire        rx_fifo_ovf_inc, tx_fifo_ovf_inc;
    wire        rx_frames_inc, tx_frames_inc, crc_err_inc, ctrl_frames_inc;
    wire        mb_rx_frames_inc, mb_tx_frames_inc, mb_drop_l_inc, ma_drop_l_inc;

    // Isolate line_reset fanout from u_phy.release_sync
    reg line_rst_core = 1'b1;
    always @(posedge line_clk) line_rst_core <= line_reset;

    // PLLE2_BASE: 125 MHz init_clk -> VCO 1000 MHz / 10 = 100.000 MHz crypto_clk
    wire pll_fb, pll_fb_buf, crypto_clk_u, crypto_clk, pll_locked;
    PLLE2_BASE #(
        .BANDWIDTH("OPTIMIZED"),
        .CLKIN1_PERIOD(8.0),
        .DIVCLK_DIVIDE(1),
        .CLKFBOUT_MULT(8),
        .CLKOUT0_DIVIDE(8)
    ) u_crypto_pll (
        .CLKIN1(init_clk),
        .CLKFBIN(pll_fb_buf),
        .CLKFBOUT(pll_fb),
        .CLKOUT0(crypto_clk_u),
        .LOCKED(pll_locked),
        .PWRDWN(1'b0),
        .RST(1'b0)
    );
    BUFG u_pll_fb_bufg (.I(pll_fb), .O(pll_fb_buf));
    BUFG u_crypto_bufg (.I(crypto_clk_u), .O(crypto_clk));

    reg [1:0] crypto_rst_sr = 2'b11;
    always @(posedge crypto_clk)
        crypto_rst_sr <= {crypto_rst_sr[0], line_rst_core || !pll_locked};
    wire crypto_reset = crypto_rst_sr[1];

    // KAT mailbox & key-table CDC wires
    wire         l_kt_wr_en, l_kt_wr_valid, l_kt_wr_dir;
    wire [8:0]   l_kt_wr_addr;
    wire [1:0]   l_kt_wr_alg;
    wire [255:0] l_kt_wr_key;
    wire         l_kat_cmd_valid, l_kat_cmd_ready, l_kat_cmd_decrypt;
    wire [8:0]   l_kat_cmd_key_id;
    wire [95:0]  l_kat_cmd_nonce;
    wire [15:0]  l_kat_cmd_aad_len, l_kat_cmd_data_len;
    wire [127:0] l_kat_cmd_exp_tag, l_kat_in_data, l_kat_out_data, l_kat_done_tag;
    wire         l_kat_in_valid, l_kat_in_ready, l_kat_in_is_aad, l_kat_in_last;
    wire [4:0]   l_kat_in_bytes;
    wire         l_kat_out_valid, l_kat_out_ready;
    wire         l_kat_done_valid, l_kat_done_auth_ok;
    wire         l_aes_blk_pulse, l_cc_blk_pulse, l_auth_fail_pulse;

    wire         c_kt_wr_en, c_kt_wr_valid, c_kt_wr_dir;
    wire [8:0]   c_kt_wr_addr, c_kt_rd_addr;
    wire [1:0]   c_kt_wr_alg, c_kt_rd_alg;
    wire [255:0] c_kt_wr_key, c_kt_rd_key;
    wire         c_kt_rd_en, c_kt_rd_valid, c_kt_rd_dir;

    wire         c0_cmd_valid, c0_cmd_ready, c0_cmd_decrypt;
    wire [8:0]   c0_cmd_key_id;
    wire [95:0]  c0_cmd_nonce;
    wire [15:0]  c0_cmd_aad_len, c0_cmd_data_len;
    wire [127:0] c0_cmd_exp_tag, c0_in_data, c0_out_data, c0_done_tag;
    wire         c0_in_valid, c0_in_ready, c0_in_is_aad, c0_in_last;
    wire [4:0]   c0_in_bytes;
    wire         c0_out_valid, c0_out_ready, c0_done_valid, c0_done_auth_ok;

    // Mode B ring & arbiter wires
    wire         l_mb_rx_we, l_mb_rx_commit, l_mb_rx_full;
    wire [7:0]   l_mb_rx_waddr, l_mb_tx_raddr;
    wire [63:0]  l_mb_rx_wdata, l_mb_tx_rdata;
    wire [11:0]  l_mb_rx_commit_len, l_mb_tx_rd_len;
    wire         l_mb_tx_avail, l_mb_tx_re, l_mb_tx_pop;
    wire         l_mb_ops_inc, l_mb_drop_c_inc;

    wire [15:0]  c_mb_rx_valid_mask;
    wire [127:0] c_mb_rx_tag_flat;
    wire [3:0]   c_mb_rx_head_idx, c_mb_rx_sel;
    wire         c_mb_rx_re, c_mb_rx_pop;
    wire [11:0]  c_mb_rx_rd_len, c_mb_tx_commit_len;
    wire [7:0]   c_mb_rx_raddr, c_mb_tx_waddr;
    wire [63:0]  c_mb_rx_rdata, c_mb_tx_wdata;
    wire         c_mb_tx_full, c_mb_tx_we, c_mb_tx_commit;
    wire         c_mb_ops_inc, c_mb_drop_inc;

    wire         c1_cmd_valid, c1_cmd_ready, c1_cmd_decrypt;
    wire [8:0]   c1_cmd_key_id;
    wire [95:0]  c1_cmd_nonce;
    wire [15:0]  c1_cmd_aad_len, c1_cmd_data_len;
    wire [127:0] c1_cmd_exp_tag, c1_in_data, c1_out_data, c1_done_tag;
    wire         c1_in_valid, c1_in_ready, c1_in_is_aad, c1_in_last;
    wire [4:0]   c1_in_bytes, c1_out_bytes;
    wire         c1_out_valid, c1_out_ready, c1_out_last, c1_done_valid, c1_done_auth_ok;

    // Mode A ring, peer CDC & arbiter Client 2 wires
    wire [11:0]  l_query_vid;
    wire         l_query_vid_hit, l_pword_we, c_pword_we;
    wire [4:0]   l_pword_idx, c_pword_idx;
    wire [31:0]  l_pword_data, c_pword_data;
    wire [3:0]   l_peer_mask;
    wire         l_ma_rx_we, l_ma_rx_commit, l_ma_rx_full;
    wire [7:0]   l_ma_rx_waddr, l_ma_tx_raddr;
    wire [63:0]  l_ma_rx_wdata, l_ma_tx_rdata;
    wire [11:0]  l_ma_rx_commit_len, l_ma_tx_rd_len;
    wire         l_ma_tx_avail, l_ma_tx_re, l_ma_tx_pop;
    wire         l_ma_ring_ops_u, l_ma_ring_drop_u;
    wire         c_ma_rx_avail, c_ma_rx_re, c_ma_rx_pop;
    wire [11:0]  c_ma_rx_rd_len, c_ma_tx_commit_len;
    wire [7:0]   c_ma_rx_raddr, c_ma_tx_waddr;
    wire [63:0]  c_ma_rx_rdata, c_ma_tx_wdata;
    wire         c_ma_tx_full, c_ma_tx_we, c_ma_tx_commit;
    wire         c_ma_enc_inc, c_ma_dec_inc, c_ma_auth_inc, c_ma_replay_inc, c_ma_proto_inc;
    wire         l_ma_enc_inc, l_ma_dec_inc, l_ma_auth_inc, l_ma_replay_inc, l_ma_proto_inc;

    wire         c2_cmd_valid, c2_cmd_ready, c2_cmd_decrypt;
    wire [8:0]   c2_cmd_key_id;
    wire [95:0]  c2_cmd_nonce;
    wire [15:0]  c2_cmd_aad_len, c2_cmd_data_len;
    wire [127:0] c2_cmd_exp_tag, c2_in_data, c2_out_data, c2_done_tag;
    wire         c2_in_valid, c2_in_ready, c2_in_is_aad, c2_in_last;
    wire [4:0]   c2_in_bytes, c2_out_bytes;
    wire         c2_out_valid, c2_out_ready, c2_out_last, c2_done_valid, c2_done_auth_ok;

    reg [1:0] qos_sync_c = 2'b00;
    always @(posedge crypto_clk) qos_sync_c <= {qos_sync_c[0], qos_ma_prio};
    reg [1:0] mb_txf_l = 2'b00, ma_txf_l = 2'b00;
    always @(posedge line_clk) begin
        mb_txf_l <= {mb_txf_l[0], c_mb_tx_full};
        ma_txf_l <= {ma_txf_l[0], c_ma_tx_full};
    end
    wire unused_top = l_ma_ring_ops_u ^ l_ma_ring_drop_u;

    wire         e_cmd_valid, e_cmd_ready, e_cmd_decrypt;
    wire [8:0]   e_cmd_key_id;
    wire [95:0]  e_cmd_nonce;
    wire [15:0]  e_cmd_aad_len, e_cmd_data_len;
    wire [127:0] e_cmd_exp_tag, e_in_data, e_out_data, e_done_tag;
    wire         e_in_valid, e_in_ready, e_in_is_aad, e_in_last;
    wire [4:0]   e_in_bytes, e_out_bytes;
    wire         e_out_valid, e_out_ready, e_out_last, e_done_valid, e_done_auth_ok;
    wire         c_aes_blk_pulse, c_cc_blk_pulse, c_auth_fail_pulse;

    gtp_2500basex_phy u_phy (
        .refp(refp), .refn(refn), .rxp(rxp), .rxn(rxn), .txp(txp), .txn(txn),
        .line_clk(line_clk), .init_clk(init_clk), .line_reset(line_reset),
        .tx_d(tx_d), .tx_k(tx_k), .rx_d(rx_d), .rx_k(rx_k), .rx_err(rx_err),
        .link(gtp_link)
    );

    eth_mac_2500 u_mac (
        .clk(line_clk), .rst(line_rst_core), .link_up(gtp_link),
        .rx_d(rx_d), .rx_k(rx_k), .rx_err(rx_err), .tx_d(tx_d), .tx_k(tx_k),
        .rx_tdata(rx_tdata), .rx_tkeep(rx_tkeep),
        .rx_tvalid(rx_tvalid), .rx_tlast(rx_tlast), .rx_tuser_err(rx_tuser_err),
        .tx_tdata(tx_tdata), .tx_tkeep(tx_tkeep),
        .tx_tvalid(tx_tvalid), .tx_tready(tx_tready), .tx_tlast(tx_tlast)
    );

    m4_frame_engine u_frame_eng (
        .clk(line_clk), .rst(line_rst_core),
        .rx_tdata(rx_tdata), .rx_tkeep(rx_tkeep),
        .rx_tvalid(rx_tvalid), .rx_tlast(rx_tlast), .rx_tuser_err(rx_tuser_err),
        .tx_tdata(tx_tdata), .tx_tkeep(tx_tkeep),
        .tx_tvalid(tx_tvalid), .tx_tready(tx_tready), .tx_tlast(tx_tlast),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .mode_b_en(mode_b_en), .mode_a_en(mode_a_en), .qos_ma_prio(qos_ma_prio),
        .query_vid(l_query_vid), .query_vid_hit(l_query_vid_hit),
        .mb_rx_we(l_mb_rx_we), .mb_rx_waddr(l_mb_rx_waddr), .mb_rx_wdata(l_mb_rx_wdata),
        .mb_rx_commit(l_mb_rx_commit), .mb_rx_commit_len(l_mb_rx_commit_len),
        .mb_rx_full(l_mb_rx_full),
        .mb_tx_avail(l_mb_tx_avail), .mb_tx_rd_len(l_mb_tx_rd_len),
        .mb_tx_re(l_mb_tx_re), .mb_tx_raddr(l_mb_tx_raddr), .mb_tx_rdata(l_mb_tx_rdata),
        .mb_tx_pop(l_mb_tx_pop),
        .ma_rx_we(l_ma_rx_we), .ma_rx_waddr(l_ma_rx_waddr), .ma_rx_wdata(l_ma_rx_wdata),
        .ma_rx_commit(l_ma_rx_commit), .ma_rx_commit_len(l_ma_rx_commit_len),
        .ma_rx_full(l_ma_rx_full),
        .ma_tx_avail(l_ma_tx_avail), .ma_tx_rd_len(l_ma_tx_rd_len),
        .ma_tx_re(l_ma_tx_re), .ma_tx_raddr(l_ma_tx_raddr), .ma_tx_rdata(l_ma_tx_rdata),
        .ma_tx_pop(l_ma_tx_pop),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc), .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc), .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc), .ctrl_frames_inc(ctrl_frames_inc),
        .mb_rx_frames_inc(mb_rx_frames_inc), .mb_tx_frames_inc(mb_tx_frames_inc),
        .mb_drop_l_inc(mb_drop_l_inc), .ma_drop_l_inc(ma_drop_l_inc)
    );

    m4_ctrl_regs u_regs (
        .clk(line_clk), .rst(line_rst_core),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .mode_b_en(mode_b_en), .mode_a_en(mode_a_en), .qos_ma_prio(qos_ma_prio),
        .gtp_link(gtp_link), .mb_rx_full(l_mb_rx_full), .mb_tx_full(mb_txf_l[1]),
        .ma_rx_full(l_ma_rx_full), .ma_tx_full(ma_txf_l[1]), .ma_peer_mask(l_peer_mask),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc), .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc), .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc), .ctrl_frames_inc(ctrl_frames_inc),
        .aes_block_inc(l_aes_blk_pulse), .chacha_block_inc(l_cc_blk_pulse),
        .auth_fail_inc(l_auth_fail_pulse),
        .mb_rx_frames_inc(mb_rx_frames_inc), .mb_tx_frames_inc(mb_tx_frames_inc),
        .mb_ops_inc(l_mb_ops_inc), .mb_drop_inc(mb_drop_l_inc || l_mb_drop_c_inc),
        .ma_enc_inc(l_ma_enc_inc), .ma_dec_inc(l_ma_dec_inc),
        .ma_auth_inc(l_ma_auth_inc), .ma_replay_inc(l_ma_replay_inc),
        .ma_proto_inc(ma_drop_l_inc || l_ma_proto_inc),
        .pword_we(l_pword_we), .pword_idx(l_pword_idx), .pword_data(l_pword_data),
        .kt_wr_en(l_kt_wr_en), .kt_wr_addr(l_kt_wr_addr), .kt_wr_valid(l_kt_wr_valid),
        .kt_wr_dir(l_kt_wr_dir), .kt_wr_alg(l_kt_wr_alg), .kt_wr_key(l_kt_wr_key),
        .kat_cmd_valid(l_kat_cmd_valid), .kat_cmd_ready(l_kat_cmd_ready),
        .kat_cmd_key_id(l_kat_cmd_key_id), .kat_cmd_decrypt(l_kat_cmd_decrypt),
        .kat_cmd_nonce(l_kat_cmd_nonce), .kat_cmd_aad_len(l_kat_cmd_aad_len),
        .kat_cmd_data_len(l_kat_cmd_data_len), .kat_cmd_exp_tag(l_kat_cmd_exp_tag),
        .kat_in_valid(l_kat_in_valid), .kat_in_ready(l_kat_in_ready),
        .kat_in_data(l_kat_in_data), .kat_in_bytes(l_kat_in_bytes),
        .kat_in_is_aad(l_kat_in_is_aad), .kat_in_last(l_kat_in_last),
        .kat_out_valid(l_kat_out_valid), .kat_out_ready(l_kat_out_ready),
        .kat_out_data(l_kat_out_data),
        .kat_done_valid(l_kat_done_valid), .kat_done_tag(l_kat_done_tag),
        .kat_done_auth_ok(l_kat_done_auth_ok)
    );

    m2_crypto_cdc u_cdc (
        .line_clk(line_clk), .line_rst(line_rst_core),
        .l_kt_wr_en(l_kt_wr_en), .l_kt_wr_addr(l_kt_wr_addr), .l_kt_wr_valid(l_kt_wr_valid),
        .l_kt_wr_dir(l_kt_wr_dir), .l_kt_wr_alg(l_kt_wr_alg), .l_kt_wr_key(l_kt_wr_key),
        .l_kat_cmd_valid(l_kat_cmd_valid), .l_kat_cmd_ready(l_kat_cmd_ready),
        .l_kat_cmd_key_id(l_kat_cmd_key_id), .l_kat_cmd_decrypt(l_kat_cmd_decrypt),
        .l_kat_cmd_nonce(l_kat_cmd_nonce), .l_kat_cmd_aad_len(l_kat_cmd_aad_len),
        .l_kat_cmd_data_len(l_kat_cmd_data_len), .l_kat_cmd_exp_tag(l_kat_cmd_exp_tag),
        .l_kat_in_valid(l_kat_in_valid), .l_kat_in_ready(l_kat_in_ready),
        .l_kat_in_data(l_kat_in_data), .l_kat_in_bytes(l_kat_in_bytes),
        .l_kat_in_is_aad(l_kat_in_is_aad), .l_kat_in_last(l_kat_in_last),
        .l_kat_out_valid(l_kat_out_valid), .l_kat_out_ready(l_kat_out_ready),
        .l_kat_out_data(l_kat_out_data),
        .l_kat_done_valid(l_kat_done_valid), .l_kat_done_tag(l_kat_done_tag),
        .l_kat_done_auth_ok(l_kat_done_auth_ok),
        .l_aes_blk_pulse(l_aes_blk_pulse), .l_cc_blk_pulse(l_cc_blk_pulse),
        .l_auth_fail_pulse(l_auth_fail_pulse),
        .crypto_clk(crypto_clk), .crypto_rst(crypto_reset),
        .c_kt_wr_en(c_kt_wr_en), .c_kt_wr_addr(c_kt_wr_addr), .c_kt_wr_valid(c_kt_wr_valid),
        .c_kt_wr_dir(c_kt_wr_dir), .c_kt_wr_alg(c_kt_wr_alg), .c_kt_wr_key(c_kt_wr_key),
        .c_cmd_valid(c0_cmd_valid), .c_cmd_ready(c0_cmd_ready),
        .c_cmd_key_id(c0_cmd_key_id), .c_cmd_decrypt(c0_cmd_decrypt),
        .c_cmd_nonce(c0_cmd_nonce), .c_cmd_aad_len(c0_cmd_aad_len),
        .c_cmd_data_len(c0_cmd_data_len), .c_cmd_exp_tag(c0_cmd_exp_tag),
        .c_in_valid(c0_in_valid), .c_in_ready(c0_in_ready),
        .c_in_data(c0_in_data), .c_in_bytes(c0_in_bytes),
        .c_in_is_aad(c0_in_is_aad), .c_in_last(c0_in_last),
        .c_out_valid(c0_out_valid), .c_out_ready(c0_out_ready),
        .c_out_data(c0_out_data),
        .c_done_valid(c0_done_valid), .c_done_tag(c0_done_tag),
        .c_done_auth_ok(c0_done_auth_ok),
        .c_aes_blk_pulse(c_aes_blk_pulse), .c_cc_blk_pulse(c_cc_blk_pulse),
        .c_auth_fail_pulse(c_auth_fail_pulse)
    );

    mode_b_reorder_ring #(.ORDER(4)) u_mb_ring (
        .line_clk(line_clk), .line_rst(line_rst_core),
        .l_rx_we(l_mb_rx_we), .l_rx_waddr(l_mb_rx_waddr), .l_rx_wdata(l_mb_rx_wdata),
        .l_rx_commit(l_mb_rx_commit), .l_rx_commit_len(l_mb_rx_commit_len), .l_rx_full(l_mb_rx_full),
        .l_tx_avail(l_mb_tx_avail), .l_tx_rd_len(l_mb_tx_rd_len),
        .l_tx_re(l_mb_tx_re), .l_tx_raddr(l_mb_tx_raddr), .l_tx_rdata(l_mb_tx_rdata),
        .l_tx_pop(l_mb_tx_pop),
        .l_mb_ops_inc(l_mb_ops_inc), .l_mb_drop_inc(l_mb_drop_c_inc),
        .crypto_clk(crypto_clk), .crypto_rst(crypto_reset),
        .c_rx_valid_mask(c_mb_rx_valid_mask), .c_rx_tag_flat(c_mb_rx_tag_flat),
        .c_rx_head_idx(c_mb_rx_head_idx), .c_rx_sel(c_mb_rx_sel), .c_rx_rd_len(c_mb_rx_rd_len),
        .c_rx_re(c_mb_rx_re), .c_rx_raddr(c_mb_rx_raddr), .c_rx_rdata(c_mb_rx_rdata),
        .c_rx_pop(c_mb_rx_pop),
        .c_tx_we(c_mb_tx_we), .c_tx_waddr(c_mb_tx_waddr), .c_tx_wdata(c_mb_tx_wdata),
        .c_tx_commit(c_mb_tx_commit), .c_tx_commit_len(c_mb_tx_commit_len), .c_tx_full(c_mb_tx_full),
        .c_mb_ops_inc(c_mb_ops_inc), .c_mb_drop_inc(c_mb_drop_inc)
    );

    mode_b_engine #(.ORDER(4)) u_mb_eng (
        .clk(crypto_clk), .rst(crypto_reset),
        .rx_valid_mask(c_mb_rx_valid_mask), .rx_tag_flat(c_mb_rx_tag_flat),
        .rx_head_idx(c_mb_rx_head_idx), .rx_sel(c_mb_rx_sel), .rx_rd_len(c_mb_rx_rd_len),
        .rx_re(c_mb_rx_re), .rx_raddr(c_mb_rx_raddr), .rx_rdata(c_mb_rx_rdata),
        .rx_pop(c_mb_rx_pop),
        .tx_full(c_mb_tx_full), .tx_we(c_mb_tx_we), .tx_waddr(c_mb_tx_waddr),
        .tx_wdata(c_mb_tx_wdata), .tx_commit(c_mb_tx_commit), .tx_commit_len(c_mb_tx_commit_len),
        .cmd_valid(c1_cmd_valid), .cmd_ready(c1_cmd_ready),
        .cmd_key_id(c1_cmd_key_id), .cmd_decrypt(c1_cmd_decrypt),
        .cmd_nonce(c1_cmd_nonce), .cmd_aad_len(c1_cmd_aad_len),
        .cmd_data_len(c1_cmd_data_len), .cmd_exp_tag(c1_cmd_exp_tag),
        .in_valid(c1_in_valid), .in_ready(c1_in_ready),
        .in_data(c1_in_data), .in_bytes(c1_in_bytes),
        .in_is_aad(c1_in_is_aad), .in_last(c1_in_last),
        .out_valid(c1_out_valid), .out_ready(c1_out_ready),
        .out_data(c1_out_data), .out_bytes(c1_out_bytes), .out_last(c1_out_last),
        .done_valid(c1_done_valid), .done_tag(c1_done_tag), .done_auth_ok(c1_done_auth_ok),
        .mb_ops_inc(c_mb_ops_inc), .mb_drop_inc(c_mb_drop_inc)
    );

    peer_cfg_cdc u_peer_cdc (
        .line_clk(line_clk), .line_rst(line_rst_core),
        .l_pword_we(l_pword_we), .l_pword_idx(l_pword_idx), .l_pword_data(l_pword_data),
        .l_peer_valid_mask(l_peer_mask),
        .l_query_vid(l_query_vid), .l_query_vid_hit(l_query_vid_hit),
        .l_ma_enc_inc(l_ma_enc_inc), .l_ma_dec_inc(l_ma_dec_inc),
        .l_ma_auth_inc(l_ma_auth_inc), .l_ma_replay_inc(l_ma_replay_inc),
        .l_ma_proto_inc(l_ma_proto_inc),
        .crypto_clk(crypto_clk), .crypto_rst(crypto_reset),
        .c_pword_we(c_pword_we), .c_pword_idx(c_pword_idx), .c_pword_data(c_pword_data),
        .c_ma_enc_inc(c_ma_enc_inc), .c_ma_dec_inc(c_ma_dec_inc),
        .c_ma_auth_inc(c_ma_auth_inc), .c_ma_replay_inc(c_ma_replay_inc),
        .c_ma_proto_inc(c_ma_proto_inc)
    );

    mode_b_cdc_ring u_ma_ring (
        .line_clk(line_clk), .line_rst(line_rst_core),
        .l_rx_we(l_ma_rx_we), .l_rx_waddr(l_ma_rx_waddr), .l_rx_wdata(l_ma_rx_wdata),
        .l_rx_commit(l_ma_rx_commit), .l_rx_commit_len(l_ma_rx_commit_len), .l_rx_full(l_ma_rx_full),
        .l_tx_avail(l_ma_tx_avail), .l_tx_rd_len(l_ma_tx_rd_len),
        .l_tx_re(l_ma_tx_re), .l_tx_raddr(l_ma_tx_raddr), .l_tx_rdata(l_ma_tx_rdata),
        .l_tx_pop(l_ma_tx_pop),
        .l_mb_ops_inc(l_ma_ring_ops_u), .l_mb_drop_inc(l_ma_ring_drop_u),
        .crypto_clk(crypto_clk), .crypto_rst(crypto_reset),
        .c_rx_avail(c_ma_rx_avail), .c_rx_rd_len(c_ma_rx_rd_len),
        .c_rx_re(c_ma_rx_re), .c_rx_raddr(c_ma_rx_raddr), .c_rx_rdata(c_ma_rx_rdata),
        .c_rx_pop(c_ma_rx_pop),
        .c_tx_we(c_ma_tx_we), .c_tx_waddr(c_ma_tx_waddr), .c_tx_wdata(c_ma_tx_wdata),
        .c_tx_commit(c_ma_tx_commit), .c_tx_commit_len(c_ma_tx_commit_len), .c_tx_full(c_ma_tx_full),
        .c_mb_ops_inc(1'b0), .c_mb_drop_inc(1'b0)
    );

    mode_a_engine u_ma_eng (
        .clk(crypto_clk), .rst(crypto_reset),
        .pword_we(c_pword_we), .pword_idx(c_pword_idx), .pword_data(c_pword_data),
        .rx_avail(c_ma_rx_avail), .rx_rd_len(c_ma_rx_rd_len),
        .rx_re(c_ma_rx_re), .rx_raddr(c_ma_rx_raddr), .rx_rdata(c_ma_rx_rdata),
        .rx_pop(c_ma_rx_pop),
        .tx_full(c_ma_tx_full), .tx_we(c_ma_tx_we), .tx_waddr(c_ma_tx_waddr),
        .tx_wdata(c_ma_tx_wdata), .tx_commit(c_ma_tx_commit), .tx_commit_len(c_ma_tx_commit_len),
        .cmd_valid(c2_cmd_valid), .cmd_ready(c2_cmd_ready),
        .cmd_key_id(c2_cmd_key_id), .cmd_decrypt(c2_cmd_decrypt),
        .cmd_nonce(c2_cmd_nonce), .cmd_aad_len(c2_cmd_aad_len),
        .cmd_data_len(c2_cmd_data_len), .cmd_exp_tag(c2_cmd_exp_tag),
        .in_valid(c2_in_valid), .in_ready(c2_in_ready),
        .in_data(c2_in_data), .in_bytes(c2_in_bytes),
        .in_is_aad(c2_in_is_aad), .in_last(c2_in_last),
        .out_valid(c2_out_valid), .out_ready(c2_out_ready),
        .out_data(c2_out_data), .out_bytes(c2_out_bytes), .out_last(c2_out_last),
        .done_valid(c2_done_valid), .done_tag(c2_done_tag), .done_auth_ok(c2_done_auth_ok),
        .ma_enc_inc(c_ma_enc_inc), .ma_dec_inc(c_ma_dec_inc),
        .ma_auth_inc(c_ma_auth_inc), .ma_replay_inc(c_ma_replay_inc),
        .ma_proto_inc(c_ma_proto_inc)
    );

    aead_arbiter_3way u_arb (
        .clk(crypto_clk), .rst(crypto_reset), .qos_ma_prio(qos_sync_c[1]),
        .c0_cmd_valid(c0_cmd_valid), .c0_cmd_ready(c0_cmd_ready),
        .c0_cmd_key_id(c0_cmd_key_id), .c0_cmd_decrypt(c0_cmd_decrypt),
        .c0_cmd_nonce(c0_cmd_nonce), .c0_cmd_aad_len(c0_cmd_aad_len),
        .c0_cmd_data_len(c0_cmd_data_len), .c0_cmd_exp_tag(c0_cmd_exp_tag),
        .c0_in_valid(c0_in_valid), .c0_in_ready(c0_in_ready),
        .c0_in_data(c0_in_data), .c0_in_bytes(c0_in_bytes),
        .c0_in_is_aad(c0_in_is_aad), .c0_in_last(c0_in_last),
        .c0_out_valid(c0_out_valid), .c0_out_ready(c0_out_ready), .c0_out_data(c0_out_data),
        .c0_done_valid(c0_done_valid), .c0_done_tag(c0_done_tag), .c0_done_auth_ok(c0_done_auth_ok),
        .c1_cmd_valid(c1_cmd_valid), .c1_cmd_ready(c1_cmd_ready),
        .c1_cmd_key_id(c1_cmd_key_id), .c1_cmd_decrypt(c1_cmd_decrypt),
        .c1_cmd_nonce(c1_cmd_nonce), .c1_cmd_aad_len(c1_cmd_aad_len),
        .c1_cmd_data_len(c1_cmd_data_len), .c1_cmd_exp_tag(c1_cmd_exp_tag),
        .c1_in_valid(c1_in_valid), .c1_in_ready(c1_in_ready),
        .c1_in_data(c1_in_data), .c1_in_bytes(c1_in_bytes),
        .c1_in_is_aad(c1_in_is_aad), .c1_in_last(c1_in_last),
        .c1_out_valid(c1_out_valid), .c1_out_ready(c1_out_ready),
        .c1_out_data(c1_out_data), .c1_out_bytes(c1_out_bytes), .c1_out_last(c1_out_last),
        .c1_done_valid(c1_done_valid), .c1_done_tag(c1_done_tag), .c1_done_auth_ok(c1_done_auth_ok),
        .c2_cmd_valid(c2_cmd_valid), .c2_cmd_ready(c2_cmd_ready),
        .c2_cmd_key_id(c2_cmd_key_id), .c2_cmd_decrypt(c2_cmd_decrypt),
        .c2_cmd_nonce(c2_cmd_nonce), .c2_cmd_aad_len(c2_cmd_aad_len),
        .c2_cmd_data_len(c2_cmd_data_len), .c2_cmd_exp_tag(c2_cmd_exp_tag),
        .c2_in_valid(c2_in_valid), .c2_in_ready(c2_in_ready),
        .c2_in_data(c2_in_data), .c2_in_bytes(c2_in_bytes),
        .c2_in_is_aad(c2_in_is_aad), .c2_in_last(c2_in_last),
        .c2_out_valid(c2_out_valid), .c2_out_ready(c2_out_ready),
        .c2_out_data(c2_out_data), .c2_out_bytes(c2_out_bytes), .c2_out_last(c2_out_last),
        .c2_done_valid(c2_done_valid), .c2_done_tag(c2_done_tag), .c2_done_auth_ok(c2_done_auth_ok),
        .e_cmd_valid(e_cmd_valid), .e_cmd_ready(e_cmd_ready),
        .e_cmd_key_id(e_cmd_key_id), .e_cmd_decrypt(e_cmd_decrypt),
        .e_cmd_nonce(e_cmd_nonce), .e_cmd_aad_len(e_cmd_aad_len),
        .e_cmd_data_len(e_cmd_data_len), .e_cmd_exp_tag(e_cmd_exp_tag),
        .e_in_valid(e_in_valid), .e_in_ready(e_in_ready),
        .e_in_data(e_in_data), .e_in_bytes(e_in_bytes),
        .e_in_is_aad(e_in_is_aad), .e_in_last(e_in_last),
        .e_out_valid(e_out_valid), .e_out_ready(e_out_ready),
        .e_out_data(e_out_data), .e_out_bytes(e_out_bytes), .e_out_last(e_out_last),
        .e_done_valid(e_done_valid), .e_done_tag(e_done_tag), .e_done_auth_ok(e_done_auth_ok)
    );

    key_table u_key_table (
        .clk(crypto_clk),
        .wr_en(c_kt_wr_en), .wr_addr(c_kt_wr_addr), .wr_valid(c_kt_wr_valid),
        .wr_dir(c_kt_wr_dir), .wr_alg(c_kt_wr_alg), .wr_key(c_kt_wr_key),
        .rd_en(c_kt_rd_en), .rd_addr(c_kt_rd_addr), .rd_valid(c_kt_rd_valid),
        .rd_dir(c_kt_rd_dir), .rd_alg(c_kt_rd_alg), .rd_key(c_kt_rd_key)
    );

    aead_engine u_aead (
        .clk(crypto_clk), .rst(crypto_reset),
        .kt_rd_en(c_kt_rd_en), .kt_rd_addr(c_kt_rd_addr), .kt_rd_valid(c_kt_rd_valid),
        .kt_rd_dir(c_kt_rd_dir), .kt_rd_alg(c_kt_rd_alg), .kt_rd_key(c_kt_rd_key),
        .cmd_valid(e_cmd_valid), .cmd_ready(e_cmd_ready),
        .cmd_key_id(e_cmd_key_id), .cmd_decrypt(e_cmd_decrypt),
        .cmd_nonce(e_cmd_nonce), .cmd_aad_len(e_cmd_aad_len),
        .cmd_data_len(e_cmd_data_len), .cmd_exp_tag(e_cmd_exp_tag),
        .in_valid(e_in_valid), .in_ready(e_in_ready),
        .in_data(e_in_data), .in_bytes(e_in_bytes),
        .in_is_aad(e_in_is_aad), .in_last(e_in_last),
        .out_valid(e_out_valid), .out_ready(e_out_ready),
        .out_data(e_out_data), .out_bytes(e_out_bytes), .out_last(e_out_last),
        .done_valid(e_done_valid), .done_tag(e_done_tag),
        .done_auth_ok(e_done_auth_ok),
        .aes_block_pulse(c_aes_blk_pulse),
        .chacha_block_pulse(c_cc_blk_pulse),
        .auth_fail_pulse(c_auth_fail_pulse)
    );
endmodule

`default_nettype wire
