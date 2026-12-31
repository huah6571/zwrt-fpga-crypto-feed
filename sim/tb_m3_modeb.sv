// SPDX-License-Identifier: MIT
// End-to-end dual-clock Milestone 3 testbench:
//   eth_mac_2500 + m3_frame_engine + m3_ctrl_regs + m2_crypto_cdc +
//   mode_b_cdc_ring + mode_b_engine + aead_arbiter + key_table + aead_engine
// Clocks: line_clk = 156.25 MHz (6.4 ns), crypto_clk = 100.00 MHz (10.0 ns).
`timescale 1ns/1ps
`default_nettype none

module tb_m3_modeb;
    `include "sim/kats/m3_manifest.svh"

    localparam [31:0] CRC_RESIDUAL = 32'hdebb_20e3;
    localparam integer MAX_BYTES   = 2100;

    reg line_clk = 1'b0;
    always #3.2 line_clk <= ~line_clk; // 156.25 MHz

    reg crypto_clk = 1'b0;
    always #5.0 crypto_clk <= ~crypto_clk; // 100.00 MHz

    reg line_rst   = 1'b1;
    reg crypto_rst = 1'b1;
    reg link_up    = 1'b0;

    reg  [15:0] rx_d   = 16'h50bc;
    reg  [1:0]  rx_k   = 2'b01;
    reg         rx_err = 1'b0;
    wire [15:0] tx_d;
    wire [1:0]  tx_k;

    wire [15:0] mac_rx_tdata, mac_tx_tdata;
    wire [1:0]  mac_rx_tkeep, mac_tx_tkeep;
    wire        mac_rx_tvalid, mac_rx_tlast, mac_rx_tuser_err;
    wire        mac_tx_tvalid, mac_tx_tready, mac_tx_tlast;

    wire        reg_we, loopback_en, swap_mac_en, mode_b_en;
    wire [15:0] reg_addr;
    wire [31:0] reg_wdata, reg_rdata;
    wire        rx_fifo_ovf_inc, tx_fifo_ovf_inc;
    wire        rx_frames_inc, tx_frames_inc, crc_err_inc, ctrl_frames_inc;
    wire        mb_rx_frames_inc, mb_tx_frames_inc, mb_drop_l_inc;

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
    wire         l_kat_out_valid, l_kat_out_ready, l_kat_done_valid, l_kat_done_auth_ok;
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

    wire         l_mb_rx_we, l_mb_rx_commit, l_mb_rx_full;
    wire [7:0]   l_mb_rx_waddr, l_mb_tx_raddr;
    wire [63:0]  l_mb_rx_wdata, l_mb_tx_rdata;
    wire [11:0]  l_mb_rx_commit_len, l_mb_tx_rd_len;
    wire         l_mb_tx_avail, l_mb_tx_re, l_mb_tx_pop;
    wire         l_mb_ops_inc, l_mb_drop_c_inc;

    wire [7:0]  c_mb_rx_valid_mask;
    wire [63:0] c_mb_rx_tag_flat;
    wire [2:0]   c_mb_rx_head_idx, c_mb_rx_sel;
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

    wire         e_cmd_valid, e_cmd_ready, e_cmd_decrypt;
    wire [8:0]   e_cmd_key_id;
    wire [95:0]  e_cmd_nonce;
    wire [15:0]  e_cmd_aad_len, e_cmd_data_len;
    wire [127:0] e_cmd_exp_tag, e_in_data, e_out_data, e_done_tag;
    wire         e_in_valid, e_in_ready, e_in_is_aad, e_in_last;
    wire [4:0]   e_in_bytes, e_out_bytes;
    wire         e_out_valid, e_out_ready, e_out_last, e_done_valid, e_done_auth_ok;
    wire         c_aes_blk_pulse, c_cc_blk_pulse, c_auth_fail_pulse;

    eth_mac_2500 u_mac (
        .clk(line_clk), .rst(line_rst), .link_up(link_up),
        .rx_d(rx_d), .rx_k(rx_k), .rx_err(rx_err), .tx_d(tx_d), .tx_k(tx_k),
        .rx_tdata(mac_rx_tdata), .rx_tkeep(mac_rx_tkeep),
        .rx_tvalid(mac_rx_tvalid), .rx_tlast(mac_rx_tlast), .rx_tuser_err(mac_rx_tuser_err),
        .tx_tdata(mac_tx_tdata), .tx_tkeep(mac_tx_tkeep),
        .tx_tvalid(mac_tx_tvalid), .tx_tready(mac_tx_tready), .tx_tlast(mac_tx_tlast)
    );

    m3_frame_engine u_frame_eng (
        .clk(line_clk), .rst(line_rst),
        .rx_tdata(mac_rx_tdata), .rx_tkeep(mac_rx_tkeep),
        .rx_tvalid(mac_rx_tvalid), .rx_tlast(mac_rx_tlast), .rx_tuser_err(mac_rx_tuser_err),
        .tx_tdata(mac_tx_tdata), .tx_tkeep(mac_tx_tkeep),
        .tx_tvalid(mac_tx_tvalid), .tx_tready(mac_tx_tready), .tx_tlast(mac_tx_tlast),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en), .mode_b_en(mode_b_en),
        .mb_rx_we(l_mb_rx_we), .mb_rx_waddr(l_mb_rx_waddr), .mb_rx_wdata(l_mb_rx_wdata),
        .mb_rx_commit(l_mb_rx_commit), .mb_rx_commit_len(l_mb_rx_commit_len), .mb_rx_full(l_mb_rx_full),
        .mb_tx_avail(l_mb_tx_avail), .mb_tx_rd_len(l_mb_tx_rd_len),
        .mb_tx_re(l_mb_tx_re), .mb_tx_raddr(l_mb_tx_raddr), .mb_tx_rdata(l_mb_tx_rdata),
        .mb_tx_pop(l_mb_tx_pop),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc), .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc), .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc), .ctrl_frames_inc(ctrl_frames_inc),
        .mb_rx_frames_inc(mb_rx_frames_inc), .mb_tx_frames_inc(mb_tx_frames_inc),
        .mb_drop_l_inc(mb_drop_l_inc)
    );

    m3_ctrl_regs u_regs (
        .clk(line_clk), .rst(line_rst),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en), .mode_b_en(mode_b_en),
        .gtp_link(link_up), .mb_rx_full(l_mb_rx_full), .mb_tx_full(c_mb_tx_full),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc), .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc), .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc), .ctrl_frames_inc(ctrl_frames_inc),
        .aes_block_inc(l_aes_blk_pulse), .chacha_block_inc(l_cc_blk_pulse),
        .auth_fail_inc(l_auth_fail_pulse),
        .mb_rx_frames_inc(mb_rx_frames_inc), .mb_tx_frames_inc(mb_tx_frames_inc),
        .mb_ops_inc(l_mb_ops_inc), .mb_drop_inc(mb_drop_l_inc || l_mb_drop_c_inc),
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
        .line_clk(line_clk), .line_rst(line_rst),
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
        .crypto_clk(crypto_clk), .crypto_rst(crypto_rst),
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

    mode_b_reorder_ring #(.ORDER(3)) u_mb_ring (
        .line_clk(line_clk), .line_rst(line_rst),
        .l_rx_we(l_mb_rx_we), .l_rx_waddr(l_mb_rx_waddr), .l_rx_wdata(l_mb_rx_wdata),
        .l_rx_commit(l_mb_rx_commit), .l_rx_commit_len(l_mb_rx_commit_len), .l_rx_full(l_mb_rx_full),
        .l_tx_avail(l_mb_tx_avail), .l_tx_rd_len(l_mb_tx_rd_len),
        .l_tx_re(l_mb_tx_re), .l_tx_raddr(l_mb_tx_raddr), .l_tx_rdata(l_mb_tx_rdata),
        .l_tx_pop(l_mb_tx_pop),
        .l_mb_ops_inc(l_mb_ops_inc), .l_mb_drop_inc(l_mb_drop_c_inc),
        .crypto_clk(crypto_clk), .crypto_rst(crypto_rst),
        .c_rx_valid_mask(c_mb_rx_valid_mask), .c_rx_tag_flat(c_mb_rx_tag_flat),
        .c_rx_head_idx(c_mb_rx_head_idx), .c_rx_sel(c_mb_rx_sel), .c_rx_rd_len(c_mb_rx_rd_len),
        .c_rx_re(c_mb_rx_re), .c_rx_raddr(c_mb_rx_raddr), .c_rx_rdata(c_mb_rx_rdata),
        .c_rx_pop(c_mb_rx_pop),
        .c_tx_we(c_mb_tx_we), .c_tx_waddr(c_mb_tx_waddr), .c_tx_wdata(c_mb_tx_wdata),
        .c_tx_commit(c_mb_tx_commit), .c_tx_commit_len(c_mb_tx_commit_len), .c_tx_full(c_mb_tx_full),
        .c_mb_ops_inc(c_mb_ops_inc), .c_mb_drop_inc(c_mb_drop_inc)
    );

    mode_b_engine #(.ORDER(3)) u_mb_eng (
        .clk(crypto_clk), .rst(crypto_rst),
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

    aead_arbiter u_arb (
        .clk(crypto_clk), .rst(crypto_rst),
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
        .clk(crypto_clk), .rst(crypto_rst),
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

    function automatic [31:0] crc_step8(input [31:0] crc, input [7:0] d);
        integer i;
        reg [31:0] c;
        begin
            c = crc ^ {24'd0, d};
            for (i = 0; i < 8; i = i + 1)
                c = c[0] ? ((c >> 1) ^ 32'hedb8_8320) : (c >> 1);
            crc_step8 = c;
        end
    endfunction

    reg [7:0]  cap_buf [0:15][0:MAX_BYTES-1];
    integer    cap_len [0:15];
    integer    cap_wr = 0;
    integer    cap_rd = 0;
    integer    errors = 0;

    integer    mon_pos   = 0;
    integer    mon_state = 0;
    reg [31:0] mon_crc   = 32'hffff_ffff;

    /* verilator lint_off BLKSEQ */
    task automatic mon_step(input [7:0] tb_b, input tb_k);
        begin
            case (mon_state)
                0: begin
                    if (tb_k && (tb_b == 8'hfb)) begin
                        mon_state = 1;
                        mon_pos   = 0;
                        mon_crc   = 32'hffff_ffff;
                    end
                end
                1: begin
                    if (!tb_k && (tb_b == 8'hd5)) begin
                        mon_state = 2;
                        mon_pos   = 0;
                        mon_crc   = 32'hffff_ffff;
                    end else if (tb_k) begin
                        mon_state = 0;
                    end
                end
                2: begin
                    if (tb_k && (tb_b == 8'hfd)) begin
                        if (mon_crc != CRC_RESIDUAL) begin
                            $display("FAIL: TX CRC error crc=0x%08x len=%0d", mon_crc, mon_pos);
                            errors = errors + 1;
                        end else if (mon_pos >= 4) begin
                            cap_len[cap_wr & 15] = mon_pos - 4;
                            cap_wr = cap_wr + 1;
                        end
                        mon_state = 0;
                    end else if (!tb_k) begin
                        if (mon_pos < MAX_BYTES)
                            cap_buf[cap_wr & 15][mon_pos] = tb_b;
                        mon_crc = crc_step8(mon_crc, tb_b);
                        mon_pos = mon_pos + 1;
                    end else begin
                        mon_state = 0;
                    end
                end
                default: mon_state = 0;
            endcase
        end
    endtask
    

    always @(posedge line_clk) begin
        if (line_rst) begin
            mon_state = 0;
            mon_pos   = 0;
            cap_wr    = 0;
        end else begin
            mon_step(tx_d[7:0],  tx_k[0]);
            mon_step(tx_d[15:8], tx_k[1]);
        end
    end

    // PCS TX driver (drives on negedge line_clk to avoid iverilog/verilator race)
    task automatic send_frame(input integer flen);
        integer i, total, p;
        reg [7:0]  raw [0:MAX_BYTES+32];
        reg [0:0]  rk  [0:MAX_BYTES+32];
        reg [31:0] crc;
        begin
            p = 0;
            raw[p] = 8'hfb; rk[p] = 1'b1; p = p + 1;
            for (i = 0; i < 6; i = i + 1) begin raw[p] = 8'h55; rk[p] = 1'b0; p = p + 1; end
            raw[p] = 8'hd5; rk[p] = 1'b0; p = p + 1;
            crc = 32'hffff_ffff;
            for (i = 0; i < flen; i = i + 1) begin
                raw[p] = tx_frame[i]; rk[p] = 1'b0; p = p + 1;
                crc = crc_step8(crc, tx_frame[i]);
            end
            crc = ~crc;
            raw[p] = crc[7:0];   rk[p] = 1'b0; p = p + 1;
            raw[p] = crc[15:8];  rk[p] = 1'b0; p = p + 1;
            raw[p] = crc[23:16]; rk[p] = 1'b0; p = p + 1;
            raw[p] = crc[31:24]; rk[p] = 1'b0; p = p + 1;
            raw[p] = 8'hfd; rk[p] = 1'b1; p = p + 1;
            raw[p] = 8'hf7; rk[p] = 1'b1; p = p + 1;
            for (i = 0; i < 12; i = i + 1) begin
                raw[p] = (i[0] == 1'b0) ? 8'hbc : 8'h50;
                rk[p]  = (i[0] == 1'b0) ? 1'b1 : 1'b0;
                p = p + 1;
            end
            total = p;
            if (total[0]) begin raw[total] = 8'hbc; rk[total] = 1'b1; total = total + 1; end
            for (i = 0; i < total; i = i + 2) begin
                @(negedge line_clk);
                rx_d = {raw[i+1], raw[i]};
                rx_k = {rk[i+1],  rk[i]};
            end
            @(negedge line_clk);
            rx_d = 16'h50bc;
            rx_k = 2'b01;
        end
    endtask

    reg [7:0] tx_frame [0:MAX_BYTES-1];
    reg [7:0] exp_frame [0:MAX_BYTES-1];

    task automatic wait_rx(input integer timeout_cyc, output integer got_len);
        integer t;
        begin
            got_len = -1;
            t = 0;
            while ((cap_wr == cap_rd) && (t < timeout_cyc)) begin
                @(posedge line_clk);
                t = t + 1;
            end
            if (cap_wr != cap_rd) begin
                got_len = cap_len[cap_rd & 15];
            end
        end
    endtask

    task automatic ctrl_op(input [7:0] op, input [15:0] addr, input [31:0] wval, output [31:0] rval);
        integer i, gl;
        begin
            for (i = 0; i < 60; i = i + 1) tx_frame[i] = 8'd0;
            // dst FPGA MAC 02:aa:bb:cc:dd:ee, src Host MAC 02:11:22:33:44:55
            tx_frame[0] = 8'h02; tx_frame[1] = 8'haa; tx_frame[2] = 8'hbb;
            tx_frame[3] = 8'hcc; tx_frame[4] = 8'hdd; tx_frame[5] = 8'hee;
            tx_frame[6] = 8'h02; tx_frame[7] = 8'h11; tx_frame[8] = 8'h22;
            tx_frame[9] = 8'h33; tx_frame[10] = 8'h44; tx_frame[11] = 8'h55;
            tx_frame[12] = 8'h88; tx_frame[13] = 8'hb6;
            tx_frame[14] = 8'hf7; tx_frame[15] = 8'h01;
            tx_frame[16] = op;    tx_frame[17] = 8'h00;
            tx_frame[18] = addr[15:8]; tx_frame[19] = addr[7:0];
            tx_frame[20] = wval[31:24]; tx_frame[21] = wval[23:16];
            tx_frame[22] = wval[15:8];  tx_frame[23] = wval[7:0];
            send_frame(60);
            wait_rx(4000, gl);
            if (gl != 60) begin
                $display("FAIL: ctrl_op(0x%02x, 0x%04x) bad len %0d", op, addr, gl);
                $fatal(1, "ctrl_op timeout");
            end
            rval = {cap_buf[cap_rd & 15][20], cap_buf[cap_rd & 15][21],
                    cap_buf[cap_rd & 15][22], cap_buf[cap_rd & 15][23]};
            cap_rd = cap_rd + 1;
        end
    endtask

    task automatic load_key(input [8:0] slot, input [1:0] alg, input [255:0] key);
        integer i;
        reg [31:0] rv, meta;
        begin
            for (i = 0; i < 8; i = i + 1)
                ctrl_op(8'h02, 16'h0100 + i[15:0] * 16'd4, key[255 - 32*i -: 32], rv);
            meta = 32'h8000_1000 | ({21'd0, alg, slot});
            ctrl_op(8'h02, 16'h0120, meta, rv);
            repeat (40 + (rv & 0)) @(posedge line_clk);
        end
    endtask

    task automatic check_file_pair(input [1023:0] label, input [1023:0] req_path, input [1023:0] rsp_path, input integer flen);
        integer i, gl, mism;
        begin
            $readmemh(req_path, tx_frame, 0, flen - 1);
            $readmemh(rsp_path, exp_frame, 0, flen - 1);
            send_frame(flen);
            wait_rx(60000, gl);
            if (gl != flen) begin
                $display("FAIL [%0s]: expected len %0d, got %0d", label, flen, gl);
                $fatal(1, "frame len mismatch");
            end
            mism = 0;
            for (i = 0; i < flen; i = i + 1) begin
                if (cap_buf[cap_rd & 15][i] != exp_frame[i]) begin
                    if (mism < 8)
                        $display("  BYTE MISMATCH [%0s] @ %0d: got 0x%02x exp 0x%02x",
                                 label, i, cap_buf[cap_rd & 15][i], exp_frame[i]);
                    mism = mism + 1;
                end
            end
            cap_rd = cap_rd + 1;
            if (mism != 0) begin
                $display("FAIL [%0s]: %0d byte mismatches", label, mism);
                $fatal(1, "byte mismatch");
            end
        end
    endtask

    task automatic burst_bench(input [127:0] name, input [1023:0] req_path, input [1023:0] rsp_path, input integer flen, input integer nframes);
        integer i, got;
        time t0, t1;
        real mbps;
        begin
            $readmemh(req_path, tx_frame, 0, flen - 1);
            $readmemh(rsp_path, exp_frame, 0, flen - 1);
            t0 = $time;
            for (i = 0; i < nframes; i = i + 1)
                send_frame(flen);
            got = 0;
            while (got < nframes) begin
                integer gl, j;
                wait_rx(200000, gl);
                if (gl != flen) begin
                    $display("FAIL burst [%0s] #%0d: got len %0d exp %0d", name, got, gl, flen);
                    $fatal(1, "burst len mismatch");
                end
                for (j = 0; j < flen; j = j + 1) begin
                    if (cap_buf[cap_rd & 15][j] != exp_frame[j]) begin
                        $display("FAIL burst [%0s] #%0d @ %0d: got %02x exp %02x", name, got, j, cap_buf[cap_rd & 15][j], exp_frame[j]);
                        $fatal(1, "burst byte mismatch");
                    end
                end
                cap_rd = cap_rd + 1;
                got = got + 1;
            end
            t1 = $time;
            // payload bytes = 1440 per frame
            mbps = (1440.0 * 8.0 * nframes) / ($itor(t1 - t0) / 1000.0);
            $display("BENCH [%0s] %0d x 1440B: total=%0t ns, payload=%.1f Mbps", name, nframes, (t1 - t0), mbps);
        end
    endtask

    task automatic burst_bench_steady(input [127:0] name, input [1023:0] req_path, input [1023:0] rsp_path, input integer flen, input integer nframes, input integer win);
        integer sent, got, gl, j;
        time t0, t1;
        real mbps;
        begin
            $readmemh(req_path, tx_frame, 0, flen - 1);
            $readmemh(rsp_path, exp_frame, 0, flen - 1);
            sent = 0; got = 0;
            t0 = $time;
            while (sent < win && sent < nframes) begin
                send_frame(flen);
                sent = sent + 1;
            end
            while (got < nframes) begin
                wait_rx(200000, gl);
                if (gl != flen) begin
                    $display("FAIL steady [%0s] #%0d: got len %0d exp %0d", name, got, gl, flen);
                    $fatal(1, "steady len mismatch");
                end
                for (j = 0; j < flen; j = j + 1) begin
                    if (cap_buf[cap_rd & 15][j] != exp_frame[j]) begin
                        $display("FAIL steady [%0s] #%0d @ %0d: got %02x exp %02x", name, got, j, cap_buf[cap_rd & 15][j], exp_frame[j]);
                        $fatal(1, "steady byte mismatch");
                    end
                end
                cap_rd = cap_rd + 1;
                got = got + 1;
                if (sent < nframes) begin
                    send_frame(flen);
                    sent = sent + 1;
                end
            end
            t1 = $time;
            mbps = (1440.0 * 8.0 * nframes) / ($itor(t1 - t0) / 1000.0);
            $display("STEADY [%0s] %0d x 1440B (win=%0d): total=%0t ns, payload=%.1f Mbps", name, nframes, win, (t1 - t0), mbps);
        end
    endtask

    integer i, gl;
    reg [31:0] rv;
    reg [255:0] k_a128 = 256'hfeffe9928665731c6d6a8f9467308308_00000000000000000000000000000000;
    reg [255:0] k_a256 = 256'hfeffe9928665731c6d6a8f9467308308_112233445566778899aabbccddeeff00;
    reg [255:0] k_cc   = 256'h808182838485868788898a8b8c8d8e8f_909192939495969798999a9b9c9d9e9f;

    initial begin
        repeat (20) @(posedge line_clk);
        line_rst   = 1'b0;
        crypto_rst = 1'b0;
        link_up    = 1'b1;
        repeat (20) @(posedge line_clk);

        // 1. Check MAGIC_VER & CRYPTO_CAP
        ctrl_op(8'h01, 16'h0000, 32'd0, rv);
        if (rv != 32'ha7e5_0003) $fatal(1, "bad MAGIC_VER %08x", rv);
        ctrl_op(8'h01, 16'h0030, 32'd0, rv);
        if (rv != 32'h0003_0207) $fatal(1, "bad CRYPTO_CAP %08x", rv);
        $display("PASS: MAGIC_VER=0x%08x CRYPTO_CAP=0x%08x", 32'ha7e5_0003, 32'h0003_0207);

        // 2. Load keys via 0x88B6
        load_key(9'd0, 2'd0, k_a128);
        load_key(9'd1, 2'd1, k_a256);
        load_key(9'd2, 2'd2, k_cc);
        $display("PASS: Loaded 3 keys via 0x88B6");

        // 3. Single-job enc/dec KATs across 3 algorithms x 8 lengths (0..1850B)
        check_file_pair("a0_c0_enc", "sim/kats/m3_a0_c0_enc_req.hex", "sim/kats/m3_a0_c0_enc_rsp.hex", LEN_M3_A0_C0);
        check_file_pair("a0_c0_dec", "sim/kats/m3_a0_c0_dec_req.hex", "sim/kats/m3_a0_c0_dec_rsp.hex", LEN_M3_A0_C0);
        check_file_pair("a0_c1_enc", "sim/kats/m3_a0_c1_enc_req.hex", "sim/kats/m3_a0_c1_enc_rsp.hex", LEN_M3_A0_C1);
        check_file_pair("a0_c1_dec", "sim/kats/m3_a0_c1_dec_req.hex", "sim/kats/m3_a0_c1_dec_rsp.hex", LEN_M3_A0_C1);
        check_file_pair("a0_c2_enc", "sim/kats/m3_a0_c2_enc_req.hex", "sim/kats/m3_a0_c2_enc_rsp.hex", LEN_M3_A0_C2);
        check_file_pair("a0_c2_dec", "sim/kats/m3_a0_c2_dec_req.hex", "sim/kats/m3_a0_c2_dec_rsp.hex", LEN_M3_A0_C2);
        check_file_pair("a0_c3_enc", "sim/kats/m3_a0_c3_enc_req.hex", "sim/kats/m3_a0_c3_enc_rsp.hex", LEN_M3_A0_C3);
        check_file_pair("a0_c3_dec", "sim/kats/m3_a0_c3_dec_req.hex", "sim/kats/m3_a0_c3_dec_rsp.hex", LEN_M3_A0_C3);
        check_file_pair("a0_c4_enc", "sim/kats/m3_a0_c4_enc_req.hex", "sim/kats/m3_a0_c4_enc_rsp.hex", LEN_M3_A0_C4);
        check_file_pair("a0_c4_dec", "sim/kats/m3_a0_c4_dec_req.hex", "sim/kats/m3_a0_c4_dec_rsp.hex", LEN_M3_A0_C4);
        check_file_pair("a0_c5_enc", "sim/kats/m3_a0_c5_enc_req.hex", "sim/kats/m3_a0_c5_enc_rsp.hex", LEN_M3_A0_C5);
        check_file_pair("a0_c5_dec", "sim/kats/m3_a0_c5_dec_req.hex", "sim/kats/m3_a0_c5_dec_rsp.hex", LEN_M3_A0_C5);
        check_file_pair("a0_c6_enc", "sim/kats/m3_a0_c6_enc_req.hex", "sim/kats/m3_a0_c6_enc_rsp.hex", LEN_M3_A0_C6);
        check_file_pair("a0_c6_dec", "sim/kats/m3_a0_c6_dec_req.hex", "sim/kats/m3_a0_c6_dec_rsp.hex", LEN_M3_A0_C6);
        check_file_pair("a0_c7_enc", "sim/kats/m3_a0_c7_enc_req.hex", "sim/kats/m3_a0_c7_enc_rsp.hex", LEN_M3_A0_C7);
        check_file_pair("a0_c7_dec", "sim/kats/m3_a0_c7_dec_req.hex", "sim/kats/m3_a0_c7_dec_rsp.hex", LEN_M3_A0_C7);

        check_file_pair("a1_c0_enc", "sim/kats/m3_a1_c0_enc_req.hex", "sim/kats/m3_a1_c0_enc_rsp.hex", LEN_M3_A1_C0);
        check_file_pair("a1_c0_dec", "sim/kats/m3_a1_c0_dec_req.hex", "sim/kats/m3_a1_c0_dec_rsp.hex", LEN_M3_A1_C0);
        check_file_pair("a1_c1_enc", "sim/kats/m3_a1_c1_enc_req.hex", "sim/kats/m3_a1_c1_enc_rsp.hex", LEN_M3_A1_C1);
        check_file_pair("a1_c1_dec", "sim/kats/m3_a1_c1_dec_req.hex", "sim/kats/m3_a1_c1_dec_rsp.hex", LEN_M3_A1_C1);
        check_file_pair("a1_c2_enc", "sim/kats/m3_a1_c2_enc_req.hex", "sim/kats/m3_a1_c2_enc_rsp.hex", LEN_M3_A1_C2);
        check_file_pair("a1_c2_dec", "sim/kats/m3_a1_c2_dec_req.hex", "sim/kats/m3_a1_c2_dec_rsp.hex", LEN_M3_A1_C2);
        check_file_pair("a1_c3_enc", "sim/kats/m3_a1_c3_enc_req.hex", "sim/kats/m3_a1_c3_enc_rsp.hex", LEN_M3_A1_C3);
        check_file_pair("a1_c3_dec", "sim/kats/m3_a1_c3_dec_req.hex", "sim/kats/m3_a1_c3_dec_rsp.hex", LEN_M3_A1_C3);
        check_file_pair("a1_c4_enc", "sim/kats/m3_a1_c4_enc_req.hex", "sim/kats/m3_a1_c4_enc_rsp.hex", LEN_M3_A1_C4);
        check_file_pair("a1_c4_dec", "sim/kats/m3_a1_c4_dec_req.hex", "sim/kats/m3_a1_c4_dec_rsp.hex", LEN_M3_A1_C4);
        check_file_pair("a1_c5_enc", "sim/kats/m3_a1_c5_enc_req.hex", "sim/kats/m3_a1_c5_enc_rsp.hex", LEN_M3_A1_C5);
        check_file_pair("a1_c5_dec", "sim/kats/m3_a1_c5_dec_req.hex", "sim/kats/m3_a1_c5_dec_rsp.hex", LEN_M3_A1_C5);
        check_file_pair("a1_c6_enc", "sim/kats/m3_a1_c6_enc_req.hex", "sim/kats/m3_a1_c6_enc_rsp.hex", LEN_M3_A1_C6);
        check_file_pair("a1_c6_dec", "sim/kats/m3_a1_c6_dec_req.hex", "sim/kats/m3_a1_c6_dec_rsp.hex", LEN_M3_A1_C6);
        check_file_pair("a1_c7_enc", "sim/kats/m3_a1_c7_enc_req.hex", "sim/kats/m3_a1_c7_enc_rsp.hex", LEN_M3_A1_C7);
        check_file_pair("a1_c7_dec", "sim/kats/m3_a1_c7_dec_req.hex", "sim/kats/m3_a1_c7_dec_rsp.hex", LEN_M3_A1_C7);

        check_file_pair("a2_c0_enc", "sim/kats/m3_a2_c0_enc_req.hex", "sim/kats/m3_a2_c0_enc_rsp.hex", LEN_M3_A2_C0);
        check_file_pair("a2_c0_dec", "sim/kats/m3_a2_c0_dec_req.hex", "sim/kats/m3_a2_c0_dec_rsp.hex", LEN_M3_A2_C0);
        check_file_pair("a2_c1_enc", "sim/kats/m3_a2_c1_enc_req.hex", "sim/kats/m3_a2_c1_enc_rsp.hex", LEN_M3_A2_C1);
        check_file_pair("a2_c1_dec", "sim/kats/m3_a2_c1_dec_req.hex", "sim/kats/m3_a2_c1_dec_rsp.hex", LEN_M3_A2_C1);
        check_file_pair("a2_c2_enc", "sim/kats/m3_a2_c2_enc_req.hex", "sim/kats/m3_a2_c2_enc_rsp.hex", LEN_M3_A2_C2);
        check_file_pair("a2_c2_dec", "sim/kats/m3_a2_c2_dec_req.hex", "sim/kats/m3_a2_c2_dec_rsp.hex", LEN_M3_A2_C2);
        check_file_pair("a2_c3_enc", "sim/kats/m3_a2_c3_enc_req.hex", "sim/kats/m3_a2_c3_enc_rsp.hex", LEN_M3_A2_C3);
        check_file_pair("a2_c3_dec", "sim/kats/m3_a2_c3_dec_req.hex", "sim/kats/m3_a2_c3_dec_rsp.hex", LEN_M3_A2_C3);
        check_file_pair("a2_c4_enc", "sim/kats/m3_a2_c4_enc_req.hex", "sim/kats/m3_a2_c4_enc_rsp.hex", LEN_M3_A2_C4);
        check_file_pair("a2_c4_dec", "sim/kats/m3_a2_c4_dec_req.hex", "sim/kats/m3_a2_c4_dec_rsp.hex", LEN_M3_A2_C4);
        check_file_pair("a2_c5_enc", "sim/kats/m3_a2_c5_enc_req.hex", "sim/kats/m3_a2_c5_enc_rsp.hex", LEN_M3_A2_C5);
        check_file_pair("a2_c5_dec", "sim/kats/m3_a2_c5_dec_req.hex", "sim/kats/m3_a2_c5_dec_rsp.hex", LEN_M3_A2_C5);
        check_file_pair("a2_c6_enc", "sim/kats/m3_a2_c6_enc_req.hex", "sim/kats/m3_a2_c6_enc_rsp.hex", LEN_M3_A2_C6);
        check_file_pair("a2_c6_dec", "sim/kats/m3_a2_c6_dec_req.hex", "sim/kats/m3_a2_c6_dec_rsp.hex", LEN_M3_A2_C6);
        check_file_pair("a2_c7_enc", "sim/kats/m3_a2_c7_enc_req.hex", "sim/kats/m3_a2_c7_enc_rsp.hex", LEN_M3_A2_C7);
        check_file_pair("a2_c7_dec", "sim/kats/m3_a2_c7_dec_req.hex", "sim/kats/m3_a2_c7_dec_rsp.hex", LEN_M3_A2_C7);
        $display("PASS: 48/48 single-job enc/dec KAT frames (0..1850B, 3 algs)");

        // 4. Negative tests (tampered tag/ct, invalid key slot, bad param)
        check_file_pair("neg_tag",   "sim/kats/m3_neg_tag_req.hex",   "sim/kats/m3_neg_tag_rsp.hex",   M3_NEG_TAG_LEN);
        check_file_pair("neg_ct",    "sim/kats/m3_neg_ct_req.hex",    "sim/kats/m3_neg_ct_rsp.hex",    M3_NEG_CT_LEN);
        check_file_pair("neg_key",   "sim/kats/m3_neg_key_req.hex",   "sim/kats/m3_neg_key_rsp.hex",   M3_NEG_KEY_LEN);
        check_file_pair("neg_param", "sim/kats/m3_neg_param_req.hex", "sim/kats/m3_neg_param_rsp.hex", M3_NEG_PARAM_LEN);
        $display("PASS: 4/4 negative frames (status=01/02, zeroed output)");

        // 5. Batched 8-job mixed-algorithm frame
        check_file_pair("batch8", "sim/kats/m3_batch8_req.hex", "sim/kats/m3_batch8_rsp.hex", M3_BATCH8_LEN);
        $display("PASS: 8-job mixed-algorithm batched frame (%0dB)", M3_BATCH8_LEN);

        // 6. Malformed job_count=0 frame dropped cleanly
        for (i = 0; i < 60; i = i + 1) tx_frame[i] = 8'd0;
        tx_frame[0] = 8'h02; tx_frame[1] = 8'haa; tx_frame[2] = 8'hbb;
        tx_frame[3] = 8'hcc; tx_frame[4] = 8'hdd; tx_frame[5] = 8'hee;
        tx_frame[6] = 8'h02; tx_frame[7] = 8'h11; tx_frame[8] = 8'h22;
        tx_frame[9] = 8'h33; tx_frame[10] = 8'h44; tx_frame[11] = 8'h55;
        tx_frame[12] = 8'h88; tx_frame[13] = 8'hb5;
        tx_frame[14] = 8'hf7; tx_frame[15] = 8'h01;
        tx_frame[18] = 8'h00; // invalid job_count=0
        send_frame(60);
        repeat (200) @(posedge line_clk);
        if (cap_wr != cap_rd) $fatal(1, "job_count=0 frame was not dropped!");
        ctrl_op(8'h01, 16'h003c, 32'd0, rv); // mb_drops
        if (rv < 32'd1) $fatal(1, "mb_drops did not increment (%0d)", rv);
        $display("PASS: malformed job_count=0 dropped (mb_drops=%0d)", rv);

        // 7. Coexistence: legacy non-0xF701 0x88B5 frame loops back with swapped MACs
        for (i = 0; i < 64; i = i + 1) tx_frame[i] = i[7:0];
        tx_frame[0] = 8'h02; tx_frame[1] = 8'haa; tx_frame[2] = 8'hbb;
        tx_frame[3] = 8'hcc; tx_frame[4] = 8'hdd; tx_frame[5] = 8'hee;
        tx_frame[6] = 8'h02; tx_frame[7] = 8'h11; tx_frame[8] = 8'h22;
        tx_frame[9] = 8'h33; tx_frame[10] = 8'h44; tx_frame[11] = 8'h55;
        tx_frame[12] = 8'h88; tx_frame[13] = 8'hb5;
        tx_frame[14] = 8'hde; tx_frame[15] = 8'had; // not 0xF701
        send_frame(64);
        wait_rx(4000, gl);
        if (gl != 64 || cap_buf[cap_rd & 15][0] != 8'h02 || cap_buf[cap_rd & 15][1] != 8'h11 ||
            cap_buf[cap_rd & 15][14] != 8'hde || cap_buf[cap_rd & 15][15] != 8'had)
            $fatal(1, "legacy loopback failed len=%0d", gl);
        cap_rd = cap_rd + 1;
        $display("PASS: non-0xF701 0x88B5 loopback coexistence");

        // 8. Wire-to-wire back-to-back burst benchmarks (6 x 1440B)
        burst_bench("AES-128-GCM", "sim/kats/m3_a0_c6_enc_req.hex", "sim/kats/m3_a0_c6_enc_rsp.hex", LEN_M3_A0_C6, 4);
        burst_bench("AES-256-GCM", "sim/kats/m3_a1_c6_enc_req.hex", "sim/kats/m3_a1_c6_enc_rsp.hex", LEN_M3_A1_C6, 4);
        burst_bench("ChaCha20-Poly", "sim/kats/m3_a2_c6_enc_req.hex", "sim/kats/m3_a2_c6_enc_rsp.hex", LEN_M3_A2_C6, 4);
        burst_bench_steady("AES-128-GCM", "sim/kats/m3_a0_c6_enc_req.hex", "sim/kats/m3_a0_c6_enc_rsp.hex", LEN_M3_A0_C6, 16, 4);
        burst_bench_steady("AES-256-GCM", "sim/kats/m3_a1_c6_enc_req.hex", "sim/kats/m3_a1_c6_enc_rsp.hex", LEN_M3_A1_C6, 16, 4);
        burst_bench_steady("ChaCha20-Poly", "sim/kats/m3_a2_c6_enc_req.hex", "sim/kats/m3_a2_c6_enc_rsp.hex", LEN_M3_A2_C6, 16, 4);

        // 9. Check Mode B stats counters
        ctrl_op(8'h01, 16'h000c, 32'd0, rv); $display("STAT mb_rx_frames=%0d", rv);
        if (rv < 32'd114) $fatal(1, "bad mb_rx_frames=%0d", rv);
        ctrl_op(8'h01, 16'h0034, 32'd0, rv); $display("STAT mb_tx_frames=%0d", rv);
        if (rv < 32'd113) $fatal(1, "bad mb_tx_frames=%0d", rv);
        ctrl_op(8'h01, 16'h0038, 32'd0, rv); $display("STAT mb_ops_done=%0d", rv);
        if (rv < 32'd120) $fatal(1, "bad mb_ops_done=%0d", rv);

        if (errors != 0) $fatal(1, "tb_m3_modeb finished with %0d errors", errors);
        $display("=== ALL M3 MODE B TESTS PASSED (0 errors) ===");
        $finish;
    end
/* verilator lint_on BLKSEQ */
endmodule
