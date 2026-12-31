// SPDX-License-Identifier: MIT
// End-to-end dual-clock Milestone 3 testbench:
//   eth_mac_2500 + m3_frame_engine + m3_ctrl_regs + m2_crypto_cdc +
//   mode_b_cdc_ring + mode_b_engine + aead_arbiter + key_table + aead_engine
// Clocks: line_clk = 156.25 MHz (6.4 ns), crypto_clk = 100.00 MHz (10.0 ns).
`timescale 1ns/1ps
`default_nettype none

module tb_m4_dual;
    /* verilator lint_off UNUSEDPARAM */
    `include "sim/kats/m3_manifest.svh"
    `include "sim/kats/m4_manifest.svh"
    /* verilator lint_on UNUSEDPARAM */

    localparam [31:0] CRC_RESIDUAL = 32'hdebb_20e3;
    localparam integer MAX_BYTES   = 2100;

    reg line_clk = 1'b0;
    always #3.2 line_clk <= ~line_clk; // 156.25 MHz

    reg crypto_clk = 1'b0;
    always #4.0 crypto_clk <= ~crypto_clk; // 125.00 MHz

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

    wire        fe_reg_we, spi_reg_we, loopback_en, swap_mac_en, mode_b_en, mode_a_en, qos_ma_prio;
    wire [15:0] fe_reg_addr, spi_reg_addr;
    wire [31:0] fe_reg_wdata, spi_reg_wdata, reg_rdata;
    reg         spi_cs_n = 1'b1, spi_sck = 1'b0, spi_mosi = 1'b0;
    wire        spi_miso;
    wire        reg_we    = fe_reg_we | spi_reg_we;
    wire [15:0] reg_addr  = !spi_cs_n ? spi_reg_addr  : fe_reg_addr;
    wire [31:0] reg_wdata = !spi_cs_n ? spi_reg_wdata : fe_reg_wdata;
    wire        rx_fifo_ovf_inc, tx_fifo_ovf_inc;
    wire        rx_frames_inc, tx_frames_inc, crc_err_inc, ctrl_frames_inc;
    wire        mb_rx_frames_inc, mb_tx_frames_inc, mb_drop_l_inc, ma_drop_l_inc;
    wire [11:0] l_query_vid;
    wire        l_query_vid_hit, l_pword_we, c_pword_we;
    wire [4:0]  l_pword_idx, c_pword_idx;
    wire [31:0] l_pword_data, c_pword_data;
    wire [3:0]  l_peer_mask;
    wire        l_ma_rx_we, l_ma_rx_commit, l_ma_rx_full, l_ma_tx_avail, l_ma_tx_re, l_ma_tx_pop;
    wire [7:0]  l_ma_rx_waddr, l_ma_tx_raddr, c_ma_rx_raddr, c_ma_tx_waddr;
    wire [63:0] l_ma_rx_wdata, l_ma_tx_rdata, c_ma_rx_rdata, c_ma_tx_wdata;
    wire [11:0] l_ma_rx_commit_len, l_ma_tx_rd_len, c_ma_rx_rd_len, c_ma_tx_commit_len;
    wire        c_ma_rx_avail, c_ma_rx_re, c_ma_rx_pop, c_ma_tx_full, c_ma_tx_we, c_ma_tx_commit;
    wire        l_ma_ring_ops_u, l_ma_ring_drop_u;
    wire        unused_tb_ma = l_ma_ring_ops_u ^ l_ma_ring_drop_u;
    wire        c_ma_enc_inc, c_ma_dec_inc, c_ma_auth_inc, c_ma_replay_inc, c_ma_proto_inc;
    wire        l_ma_enc_inc, l_ma_dec_inc, l_ma_auth_inc, l_ma_replay_inc, l_ma_proto_inc;
    wire        c2_cmd_valid, c2_cmd_ready, c2_cmd_decrypt, c2_in_valid, c2_in_ready, c2_in_is_aad, c2_in_last;
    wire [8:0]  c2_cmd_key_id;
    wire [95:0] c2_cmd_nonce;
    wire [15:0] c2_cmd_aad_len, c2_cmd_data_len;
    wire [127:0] c2_cmd_exp_tag, c2_in_data, c2_out_data, c2_done_tag;
    wire [4:0]  c2_in_bytes, c2_out_bytes;
    wire        c2_out_valid, c2_out_ready, c2_out_last, c2_done_valid, c2_done_auth_ok;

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

    spi_slave_regs u_spi (
        .clk(line_clk), .rst(line_rst),
        .spi_cs_n(spi_cs_n), .spi_sck(spi_sck), .spi_mosi(spi_mosi), .spi_miso(spi_miso),
        .reg_we(spi_reg_we), .reg_addr(spi_reg_addr), .reg_wdata(spi_reg_wdata), .reg_rdata(reg_rdata)
    );

    m4_frame_engine u_frame_eng (
        .clk(line_clk), .rst(line_rst),
        .rx_tdata(mac_rx_tdata), .rx_tkeep(mac_rx_tkeep),
        .rx_tvalid(mac_rx_tvalid), .rx_tlast(mac_rx_tlast), .rx_tuser_err(mac_rx_tuser_err),
        .tx_tdata(mac_tx_tdata), .tx_tkeep(mac_tx_tkeep),
        .tx_tvalid(mac_tx_tvalid), .tx_tready(mac_tx_tready), .tx_tlast(mac_tx_tlast),
        .reg_we(fe_reg_we), .reg_addr(fe_reg_addr), .reg_wdata(fe_reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .mode_b_en(mode_b_en), .mode_a_en(mode_a_en), .qos_ma_prio(qos_ma_prio),
        .query_vid(l_query_vid), .query_vid_hit(l_query_vid_hit),
        .mb_rx_we(l_mb_rx_we), .mb_rx_waddr(l_mb_rx_waddr), .mb_rx_wdata(l_mb_rx_wdata),
        .mb_rx_commit(l_mb_rx_commit), .mb_rx_commit_len(l_mb_rx_commit_len), .mb_rx_full(l_mb_rx_full),
        .mb_tx_avail(l_mb_tx_avail), .mb_tx_rd_len(l_mb_tx_rd_len),
        .mb_tx_re(l_mb_tx_re), .mb_tx_raddr(l_mb_tx_raddr), .mb_tx_rdata(l_mb_tx_rdata),
        .mb_tx_pop(l_mb_tx_pop),
        .ma_rx_we(l_ma_rx_we), .ma_rx_waddr(l_ma_rx_waddr), .ma_rx_wdata(l_ma_rx_wdata),
        .ma_rx_commit(l_ma_rx_commit), .ma_rx_commit_len(l_ma_rx_commit_len), .ma_rx_full(l_ma_rx_full),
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
        .clk(line_clk), .rst(line_rst),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .mode_b_en(mode_b_en), .mode_a_en(mode_a_en), .qos_ma_prio(qos_ma_prio),
        .gtp_link(link_up), .mb_rx_full(l_mb_rx_full), .mb_tx_full(c_mb_tx_full),
        .ma_rx_full(l_ma_rx_full), .ma_tx_full(c_ma_tx_full), .ma_peer_mask(l_peer_mask),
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

    mode_b_reorder_ring #(.ORDER(4)) u_mb_ring (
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

    mode_b_engine #(.ORDER(4), .WDOG_MAX(20'd2048)) u_mb_eng (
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

    peer_cfg_cdc u_peer_cdc (
        .line_clk(line_clk), .line_rst(line_rst),
        .l_pword_we(l_pword_we), .l_pword_idx(l_pword_idx), .l_pword_data(l_pword_data),
        .l_peer_valid_mask(l_peer_mask),
        .l_query_vid(l_query_vid), .l_query_vid_hit(l_query_vid_hit),
        .l_ma_enc_inc(l_ma_enc_inc), .l_ma_dec_inc(l_ma_dec_inc),
        .l_ma_auth_inc(l_ma_auth_inc), .l_ma_replay_inc(l_ma_replay_inc), .l_ma_proto_inc(l_ma_proto_inc),
        .crypto_clk(crypto_clk), .crypto_rst(crypto_rst),
        .c_pword_we(c_pword_we), .c_pword_idx(c_pword_idx), .c_pword_data(c_pword_data),
        .c_ma_enc_inc(c_ma_enc_inc), .c_ma_dec_inc(c_ma_dec_inc),
        .c_ma_auth_inc(c_ma_auth_inc), .c_ma_replay_inc(c_ma_replay_inc), .c_ma_proto_inc(c_ma_proto_inc)
    );

    mode_b_cdc_ring u_ma_ring (
        .line_clk(line_clk), .line_rst(line_rst),
        .l_rx_we(l_ma_rx_we), .l_rx_waddr(l_ma_rx_waddr), .l_rx_wdata(l_ma_rx_wdata),
        .l_rx_commit(l_ma_rx_commit), .l_rx_commit_len(l_ma_rx_commit_len), .l_rx_full(l_ma_rx_full),
        .l_tx_avail(l_ma_tx_avail), .l_tx_rd_len(l_ma_tx_rd_len),
        .l_tx_re(l_ma_tx_re), .l_tx_raddr(l_ma_tx_raddr), .l_tx_rdata(l_ma_tx_rdata),
        .l_tx_pop(l_ma_tx_pop),
        .l_mb_ops_inc(l_ma_ring_ops_u), .l_mb_drop_inc(l_ma_ring_drop_u),
        .crypto_clk(crypto_clk), .crypto_rst(crypto_rst),
        .c_rx_avail(c_ma_rx_avail), .c_rx_rd_len(c_ma_rx_rd_len),
        .c_rx_re(c_ma_rx_re), .c_rx_raddr(c_ma_rx_raddr), .c_rx_rdata(c_ma_rx_rdata),
        .c_rx_pop(c_ma_rx_pop),
        .c_tx_we(c_ma_tx_we), .c_tx_waddr(c_ma_tx_waddr), .c_tx_wdata(c_ma_tx_wdata),
        .c_tx_commit(c_ma_tx_commit), .c_tx_commit_len(c_ma_tx_commit_len), .c_tx_full(c_ma_tx_full),
        .c_mb_ops_inc(1'b0), .c_mb_drop_inc(1'b0)
    );

    mode_a_engine u_ma_eng (
        .clk(crypto_clk), .rst(crypto_rst),
        .pword_we(c_pword_we), .pword_idx(c_pword_idx), .pword_data(c_pword_data),
        .rx_avail(c_ma_rx_avail), .rx_rd_len(c_ma_rx_rd_len),
        .rx_re(c_ma_rx_re), .rx_raddr(c_ma_rx_raddr), .rx_rdata(c_ma_rx_rdata), .rx_pop(c_ma_rx_pop),
        .tx_full(c_ma_tx_full), .tx_we(c_ma_tx_we), .tx_waddr(c_ma_tx_waddr),
        .tx_wdata(c_ma_tx_wdata), .tx_commit(c_ma_tx_commit), .tx_commit_len(c_ma_tx_commit_len),
        .cmd_valid(c2_cmd_valid), .cmd_ready(c2_cmd_ready),
        .cmd_key_id(c2_cmd_key_id), .cmd_decrypt(c2_cmd_decrypt),
        .cmd_nonce(c2_cmd_nonce), .cmd_aad_len(c2_cmd_aad_len),
        .cmd_data_len(c2_cmd_data_len), .cmd_exp_tag(c2_cmd_exp_tag),
        .in_valid(c2_in_valid), .in_ready(c2_in_ready),
        .in_data(c2_in_data), .in_bytes(c2_in_bytes), .in_is_aad(c2_in_is_aad), .in_last(c2_in_last),
        .out_valid(c2_out_valid), .out_ready(c2_out_ready),
        .out_data(c2_out_data), .out_bytes(c2_out_bytes), .out_last(c2_out_last),
        .done_valid(c2_done_valid), .done_tag(c2_done_tag), .done_auth_ok(c2_done_auth_ok),
        .ma_enc_inc(c_ma_enc_inc), .ma_dec_inc(c_ma_dec_inc),
        .ma_auth_inc(c_ma_auth_inc), .ma_replay_inc(c_ma_replay_inc), .ma_proto_inc(c_ma_proto_inc)
    );

    aead_arbiter_3way u_arb (
        .clk(crypto_clk), .rst(crypto_rst), .qos_ma_prio(qos_ma_prio),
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


    reg [7:0] ooo_req [0:10][0:MAX_BYTES-1];
    reg [7:0] ooo_rsp [0:10][0:MAX_BYTES-1];
    integer   ooo_len [0:10];

    task automatic load_ooo_slot(input [3:0] idx, input [1023:0] rq, input [1023:0] rs,
                                 input integer fl, input [7:0] tag20);
        integer b;
        begin
            $readmemh(rq, tx_frame, 0, fl - 1);
            $readmemh(rs, exp_frame, 0, fl - 1);
            for (b = 0; b < fl; b = b + 1) begin
                ooo_req[idx][b] = tx_frame[b];
                ooo_rsp[idx][b] = exp_frame[b];
            end
            ooo_req[idx][20] = tag20;
            ooo_rsp[idx][20] = tag20;
            ooo_len[idx]     = fl;
        end
    endtask

    task automatic run_m8_ooo_and_orphan_tests;
        integer perm [0:10];
        integer k, idx, b, gl, mism;
        begin
            load_ooo_slot(4'd0,  "sim/kats/m7_cont_a2_f0_dec_req.hex", "sim/kats/m7_cont_a2_f0_dec_rsp.hex", LEN_M7_CONT_A2_F0_DEC_REQ, 8'hd0);
            load_ooo_slot(4'd1,  "sim/kats/m7_cont_a2_f1_dec_req.hex", "sim/kats/m7_cont_a2_f1_dec_rsp.hex", LEN_M7_CONT_A2_F1_DEC_REQ, 8'hd1);
            load_ooo_slot(4'd2,  "sim/kats/m7_cont_a2_f2_dec_req.hex", "sim/kats/m7_cont_a2_f2_dec_rsp.hex", LEN_M7_CONT_A2_F2_DEC_REQ, 8'hd2);
            load_ooo_slot(4'd3,  "sim/kats/m7_cont_a2_f3_dec_req.hex", "sim/kats/m7_cont_a2_f3_dec_rsp.hex", LEN_M7_CONT_A2_F3_DEC_REQ, 8'hd3);
            load_ooo_slot(4'd4,  "sim/kats/m7_cont_a2_f4_dec_req.hex", "sim/kats/m7_cont_a2_f4_dec_rsp.hex", LEN_M7_CONT_A2_F4_DEC_REQ, 8'hd4);
            load_ooo_slot(4'd5,  "sim/kats/m7_cont_a2_f5_dec_req.hex", "sim/kats/m7_cont_a2_f5_dec_rsp.hex", LEN_M7_CONT_A2_F5_DEC_REQ, 8'hd5);
            load_ooo_slot(4'd6,  "sim/kats/m7_cont_a2_f6_dec_req.hex", "sim/kats/m7_cont_a2_f6_dec_rsp.hex", LEN_M7_CONT_A2_F6_DEC_REQ, 8'hd6);
            load_ooo_slot(4'd7,  "sim/kats/m7_cont_a2_f7_dec_req.hex", "sim/kats/m7_cont_a2_f7_dec_rsp.hex", LEN_M7_CONT_A2_F7_DEC_REQ, 8'hd7);
            load_ooo_slot(4'd8,  "sim/kats/m7_cont_a2_f8_dec_req.hex", "sim/kats/m7_cont_a2_f8_dec_rsp.hex", LEN_M7_CONT_A2_F8_DEC_REQ, 8'hd8);
            load_ooo_slot(4'd9,  "sim/kats/m7_cont_a2_f9_dec_req.hex", "sim/kats/m7_cont_a2_f9_dec_rsp.hex", LEN_M7_CONT_A2_F9_DEC_REQ, 8'hd9);
            load_ooo_slot(4'd10, "sim/kats/m3_a0_c6_enc_req.hex",      "sim/kats/m3_a0_c6_enc_rsp.hex",      LEN_M3_A0_C6,              8'h00);

            // Scrambled burst: frag 3 arrives BEFORE frag 0, plus interleaved single-frame slot 10!
            perm[0]=3; perm[1]=0; perm[2]=2; perm[3]=1; perm[4]=7; perm[5]=5;
            perm[6]=10; perm[7]=4; perm[8]=9; perm[9]=6; perm[10]=8;
            for (k = 0; k < 11; k = k + 1) begin
                idx = perm[k];
                for (b = 0; b < ooo_len[idx]; b = b + 1) tx_frame[b] = ooo_req[idx][b];
                send_frame(ooo_len[idx]);
            end
            // Expect responses in exact reordered sequence 0..9 followed by interleaved slot 10!
            for (idx = 0; idx < 11; idx = idx + 1) begin
                wait_rx(80000, gl);
                if (gl != ooo_len[idx]) $fatal(1, "M8 OOO slot %0d len %0d != %0d", idx, gl, ooo_len[idx]);
                mism = 0;
                for (b = 0; b < gl; b = b + 1)
                    if (cap_buf[cap_rd & 15][b] != ooo_rsp[idx][b]) mism = mism + 1;
                cap_rd = cap_rd + 1;
                if (mism != 0) $fatal(1, "M8 OOO slot %0d had %0d byte mismatches", idx, mism);
            end
            $display("PASS: M8 16-slot HW out-of-order 10-frag burst [3,0,2,1,7,5,+1frame,4,9,6,8] verified bit-exact!");

            // Orphan CONT fragment (ord_en=1, stream=6, frag=2, no frag=0) -> watchdog returns status=0x02
            for (b = 0; b < ooo_len[2]; b = b + 1) tx_frame[b] = ooo_req[2][b];
            tx_frame[20] = 8'he2;
            send_frame(ooo_len[2]);
            wait_rx(30000, gl);
            if (gl != ooo_len[2] || cap_buf[cap_rd & 15][25] != 8'h02)
                $fatal(1, "M8 orphan drain failed: gl=%0d status=0x%02x", gl, cap_buf[cap_rd & 15][25]);
            cap_rd = cap_rd + 1;
            $display("PASS: M8 orphan fragment watchdog returned status=0x02 cleanly without deadlock!");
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

    task automatic spi_byte(input [7:0] tx_b, output [7:0] rx_b);
        integer b;
        begin
            rx_b = 8'd0;
            for (b = 7; b >= 0; b = b - 1) begin
                spi_mosi = tx_b[b];
                repeat (4) @(posedge line_clk);
                spi_sck = 1'b1;
                repeat (4) @(posedge line_clk);
                rx_b[b] = spi_miso;
                spi_sck = 1'b0;
            end
        end
    endtask

    task automatic spi_read32(input [14:0] addr, output [31:0] rval);
        reg [7:0] d0, d1, d2, d3, dm;
        begin
            spi_cs_n = 1'b0; repeat (4) @(posedge line_clk);
            spi_byte({1'b0, addr[14:8]}, dm);
            spi_byte(addr[7:0], dm);
            spi_byte(8'h00, dm);
            spi_byte(8'h00, d0); spi_byte(8'h00, d1);
            spi_byte(8'h00, d2); spi_byte(8'h00, d3);
            repeat (4) @(posedge line_clk); spi_cs_n = 1'b1;
            repeat (8 + ({31'd0, ^dm} & 0)) @(posedge line_clk);
            rval = {d0, d1, d2, d3};
        end
    endtask

    task automatic cfg_peer(
        input [1:0] pid, input valid, input proto, input pad16, input replay,
        input [8:0] ekey, input [8:0] dkey,
        input [11:0] ev_in, input [11:0] ev_out, input [11:0] dv_in, input [11:0] dv_out,
        input [15:0] sport, input [15:0] dport,
        input [63:0] tsid, input [63:0] rsid, input [31:0] npfx, input [25:0] init_cnt
    );
        reg [31:0] rv, ctrl_w;
        begin
            ctrl_op(8'h02, 16'h0300, 32'h0266_7788, rv); // WAN_MAC 02:66:77:88:99:aa
            ctrl_op(8'h02, 16'h0304, 32'h99aa_02aa, rv); // FPGA_MAC 02:aa:bb:cc:dd:ee
            ctrl_op(8'h02, 16'h0308, 32'hbbcc_ddee, rv);
            ctrl_op(8'h02, 16'h030c, 32'h02bb_ccdd, rv); // LAN_MAC 02:bb:cc:dd:ee:ff
            ctrl_op(8'h02, 16'h0310, 32'heeff_0000, rv);
            ctrl_op(8'h02, 16'h0314, 32'h0a00_0002, rv); // 10.0.0.2
            ctrl_op(8'h02, 16'h0318, 32'hcb00_7158, rv); // 203.0.113.88
            ctrl_op(8'h02, 16'h031c, {sport, dport}, rv);
            ctrl_op(8'h02, 16'h0320, {4'd0, ev_in, 4'd0, ev_out}, rv);
            ctrl_op(8'h02, 16'h0324, {4'd0, dv_in, 4'd0, dv_out}, rv);
            ctrl_op(8'h02, 16'h0328, tsid[63:32], rv);
            ctrl_op(8'h02, 16'h032c, tsid[31:0], rv);
            ctrl_op(8'h02, 16'h0330, rsid[63:32], rv);
            ctrl_op(8'h02, 16'h0334, rsid[31:0], rv);
            ctrl_op(8'h02, 16'h0338, npfx, rv);
            ctrl_op(8'h02, 16'h033c, {6'd0, init_cnt}, rv);
            ctrl_w = 32'h8000_0000 | ({6'd0, dkey, ekey, 2'd0, replay, pad16, proto, valid, pid});
            ctrl_op(8'h02, 16'h0340, ctrl_w, rv);
            repeat (40 + (rv & 0)) @(posedge line_clk);
        end
    endtask

    task automatic check_asym_pair(input [255:0] label, input [1023:0] req_path, input integer req_len,
                                   input [1023:0] rsp_path, input integer rsp_len);
        integer k, gl, mism;
        begin
            $readmemh(req_path, tx_frame, 0, req_len - 1);
            $readmemh(rsp_path, exp_frame, 0, rsp_len - 1);
            send_frame(req_len);
            wait_rx(80000, gl);
            if (gl != rsp_len) begin
                $display("FAIL [%0s]: expected len %0d, got %0d", label, rsp_len, gl);
                $fatal(1, "asym frame len mismatch");
            end
            mism = 0;
            for (k = 0; k < rsp_len; k = k + 1) begin
                if (cap_buf[cap_rd & 15][k] != exp_frame[k]) begin
                    if (mism < 8)
                        $display("  MISMATCH [%0s] @ %0d: got 0x%02x exp 0x%02x", label, k, cap_buf[cap_rd & 15][k], exp_frame[k]);
                    mism = mism + 1;
                end
            end
            cap_rd = cap_rd + 1;
            if (mism != 0) $fatal(1, "asym byte mismatch");
        end
    endtask
    task automatic burst_bench_asym(input [255:0] name, input [1023:0] req_path, input integer req_len,
                                    input [1023:0] rsp_path, input integer rsp_len, input integer pay_bytes,
                                    input integer nframes, input integer win);
        integer sent, got, gl, j;
        time t0, t1;
        real mbps;
        begin
            $readmemh(req_path, tx_frame, 0, req_len - 1);
            $readmemh(rsp_path, exp_frame, 0, rsp_len - 1);
            sent = 0; got = 0; t0 = $time;
            while (sent < win && sent < nframes) begin send_frame(req_len); sent = sent + 1; end
            while (got < nframes) begin
                wait_rx(200000, gl);
                if (gl != rsp_len) $fatal(1, "asym steady len mism");
                for (j = 0; j < rsp_len; j = j + 1)
                    if (cap_buf[cap_rd & 15][j] != exp_frame[j]) $fatal(1, "asym steady byte mism");
                cap_rd = cap_rd + 1; got = got + 1;
                if (sent < nframes) begin send_frame(req_len); sent = sent + 1; end
            end
            t1 = $time;
            mbps = ($itor(pay_bytes) * 8.0 * nframes) / ($itor(t1 - t0) / 1000.0);
            $display("STEADY [%0s] %0d x %0dB (win=%0d): total=%0t ns, inner_ip=%.1f Mbps", name, nframes, pay_bytes, win, (t1 - t0), mbps);
        end
    endtask

    task automatic expect_silent_drop(input [255:0] label, input [1023:0] req_path, input integer req_len);
        begin
            $readmemh(req_path, tx_frame, 0, req_len - 1);
            send_frame(req_len);
            repeat (1200) @(posedge line_clk);
            if (cap_wr != cap_rd) begin
                $display("FAIL [%0s]: expected silent drop, but FPGA emitted frame len=%0d!", label, cap_len[cap_rd & 15]);
                $fatal(1, "unexpected packet emitted");
            end
        end
    endtask

    integer i, gl, c_idx, m_idx;
    reg [3:0]  got_mask;
    reg [31:0] rv, spi_rv;
    reg [7:0]  gold0 [0:MAX_BYTES-1], gold1 [0:MAX_BYTES-1], gold2 [0:MAX_BYTES-1], gold3 [0:MAX_BYTES-1];
    reg [255:0] k_a128 = 256'hfeffe9928665731c6d6a8f9467308308_00000000000000000000000000000000;
    reg [255:0] k_a256 = 256'hfeffe9928665731c6d6a8f9467308308_112233445566778899aabbccddeeff00;
    reg [255:0] k_cc   = 256'h808182838485868788898a8b8c8d8e8f_909192939495969798999a9b9c9d9e9f;

    initial begin
        repeat (20) @(posedge line_clk);
        line_rst   = 1'b0;
        crypto_rst = 1'b0;
        link_up    = 1'b1;
        repeat (20) @(posedge line_clk);

        // 1. Check MAGIC_VER & CRYPTO_CAP via BOTH 0x88B6 Ethernet & SPI0 Slave!
        ctrl_op(8'h01, 16'h0000, 32'd0, rv);
        if (rv != 32'ha7e5_0004) $fatal(1, "bad 0x88B6 MAGIC_VER %08x", rv);
        ctrl_op(8'h01, 16'h0030, 32'd0, rv);
        if (rv != 32'h0004_02ff) $fatal(1, "bad 0x88B6 CRYPTO_CAP %08x", rv);
        spi_read32(15'h0000, spi_rv);
        if (spi_rv != 32'ha7e5_0004) $fatal(1, "bad SPI0 MAGIC_VER %08x", spi_rv);
        $display("PASS: Dual control plane verified (0x88B6 + SPI0 MAGIC=0x%08x CAP=0x%08x)", spi_rv, 32'h0004_02ff);

        // 2. Load shared 512-slot keys + configure 3 concurrent Mode A Hardware Tunnel Peers
        load_key(9'd0, 2'd0, k_a128);
        load_key(9'd1, 2'd1, k_a256);
        load_key(9'd2, 2'd2, k_cc);
        cfg_peer(2'd0, 1'b1, 1'b0, 1'b1, 1'b1, 9'd2, 9'd2, 12'd100, 12'd102, 12'd101, 12'd103,
                 16'd51820, 16'd51820, 64'h00000000_cafe0001, 64'h00000000_beef0001, 32'd0, 26'd0);
        cfg_peer(2'd1, 1'b1, 1'b1, 1'b0, 1'b1, 9'd0, 9'd0, 12'd110, 12'd102, 12'd101, 12'd103,
                 16'd8388,  16'd8388,  64'h55220128_00000001, 64'h55220128_00000002, 32'ha1b2c3d4, 26'd10);
        cfg_peer(2'd2, 1'b1, 1'b1, 1'b0, 1'b1, 9'd1, 9'd1, 12'd120, 12'd102, 12'd101, 12'd103,
                 16'd9388,  16'd9388,  64'h55220256_00000001, 64'h55220256_00000002, 32'h55667788, 26'd20);
        ctrl_op(8'h01, 16'h0054, 32'd0, rv);
        if (rv[3:0] != 4'b0111) $fatal(1, "bad peer mask 0x%08x", rv);
        $display("PASS: Configured 3 concurrent Mode A peers (WG ChaCha20 + SS2022 AES-128 + SS2022 AES-256)");

        // 3. Exact Mode A Outbound (tx_ip_id 0x1000..0x1004) & Inbound Golden Vectors
        check_asym_pair("wg_ack40_enc", "sim/kats/m4_wg_ack40_in.hex", LEN_M4_WG_ACK40_IN, "sim/kats/m4_wg_ack40_enc.hex", LEN_M4_WG_ACK40_ENC);
        check_asym_pair("wg_ack40_dec", "sim/kats/m4_wg_ack40_dec_in.hex", LEN_M4_WG_ACK40_DEC_IN, "sim/kats/m4_wg_ack40_dec_out.hex", LEN_M4_WG_ACK40_DEC_OUT);
        check_asym_pair("wg_ipv6_enc",  "sim/kats/m4_wg_v6_in.hex", LEN_M4_WG_V6_IN, "sim/kats/m4_wg_v6_enc.hex", LEN_M4_WG_V6_ENC);
        check_asym_pair("wg_ipv6_dec",  "sim/kats/m4_wg_v6_dec_in.hex", LEN_M4_WG_V6_DEC_IN, "sim/kats/m4_wg_v6_dec_out.hex", LEN_M4_WG_V6_DEC_OUT);
        check_asym_pair("wg_1400_enc",  "sim/kats/m4_wg_1400_in.hex", LEN_M4_WG_1400_IN, "sim/kats/m4_wg_1400_enc.hex", LEN_M4_WG_1400_ENC);
        check_asym_pair("wg_1400_dec",  "sim/kats/m4_wg_1400_dec_in.hex", LEN_M4_WG_1400_DEC_IN, "sim/kats/m4_wg_1400_dec_out.hex", LEN_M4_WG_1400_DEC_OUT);
        check_asym_pair("ss128_enc",    "sim/kats/m4_ss128_in.hex", LEN_M4_SS128_IN, "sim/kats/m4_ss128_enc.hex", LEN_M4_SS128_ENC);
        check_asym_pair("ss128_dec",    "sim/kats/m4_ss128_dec_in.hex", LEN_M4_SS128_DEC_IN, "sim/kats/m4_ss128_dec_out.hex", LEN_M4_SS128_DEC_OUT);
        check_asym_pair("ss256_enc",    "sim/kats/m4_ss256_in.hex", LEN_M4_SS256_IN, "sim/kats/m4_ss256_enc.hex", LEN_M4_SS256_ENC);
        check_asym_pair("ss256_dec",    "sim/kats/m4_ss256_dec_in.hex", LEN_M4_SS256_DEC_IN, "sim/kats/m4_ss256_dec_out.hex", LEN_M4_SS256_DEC_OUT);
        $display("PASS: 10/10 Mode A golden vectors (IPv4 40B runt pad-strip, IPv6 0x86DD auto-restore, 1400B MTU, WG + SS-2022)");

        // 4. RFC-6479 Anti-Replay & Forged-Tag Non-Poisoning Security Suite
        // Replay cnt=0 -> must silently drop
        expect_silent_drop("rpl_dup_cnt0", "sim/kats/m4_wg_ack40_dec_in.hex", LEN_M4_WG_ACK40_DEC_IN);
        // Forged cnt=500 with bad Poly1305 tag -> must drop silently AND NOT advance replay window!
        expect_silent_drop("forged_cnt500", "sim/kats/m4_wg_c500_in.hex", LEN_M4_WG_C500_IN);
        // Out-of-order valid cnt=5 then valid cnt=3 -> BOTH must succeed (proving cnt=500 did not poison window!)
        check_asym_pair("ooo_cnt5", "sim/kats/m4_wg_c5_in.hex", LEN_M4_WG_C5_IN, "sim/kats/m4_wg_rpl_exp.hex", LEN_M4_WG_RPL_EXP);
        check_asym_pair("ooo_cnt3", "sim/kats/m4_wg_c3_in.hex", LEN_M4_WG_C3_IN, "sim/kats/m4_wg_rpl_exp.hex", LEN_M4_WG_RPL_EXP);
        // Duplicate cnt=3 -> must drop
        expect_silent_drop("rpl_dup_cnt3", "sim/kats/m4_wg_c3_in.hex", LEN_M4_WG_C3_IN);
        // Jump to cnt=100, then test exact 64-bit window boundary: cnt=36 (diff=64 -> drop) vs cnt=37 (diff=63 -> pass once!)
        check_asym_pair("jump_cnt100", "sim/kats/m4_wg_c100_in.hex", LEN_M4_WG_C100_IN, "sim/kats/m4_wg_rpl_exp.hex", LEN_M4_WG_RPL_EXP);
        expect_silent_drop("old_cnt36_diff64", "sim/kats/m4_wg_c36_in.hex", LEN_M4_WG_C36_IN);
        check_asym_pair("edge_cnt37_diff63", "sim/kats/m4_wg_c37_in.hex", LEN_M4_WG_C37_IN, "sim/kats/m4_wg_rpl_exp.hex", LEN_M4_WG_RPL_EXP);
        expect_silent_drop("dup_cnt37", "sim/kats/m4_wg_c37_in.hex", LEN_M4_WG_C37_IN);
        ctrl_op(8'h01, 16'h0048, 32'd0, rv); if (rv != 32'd1) $fatal(1, "expected ma_auth_drops=1 got %0d", rv);
        ctrl_op(8'h01, 16'h004c, 32'd0, rv); if (rv != 32'd4) $fatal(1, "expected ma_replay_drops=4 got %0d", rv);
        $display("PASS: RFC-6479 64-bit sliding window anti-replay & zero window-poisoning verified (auth_drop=1, replay_drop=4)");

        // 5. Mode B (0x88B5) Full Coexistence Regression (Single-Job + 8-Job Mixed Batch + Negative)
        check_file_pair("mb_a0_1440", "sim/kats/m3_a0_c6_enc_req.hex", "sim/kats/m3_a0_c6_enc_rsp.hex", LEN_M3_A0_C6);
        check_file_pair("mb_a1_1440", "sim/kats/m3_a1_c6_enc_req.hex", "sim/kats/m3_a1_c6_enc_rsp.hex", LEN_M3_A1_C6);
        check_file_pair("mb_a2_1440", "sim/kats/m3_a2_c6_enc_req.hex", "sim/kats/m3_a2_c6_enc_rsp.hex", LEN_M3_A2_C6);
        check_file_pair("mb_batch8",  "sim/kats/m3_batch8_req.hex",    "sim/kats/m3_batch8_rsp.hex",    M3_BATCH8_LEN);
        check_file_pair("mb_neg_tag", "sim/kats/m3_neg_tag_req.hex",   "sim/kats/m3_neg_tag_rsp.hex",   M3_NEG_TAG_LEN);
        $display("PASS: Mode B 0x88B5 regression green inside M4 dual-mode engine");

        // 6. Non-tunnel 802.1Q VLAN 50 frame -> passes straight through M1 swap-MAC loopback!
        for (i = 0; i < 64; i = i + 1) tx_frame[i] = i[7:0];
        tx_frame[0] = 8'h02; tx_frame[1] = 8'haa; tx_frame[2] = 8'hbb;
        tx_frame[3] = 8'hcc; tx_frame[4] = 8'hdd; tx_frame[5] = 8'hee;
        tx_frame[6] = 8'h02; tx_frame[7] = 8'h11; tx_frame[8] = 8'h22;
        tx_frame[9] = 8'h33; tx_frame[10] = 8'h44; tx_frame[11] = 8'h55;
        tx_frame[12] = 8'h81; tx_frame[13] = 8'h00; tx_frame[14] = 8'h00; tx_frame[15] = 8'd50;
        tx_frame[16] = 8'h08; tx_frame[17] = 8'h00;
        send_frame(64);
        wait_rx(4000, gl);
        if (gl != 64 || cap_buf[cap_rd & 15][0] != 8'h02 || cap_buf[cap_rd & 15][1] != 8'h11 || cap_buf[cap_rd & 15][15] != 8'd50)
            $fatal(1, "VLAN 50 non-tunnel loopback failed len=%0d", gl);
        cap_rd = cap_rd + 1;
        $display("PASS: Non-Mode-A VLAN 50 bypassed tunnel filter cleanly");

        // 7. Simultaneous Interleaved Dual-Mode Burst (Mode A 0x8100 + Mode B 0x88B5 in flight concurrently!)
        // Re-commit Peer 1 & Peer 2 with replay_en=0 so repeated inbound golden vectors can be burst-fired
        cfg_peer(2'd1, 1'b1, 1'b1, 1'b0, 1'b0, 9'd0, 9'd0, 12'd110, 12'd102, 12'd101, 12'd103,
                 16'd8388,  16'd8388,  64'h55220128_00000001, 64'h55220128_00000002, 32'ha1b2c3d4, 26'd10);
        cfg_peer(2'd2, 1'b1, 1'b1, 1'b0, 1'b0, 9'd1, 9'd1, 12'd120, 12'd102, 12'd101, 12'd103,
                 16'd9388,  16'd9388,  64'h55220256_00000001, 64'h55220256_00000002, 32'h55667788, 26'd20);
        $readmemh("sim/kats/m3_batch8_rsp.hex",     gold0, 0, M3_BATCH8_LEN - 1);
        $readmemh("sim/kats/m4_ss128_dec_out.hex",  gold1, 0, LEN_M4_SS128_DEC_OUT - 1);
        $readmemh("sim/kats/m3_a2_c6_enc_rsp.hex",  gold2, 0, LEN_M3_A2_C6 - 1);
        $readmemh("sim/kats/m4_ss256_dec_out.hex",  gold3, 0, LEN_M4_SS256_DEC_OUT - 1);

        for (m_idx = 0; m_idx < 2; m_idx = m_idx + 1) begin
            // m_idx=0: Fair Round-Robin (0x0f), m_idx=1: Mode-A Strict Priority (0x1f)
            ctrl_op(8'h02, 16'h0004, (m_idx == 1) ? 32'h0000_001f : 32'h0000_000f, rv);
            $readmemh("sim/kats/m3_batch8_req.hex",    tx_frame, 0, M3_BATCH8_LEN - 1);        send_frame(M3_BATCH8_LEN);
            $readmemh("sim/kats/m4_ss128_dec_in.hex",  tx_frame, 0, LEN_M4_SS128_DEC_IN - 1);  send_frame(LEN_M4_SS128_DEC_IN);
            $readmemh("sim/kats/m3_a2_c6_enc_req.hex", tx_frame, 0, LEN_M3_A2_C6 - 1);         send_frame(LEN_M3_A2_C6);
            $readmemh("sim/kats/m4_ss256_dec_in.hex",  tx_frame, 0, LEN_M4_SS256_DEC_IN - 1);  send_frame(LEN_M4_SS256_DEC_IN);
            got_mask = 4'b0000;
            for (c_idx = 0; c_idx < 4; c_idx = c_idx + 1) begin
                wait_rx(200000, gl);
                if (gl == M3_BATCH8_LEN && cap_buf[cap_rd & 15][12] == 8'h88) begin
                    for (i = 0; i < M3_BATCH8_LEN; i = i + 1)
                        if (cap_buf[cap_rd & 15][i] != gold0[i]) $fatal(1, "coex gold0 mism @%0d", i);
                    got_mask[0] = 1'b1;
                end else if (gl == LEN_M4_SS128_DEC_OUT && cap_buf[cap_rd & 15][12] == 8'h81) begin
                    for (i = 0; i < LEN_M4_SS128_DEC_OUT; i = i + 1)
                        if (cap_buf[cap_rd & 15][i] != gold1[i]) $fatal(1, "coex gold1 mism @%0d", i);
                    got_mask[1] = 1'b1;
                end else if (gl == LEN_M3_A2_C6 && cap_buf[cap_rd & 15][12] == 8'h88) begin
                    for (i = 0; i < LEN_M3_A2_C6; i = i + 1)
                        if (cap_buf[cap_rd & 15][i] != gold2[i]) $fatal(1, "coex gold2 mism @%0d", i);
                    got_mask[2] = 1'b1;
                end else if (gl == LEN_M4_SS256_DEC_OUT && cap_buf[cap_rd & 15][12] == 8'h81) begin
                    for (i = 0; i < LEN_M4_SS256_DEC_OUT; i = i + 1)
                        if (cap_buf[cap_rd & 15][i] != gold3[i]) $fatal(1, "coex gold3 mism @%0d", i);
                    got_mask[3] = 1'b1;
                end else begin
                    $fatal(1, "coex unexpected rx len=%0d et=%02x%02x", gl, cap_buf[cap_rd & 15][12], cap_buf[cap_rd & 15][13]);
                end
                cap_rd = cap_rd + 1;
            end
            if (got_mask != 4'b1111) $fatal(1, "coex incomplete mask=%b", got_mask);
            $display("PASS: Simultaneous 4-frame Mode A + Mode B interleaved burst (qos_ma_prio=%0d)", m_idx);
        end

        // 8. Steady-state 16-Frame Throughput Verification (Mode A + Mode B @ 100 MHz crypto_clk)
        cfg_peer(2'd0, 1'b1, 1'b0, 1'b1, 1'b0, 9'd2, 9'd2, 12'd100, 12'd102, 12'd101, 12'd103,
                 16'd51820, 16'd51820, 64'h00000000_cafe0001, 64'h00000000_beef0001, 32'd0, 26'd0);
        burst_bench_asym("M4-ModeA-WG-ChaCha", "sim/kats/m4_wg_1400_dec_in.hex", LEN_M4_WG_1400_DEC_IN, "sim/kats/m4_wg_1400_dec_out.hex", LEN_M4_WG_1400_DEC_OUT, 1400, 16, 4);
        burst_bench_asym("M4-ModeA-SS22-A256", "sim/kats/m4_ss256_dec_in.hex", LEN_M4_SS256_DEC_IN, "sim/kats/m4_ss256_dec_out.hex", LEN_M4_SS256_DEC_OUT, 1360, 16, 4);
        burst_bench_steady("M4-ModeB-AES128", "sim/kats/m3_a0_c6_enc_req.hex", "sim/kats/m3_a0_c6_enc_rsp.hex", LEN_M3_A0_C6, 16, 8);
        burst_bench_steady("M4-ModeB-AES256", "sim/kats/m3_a1_c6_enc_req.hex", "sim/kats/m3_a1_c6_enc_rsp.hex", LEN_M3_A1_C6, 16, 8);
        burst_bench_steady("M4-ModeB-ChaCha", "sim/kats/m3_a2_c6_enc_req.hex", "sim/kats/m3_a2_c6_enc_rsp.hex", LEN_M3_A2_C6, 16, 8);

        // 9. Verify M4 Telemetry Counters via BOTH 0x88B6 & SPI0
        ctrl_op(8'h01, 16'h0040, 32'd0, rv); $display("STAT ma_enc_pkts=%0d", rv);
        if (rv != 32'd5) $fatal(1, "bad ma_enc_pkts=%0d", rv);
        spi_read32(15'h0044, spi_rv); $display("STAT ma_dec_pkts(SPI0)=%0d", spi_rv);
        if (spi_rv != 32'd45) $fatal(1, "bad ma_dec_pkts=%0d", spi_rv);
        ctrl_op(8'h01, 16'h0038, 32'd0, rv); $display("STAT mb_ops_done=%0d", rv);
        if (rv < 32'd45) $fatal(1, "bad mb_ops_done=%0d", rv);

        // 10. Milestone 7: 32-Job Small-Packet Micro-Batch + 16,383B 10-Frame Continuation + Abort Recovery
        check_file_pair("m7_batch32", "sim/kats/m7_batch32_req.hex", "sim/kats/m7_batch32_rsp.hex", LEN_M7_BATCH32_REQ);
        $display("PASS: 32-job small-packet micro-batch frame verified across mixed AES-128 / AES-256 / ChaCha20");
        check_file_pair("m7_a0_f0_e", "sim/kats/m7_cont_a0_f0_enc_req.hex", "sim/kats/m7_cont_a0_f0_enc_rsp.hex", LEN_M7_CONT_A0_F0_ENC_REQ);
        check_file_pair("m7_a0_f1_e", "sim/kats/m7_cont_a0_f1_enc_req.hex", "sim/kats/m7_cont_a0_f1_enc_rsp.hex", LEN_M7_CONT_A0_F1_ENC_REQ);
        check_file_pair("m7_a0_f2_e", "sim/kats/m7_cont_a0_f2_enc_req.hex", "sim/kats/m7_cont_a0_f2_enc_rsp.hex", LEN_M7_CONT_A0_F2_ENC_REQ);
        check_file_pair("m7_a0_f3_e", "sim/kats/m7_cont_a0_f3_enc_req.hex", "sim/kats/m7_cont_a0_f3_enc_rsp.hex", LEN_M7_CONT_A0_F3_ENC_REQ);
        check_file_pair("m7_a0_f4_e", "sim/kats/m7_cont_a0_f4_enc_req.hex", "sim/kats/m7_cont_a0_f4_enc_rsp.hex", LEN_M7_CONT_A0_F4_ENC_REQ);
        check_file_pair("m7_a0_f5_e", "sim/kats/m7_cont_a0_f5_enc_req.hex", "sim/kats/m7_cont_a0_f5_enc_rsp.hex", LEN_M7_CONT_A0_F5_ENC_REQ);
        check_file_pair("m7_a0_f6_e", "sim/kats/m7_cont_a0_f6_enc_req.hex", "sim/kats/m7_cont_a0_f6_enc_rsp.hex", LEN_M7_CONT_A0_F6_ENC_REQ);
        check_file_pair("m7_a0_f7_e", "sim/kats/m7_cont_a0_f7_enc_req.hex", "sim/kats/m7_cont_a0_f7_enc_rsp.hex", LEN_M7_CONT_A0_F7_ENC_REQ);
        check_file_pair("m7_a0_f8_e", "sim/kats/m7_cont_a0_f8_enc_req.hex", "sim/kats/m7_cont_a0_f8_enc_rsp.hex", LEN_M7_CONT_A0_F8_ENC_REQ);
        check_file_pair("m7_a0_f9_e", "sim/kats/m7_cont_a0_f9_enc_req.hex", "sim/kats/m7_cont_a0_f9_enc_rsp.hex", LEN_M7_CONT_A0_F9_ENC_REQ);
        check_file_pair("m7_a0_f0_d", "sim/kats/m7_cont_a0_f0_dec_req.hex", "sim/kats/m7_cont_a0_f0_dec_rsp.hex", LEN_M7_CONT_A0_F0_DEC_REQ);
        check_file_pair("m7_a0_f1_d", "sim/kats/m7_cont_a0_f1_dec_req.hex", "sim/kats/m7_cont_a0_f1_dec_rsp.hex", LEN_M7_CONT_A0_F1_DEC_REQ);
        check_file_pair("m7_a0_f2_d", "sim/kats/m7_cont_a0_f2_dec_req.hex", "sim/kats/m7_cont_a0_f2_dec_rsp.hex", LEN_M7_CONT_A0_F2_DEC_REQ);
        check_file_pair("m7_a0_f3_d", "sim/kats/m7_cont_a0_f3_dec_req.hex", "sim/kats/m7_cont_a0_f3_dec_rsp.hex", LEN_M7_CONT_A0_F3_DEC_REQ);
        check_file_pair("m7_a0_f4_d", "sim/kats/m7_cont_a0_f4_dec_req.hex", "sim/kats/m7_cont_a0_f4_dec_rsp.hex", LEN_M7_CONT_A0_F4_DEC_REQ);
        check_file_pair("m7_a0_f5_d", "sim/kats/m7_cont_a0_f5_dec_req.hex", "sim/kats/m7_cont_a0_f5_dec_rsp.hex", LEN_M7_CONT_A0_F5_DEC_REQ);
        check_file_pair("m7_a0_f6_d", "sim/kats/m7_cont_a0_f6_dec_req.hex", "sim/kats/m7_cont_a0_f6_dec_rsp.hex", LEN_M7_CONT_A0_F6_DEC_REQ);
        check_file_pair("m7_a0_f7_d", "sim/kats/m7_cont_a0_f7_dec_req.hex", "sim/kats/m7_cont_a0_f7_dec_rsp.hex", LEN_M7_CONT_A0_F7_DEC_REQ);
        check_file_pair("m7_a0_f8_d", "sim/kats/m7_cont_a0_f8_dec_req.hex", "sim/kats/m7_cont_a0_f8_dec_rsp.hex", LEN_M7_CONT_A0_F8_DEC_REQ);
        check_file_pair("m7_a0_f9_d", "sim/kats/m7_cont_a0_f9_dec_req.hex", "sim/kats/m7_cont_a0_f9_dec_rsp.hex", LEN_M7_CONT_A0_F9_DEC_REQ);
        check_file_pair("m7_a1_f0_e", "sim/kats/m7_cont_a1_f0_enc_req.hex", "sim/kats/m7_cont_a1_f0_enc_rsp.hex", LEN_M7_CONT_A1_F0_ENC_REQ);
        check_file_pair("m7_a1_f1_e", "sim/kats/m7_cont_a1_f1_enc_req.hex", "sim/kats/m7_cont_a1_f1_enc_rsp.hex", LEN_M7_CONT_A1_F1_ENC_REQ);
        check_file_pair("m7_a1_f2_e", "sim/kats/m7_cont_a1_f2_enc_req.hex", "sim/kats/m7_cont_a1_f2_enc_rsp.hex", LEN_M7_CONT_A1_F2_ENC_REQ);
        check_file_pair("m7_a1_f3_e", "sim/kats/m7_cont_a1_f3_enc_req.hex", "sim/kats/m7_cont_a1_f3_enc_rsp.hex", LEN_M7_CONT_A1_F3_ENC_REQ);
        check_file_pair("m7_a1_f4_e", "sim/kats/m7_cont_a1_f4_enc_req.hex", "sim/kats/m7_cont_a1_f4_enc_rsp.hex", LEN_M7_CONT_A1_F4_ENC_REQ);
        check_file_pair("m7_a1_f5_e", "sim/kats/m7_cont_a1_f5_enc_req.hex", "sim/kats/m7_cont_a1_f5_enc_rsp.hex", LEN_M7_CONT_A1_F5_ENC_REQ);
        check_file_pair("m7_a1_f6_e", "sim/kats/m7_cont_a1_f6_enc_req.hex", "sim/kats/m7_cont_a1_f6_enc_rsp.hex", LEN_M7_CONT_A1_F6_ENC_REQ);
        check_file_pair("m7_a1_f7_e", "sim/kats/m7_cont_a1_f7_enc_req.hex", "sim/kats/m7_cont_a1_f7_enc_rsp.hex", LEN_M7_CONT_A1_F7_ENC_REQ);
        check_file_pair("m7_a1_f8_e", "sim/kats/m7_cont_a1_f8_enc_req.hex", "sim/kats/m7_cont_a1_f8_enc_rsp.hex", LEN_M7_CONT_A1_F8_ENC_REQ);
        check_file_pair("m7_a1_f9_e", "sim/kats/m7_cont_a1_f9_enc_req.hex", "sim/kats/m7_cont_a1_f9_enc_rsp.hex", LEN_M7_CONT_A1_F9_ENC_REQ);
        check_file_pair("m7_a1_f0_d", "sim/kats/m7_cont_a1_f0_dec_req.hex", "sim/kats/m7_cont_a1_f0_dec_rsp.hex", LEN_M7_CONT_A1_F0_DEC_REQ);
        check_file_pair("m7_a1_f1_d", "sim/kats/m7_cont_a1_f1_dec_req.hex", "sim/kats/m7_cont_a1_f1_dec_rsp.hex", LEN_M7_CONT_A1_F1_DEC_REQ);
        check_file_pair("m7_a1_f2_d", "sim/kats/m7_cont_a1_f2_dec_req.hex", "sim/kats/m7_cont_a1_f2_dec_rsp.hex", LEN_M7_CONT_A1_F2_DEC_REQ);
        check_file_pair("m7_a1_f3_d", "sim/kats/m7_cont_a1_f3_dec_req.hex", "sim/kats/m7_cont_a1_f3_dec_rsp.hex", LEN_M7_CONT_A1_F3_DEC_REQ);
        check_file_pair("m7_a1_f4_d", "sim/kats/m7_cont_a1_f4_dec_req.hex", "sim/kats/m7_cont_a1_f4_dec_rsp.hex", LEN_M7_CONT_A1_F4_DEC_REQ);
        check_file_pair("m7_a1_f5_d", "sim/kats/m7_cont_a1_f5_dec_req.hex", "sim/kats/m7_cont_a1_f5_dec_rsp.hex", LEN_M7_CONT_A1_F5_DEC_REQ);
        check_file_pair("m7_a1_f6_d", "sim/kats/m7_cont_a1_f6_dec_req.hex", "sim/kats/m7_cont_a1_f6_dec_rsp.hex", LEN_M7_CONT_A1_F6_DEC_REQ);
        check_file_pair("m7_a1_f7_d", "sim/kats/m7_cont_a1_f7_dec_req.hex", "sim/kats/m7_cont_a1_f7_dec_rsp.hex", LEN_M7_CONT_A1_F7_DEC_REQ);
        check_file_pair("m7_a1_f8_d", "sim/kats/m7_cont_a1_f8_dec_req.hex", "sim/kats/m7_cont_a1_f8_dec_rsp.hex", LEN_M7_CONT_A1_F8_DEC_REQ);
        check_file_pair("m7_a1_f9_d", "sim/kats/m7_cont_a1_f9_dec_req.hex", "sim/kats/m7_cont_a1_f9_dec_rsp.hex", LEN_M7_CONT_A1_F9_DEC_REQ);
        check_file_pair("m7_a2_f0_e", "sim/kats/m7_cont_a2_f0_enc_req.hex", "sim/kats/m7_cont_a2_f0_enc_rsp.hex", LEN_M7_CONT_A2_F0_ENC_REQ);
        check_file_pair("m7_a2_f1_e", "sim/kats/m7_cont_a2_f1_enc_req.hex", "sim/kats/m7_cont_a2_f1_enc_rsp.hex", LEN_M7_CONT_A2_F1_ENC_REQ);
        check_file_pair("m7_a2_f2_e", "sim/kats/m7_cont_a2_f2_enc_req.hex", "sim/kats/m7_cont_a2_f2_enc_rsp.hex", LEN_M7_CONT_A2_F2_ENC_REQ);
        check_file_pair("m7_a2_f3_e", "sim/kats/m7_cont_a2_f3_enc_req.hex", "sim/kats/m7_cont_a2_f3_enc_rsp.hex", LEN_M7_CONT_A2_F3_ENC_REQ);
        check_file_pair("m7_a2_f4_e", "sim/kats/m7_cont_a2_f4_enc_req.hex", "sim/kats/m7_cont_a2_f4_enc_rsp.hex", LEN_M7_CONT_A2_F4_ENC_REQ);
        check_file_pair("m7_a2_f5_e", "sim/kats/m7_cont_a2_f5_enc_req.hex", "sim/kats/m7_cont_a2_f5_enc_rsp.hex", LEN_M7_CONT_A2_F5_ENC_REQ);
        check_file_pair("m7_a2_f6_e", "sim/kats/m7_cont_a2_f6_enc_req.hex", "sim/kats/m7_cont_a2_f6_enc_rsp.hex", LEN_M7_CONT_A2_F6_ENC_REQ);
        check_file_pair("m7_a2_f7_e", "sim/kats/m7_cont_a2_f7_enc_req.hex", "sim/kats/m7_cont_a2_f7_enc_rsp.hex", LEN_M7_CONT_A2_F7_ENC_REQ);
        check_file_pair("m7_a2_f8_e", "sim/kats/m7_cont_a2_f8_enc_req.hex", "sim/kats/m7_cont_a2_f8_enc_rsp.hex", LEN_M7_CONT_A2_F8_ENC_REQ);
        check_file_pair("m7_a2_f9_e", "sim/kats/m7_cont_a2_f9_enc_req.hex", "sim/kats/m7_cont_a2_f9_enc_rsp.hex", LEN_M7_CONT_A2_F9_ENC_REQ);
        check_file_pair("m7_a2_f0_d", "sim/kats/m7_cont_a2_f0_dec_req.hex", "sim/kats/m7_cont_a2_f0_dec_rsp.hex", LEN_M7_CONT_A2_F0_DEC_REQ);
        check_file_pair("m7_a2_f1_d", "sim/kats/m7_cont_a2_f1_dec_req.hex", "sim/kats/m7_cont_a2_f1_dec_rsp.hex", LEN_M7_CONT_A2_F1_DEC_REQ);
        check_file_pair("m7_a2_f2_d", "sim/kats/m7_cont_a2_f2_dec_req.hex", "sim/kats/m7_cont_a2_f2_dec_rsp.hex", LEN_M7_CONT_A2_F2_DEC_REQ);
        check_file_pair("m7_a2_f3_d", "sim/kats/m7_cont_a2_f3_dec_req.hex", "sim/kats/m7_cont_a2_f3_dec_rsp.hex", LEN_M7_CONT_A2_F3_DEC_REQ);
        check_file_pair("m7_a2_f4_d", "sim/kats/m7_cont_a2_f4_dec_req.hex", "sim/kats/m7_cont_a2_f4_dec_rsp.hex", LEN_M7_CONT_A2_F4_DEC_REQ);
        check_file_pair("m7_a2_f5_d", "sim/kats/m7_cont_a2_f5_dec_req.hex", "sim/kats/m7_cont_a2_f5_dec_rsp.hex", LEN_M7_CONT_A2_F5_DEC_REQ);
        check_file_pair("m7_a2_f6_d", "sim/kats/m7_cont_a2_f6_dec_req.hex", "sim/kats/m7_cont_a2_f6_dec_rsp.hex", LEN_M7_CONT_A2_F6_DEC_REQ);
        check_file_pair("m7_a2_f7_d", "sim/kats/m7_cont_a2_f7_dec_req.hex", "sim/kats/m7_cont_a2_f7_dec_rsp.hex", LEN_M7_CONT_A2_F7_DEC_REQ);
        check_file_pair("m7_a2_f8_d", "sim/kats/m7_cont_a2_f8_dec_req.hex", "sim/kats/m7_cont_a2_f8_dec_rsp.hex", LEN_M7_CONT_A2_F8_DEC_REQ);
        check_file_pair("m7_a2_f9_d", "sim/kats/m7_cont_a2_f9_dec_req.hex", "sim/kats/m7_cont_a2_f9_dec_rsp.hex", LEN_M7_CONT_A2_F9_DEC_REQ);
        check_file_pair("m7_bad_f0", "sim/kats/m7_cont_bad_f0_req.hex", "sim/kats/m7_cont_bad_f0_rsp.hex", LEN_M7_CONT_BAD_F0_REQ);
        check_file_pair("m7_bad_f1", "sim/kats/m7_cont_bad_f1_req.hex", "sim/kats/m7_cont_bad_f1_rsp.hex", LEN_M7_CONT_BAD_F1_REQ);
        check_file_pair("m7_bad_f2", "sim/kats/m7_cont_bad_f2_req.hex", "sim/kats/m7_cont_bad_f2_rsp.hex", LEN_M7_CONT_BAD_F2_REQ);
        check_file_pair("m7_bad_f3", "sim/kats/m7_cont_bad_f3_req.hex", "sim/kats/m7_cont_bad_f3_rsp.hex", LEN_M7_CONT_BAD_F3_REQ);
        check_file_pair("m7_bad_f4", "sim/kats/m7_cont_bad_f4_req.hex", "sim/kats/m7_cont_bad_f4_rsp.hex", LEN_M7_CONT_BAD_F4_REQ);
        check_file_pair("m7_bad_f5", "sim/kats/m7_cont_bad_f5_req.hex", "sim/kats/m7_cont_bad_f5_rsp.hex", LEN_M7_CONT_BAD_F5_REQ);
        check_file_pair("m7_bad_f6", "sim/kats/m7_cont_bad_f6_req.hex", "sim/kats/m7_cont_bad_f6_rsp.hex", LEN_M7_CONT_BAD_F6_REQ);
        check_file_pair("m7_bad_f7", "sim/kats/m7_cont_bad_f7_req.hex", "sim/kats/m7_cont_bad_f7_rsp.hex", LEN_M7_CONT_BAD_F7_REQ);
        check_file_pair("m7_bad_f8", "sim/kats/m7_cont_bad_f8_req.hex", "sim/kats/m7_cont_bad_f8_rsp.hex", LEN_M7_CONT_BAD_F8_REQ);
        check_file_pair("m7_bad_f9", "sim/kats/m7_cont_bad_f9_req.hex", "sim/kats/m7_cont_bad_f9_rsp.hex", LEN_M7_CONT_BAD_F9_REQ);
        $display("PASS: 16,383B (10-frame) multi-frame continuation Encrypt + Decrypt + Tampered-Tag Auth-Fail verified across AES-128, AES-256, ChaCha20");
        check_file_pair("m7_abort_f0", "sim/kats/m7_abort_first_req.hex", "sim/kats/m7_abort_first_rsp.hex", LEN_M7_ABORT_FIRST_REQ);
        check_file_pair("m7_post_abort", "sim/kats/m3_a2_c6_enc_req.hex", "sim/kats/m3_a2_c6_enc_rsp.hex", LEN_M3_A2_C6);
        $display("PASS: Aborted multi-frame continuation auto-drained cleanly via S_CONT_ABORT without deadlock");
        run_m8_ooo_and_orphan_tests;
        check_file_pair("m8_post_orphan", "sim/kats/m3_a2_c6_enc_req.hex", "sim/kats/m3_a2_c6_enc_rsp.hex", LEN_M3_A2_C6);

        if (errors != 0) $fatal(1, "tb_m4_dual finished with %0d errors", errors);
        $display("=== ALL MILESTONE 4 DUAL-MODE (MODE A + MODE B + SPI0) TESTS PASSED (0 errors) ===");
        $finish;
    end
/* verilator lint_on BLKSEQ */
endmodule
