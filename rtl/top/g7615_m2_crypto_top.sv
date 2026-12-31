// SPDX-License-Identifier: MIT
// Milestone 2 top-level (dual-clock):
//   - init_clk   (125.00 MHz): gtp_startup + PLLE2_ADV input
//   - line_clk   (156.25 MHz): Bank 216 Ch0 2500BASE-X PHY + MAC + frame engine + m2_ctrl_regs
//   - crypto_clk ( 83.33 MHz): PLLE2_ADV (VCO=1000 MHz / 12) -> key_table + aead_engine
//   - Bridged cleanly via m2_crypto_cdc (toggle handshakes + 2-FF syncs).
// IMPORTANT: Bank 216 Channel 0 ONLY. Bank 213 optical quad is NEVER touched.
`timescale 1ns/1ps
`default_nettype none

module g7615_m2_crypto_top (
    input  wire refp,
    input  wire refn,
    input  wire rxp,
    input  wire rxn,
    output wire txp,
    output wire txn
);
    wire        line_clk, init_clk, line_reset, gtp_link;
    wire [15:0] tx_d, rx_d;
    wire [1:0]  tx_k, rx_k, rx_err;

    wire [15:0] rx_tdata, tx_tdata;
    wire [1:0]  rx_tkeep, tx_tkeep;
    wire        rx_tvalid, rx_tlast, rx_tuser_err;
    wire        tx_tvalid, tx_tready, tx_tlast;

    wire        reg_we, loopback_en, swap_mac_en;
    wire [15:0] reg_addr;
    wire [31:0] reg_wdata, reg_rdata;
    wire        rx_fifo_ovf_inc, tx_fifo_ovf_inc;
    wire        rx_frames_inc, tx_frames_inc, crc_err_inc, ctrl_frames_inc;

    // PLLE2_ADV: 125 MHz init_clk -> VCO 1000 MHz / 12 = 83.333 MHz crypto_clk
    wire pll_fb, crypto_clk_u, crypto_clk, pll_locked;
    PLLE2_ADV #(
        .CLKIN1_PERIOD(8.0),
        .DIVCLK_DIVIDE(1),
        .CLKFBOUT_MULT(8),
        .CLKOUT0_DIVIDE(12),
        .CLKOUT0_DUTY_CYCLE(0.5),
        .CLKOUT0_PHASE(0.0)
    ) u_crypto_pll (
        .CLKIN1(init_clk), .CLKIN2(1'b0), .CLKINSEL(1'b1),
        .CLKFBIN(pll_fb), .CLKFBOUT(pll_fb), .CLKOUT0(crypto_clk_u),
        .LOCKED(pll_locked), .PWRDWN(1'b0), .RST(1'b0),
        .DADDR(7'd0), .DCLK(1'b0), .DEN(1'b0), .DI(16'd0), .DWE(1'b0)
    );
    BUFG u_crypto_bufg (.I(crypto_clk_u), .O(crypto_clk));

    reg [1:0] crypto_rst_sr = 2'b11;
    always @(posedge crypto_clk)
        crypto_rst_sr <= {crypto_rst_sr[0], line_reset || !pll_locked};
    wire crypto_reset = crypto_rst_sr[1];

    // line_clk side wires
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

    // crypto_clk side wires
    wire         c_kt_wr_en, c_kt_wr_valid, c_kt_wr_dir;
    wire [8:0]   c_kt_wr_addr, c_kt_rd_addr;
    wire [1:0]   c_kt_wr_alg, c_kt_rd_alg;
    wire [255:0] c_kt_wr_key, c_kt_rd_key;
    wire         c_kt_rd_en, c_kt_rd_valid, c_kt_rd_dir;
    wire         c_cmd_valid, c_cmd_ready, c_cmd_decrypt;
    wire [8:0]   c_cmd_key_id;
    wire [95:0]  c_cmd_nonce;
    wire [15:0]  c_cmd_aad_len, c_cmd_data_len;
    wire [127:0] c_cmd_exp_tag, c_in_data, c_out_data, c_done_tag;
    wire         c_in_valid, c_in_ready, c_in_is_aad, c_in_last;
    wire [4:0]   c_in_bytes, c_out_bytes;
    wire         c_out_valid, c_out_ready, c_out_last;
    wire         c_done_valid, c_done_auth_ok;
    wire         c_aes_blk_pulse, c_cc_blk_pulse, c_auth_fail_pulse;

    gtp_2500basex_phy u_phy (
        .refp(refp), .refn(refn), .rxp(rxp), .rxn(rxn), .txp(txp), .txn(txn),
        .line_clk(line_clk), .init_clk(init_clk), .line_reset(line_reset),
        .tx_d(tx_d), .tx_k(tx_k), .rx_d(rx_d), .rx_k(rx_k), .rx_err(rx_err),
        .link(gtp_link)
    );

    eth_mac_2500 u_mac (
        .clk(line_clk), .rst(line_reset), .link_up(gtp_link),
        .rx_d(rx_d), .rx_k(rx_k), .rx_err(rx_err), .tx_d(tx_d), .tx_k(tx_k),
        .rx_tdata(rx_tdata), .rx_tkeep(rx_tkeep),
        .rx_tvalid(rx_tvalid), .rx_tlast(rx_tlast), .rx_tuser_err(rx_tuser_err),
        .tx_tdata(tx_tdata), .tx_tkeep(tx_tkeep),
        .tx_tvalid(tx_tvalid), .tx_tready(tx_tready), .tx_tlast(tx_tlast)
    );

    m1_frame_engine u_frame_eng (
        .clk(line_clk), .rst(line_reset),
        .rx_tdata(rx_tdata), .rx_tkeep(rx_tkeep),
        .rx_tvalid(rx_tvalid), .rx_tlast(rx_tlast), .rx_tuser_err(rx_tuser_err),
        .tx_tdata(tx_tdata), .tx_tkeep(tx_tkeep),
        .tx_tvalid(tx_tvalid), .tx_tready(tx_tready), .tx_tlast(tx_tlast),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc), .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc), .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc), .ctrl_frames_inc(ctrl_frames_inc)
    );

    m2_ctrl_regs u_regs (
        .clk(line_clk), .rst(line_reset),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .gtp_link(gtp_link),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc), .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc), .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc), .ctrl_frames_inc(ctrl_frames_inc),
        .aes_block_inc(l_aes_blk_pulse), .chacha_block_inc(l_cc_blk_pulse),
        .auth_fail_inc(l_auth_fail_pulse),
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
        .line_clk(line_clk), .line_rst(line_reset),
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
        .c_cmd_valid(c_cmd_valid), .c_cmd_ready(c_cmd_ready),
        .c_cmd_key_id(c_cmd_key_id), .c_cmd_decrypt(c_cmd_decrypt),
        .c_cmd_nonce(c_cmd_nonce), .c_cmd_aad_len(c_cmd_aad_len),
        .c_cmd_data_len(c_cmd_data_len), .c_cmd_exp_tag(c_cmd_exp_tag),
        .c_in_valid(c_in_valid), .c_in_ready(c_in_ready),
        .c_in_data(c_in_data), .c_in_bytes(c_in_bytes),
        .c_in_is_aad(c_in_is_aad), .c_in_last(c_in_last),
        .c_out_valid(c_out_valid), .c_out_ready(c_out_ready),
        .c_out_data(c_out_data),
        .c_done_valid(c_done_valid), .c_done_tag(c_done_tag),
        .c_done_auth_ok(c_done_auth_ok),
        .c_aes_blk_pulse(c_aes_blk_pulse), .c_cc_blk_pulse(c_cc_blk_pulse),
        .c_auth_fail_pulse(c_auth_fail_pulse)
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
        .cmd_valid(c_cmd_valid), .cmd_ready(c_cmd_ready),
        .cmd_key_id(c_cmd_key_id), .cmd_decrypt(c_cmd_decrypt),
        .cmd_nonce(c_cmd_nonce), .cmd_aad_len(c_cmd_aad_len),
        .cmd_data_len(c_cmd_data_len), .cmd_exp_tag(c_cmd_exp_tag),
        .in_valid(c_in_valid), .in_ready(c_in_ready),
        .in_data(c_in_data), .in_bytes(c_in_bytes),
        .in_is_aad(c_in_is_aad), .in_last(c_in_last),
        .out_valid(c_out_valid), .out_ready(c_out_ready),
        .out_data(c_out_data), .out_bytes(c_out_bytes), .out_last(c_out_last),
        .done_valid(c_done_valid), .done_tag(c_done_tag),
        .done_auth_ok(c_done_auth_ok),
        .aes_block_pulse(c_aes_blk_pulse),
        .chacha_block_pulse(c_cc_blk_pulse),
        .auth_fail_pulse(c_auth_fail_pulse)
    );
endmodule

`default_nettype wire
