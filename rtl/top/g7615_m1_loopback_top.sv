// SPDX-License-Identifier: MIT
// Milestone 1 top-level: Bank 216 Ch0 2500BASE-X PHY + MAC + Loopback/0x88B6 Engine.
// IMPORTANT: Bank 213 optical quad pins are intentionally uninstantiated.
`timescale 1ns/1ps
`default_nettype none

module g7615_m1_loopback_top (
    input  wire refp,
    input  wire refn,
    input  wire rxp,
    input  wire rxn,
    output wire txp,
    output wire txn
);
    wire        init_clk;
    wire        line_clk;
    wire        line_reset;
    wire [15:0] tx_d, rx_d;
    wire [1:0]  tx_k, rx_k;
    wire        rx_err;
    wire        gtp_link;

    wire [15:0] rx_tdata, tx_tdata;
    wire [1:0]  rx_tkeep, tx_tkeep;
    wire        rx_tvalid, rx_tlast, rx_tuser_err;
    wire        tx_tvalid, tx_tready, tx_tlast;

    wire        reg_we;
    wire [15:0] reg_addr;
    wire [31:0] reg_wdata, reg_rdata;
    wire        loopback_en, swap_mac_en;
    wire        rx_fifo_ovf_inc, tx_fifo_ovf_inc;
    wire        rx_frames_inc, tx_frames_inc, crc_err_inc, ctrl_frames_inc;

    gtp_2500basex_phy u_phy (
        .refp(refp),
        .refn(refn),
        .rxp(rxp),
        .rxn(rxn),
        .txp(txp),
        .txn(txn),
        .line_clk(line_clk),
        .init_clk(init_clk),
        .line_reset(line_reset),
        .tx_d(tx_d),
        .tx_k(tx_k),
        .rx_d(rx_d),
        .rx_k(rx_k),
        .rx_err(rx_err),
        .link(gtp_link)
    );

    eth_mac_2500 u_mac (
        .clk(line_clk),
        .rst(line_reset),
        .link_up(gtp_link),
        .rx_d(rx_d),
        .rx_k(rx_k),
        .rx_err(rx_err),
        .tx_d(tx_d),
        .tx_k(tx_k),
        .rx_tdata(rx_tdata),
        .rx_tkeep(rx_tkeep),
        .rx_tvalid(rx_tvalid),
        .rx_tlast(rx_tlast),
        .rx_tuser_err(rx_tuser_err),
        .tx_tdata(tx_tdata),
        .tx_tkeep(tx_tkeep),
        .tx_tvalid(tx_tvalid),
        .tx_tready(tx_tready),
        .tx_tlast(tx_tlast)
    );

    m1_frame_engine u_engine (
        .clk(line_clk),
        .rst(line_reset),
        .rx_tdata(rx_tdata),
        .rx_tkeep(rx_tkeep),
        .rx_tvalid(rx_tvalid),
        .rx_tlast(rx_tlast),
        .rx_tuser_err(rx_tuser_err),
        .tx_tdata(tx_tdata),
        .tx_tkeep(tx_tkeep),
        .tx_tvalid(tx_tvalid),
        .tx_tready(tx_tready),
        .tx_tlast(tx_tlast),
        .reg_we(reg_we),
        .reg_addr(reg_addr),
        .reg_wdata(reg_wdata),
        .reg_rdata(reg_rdata),
        .loopback_en(loopback_en),
        .swap_mac_en(swap_mac_en),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc),
        .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc),
        .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc),
        .ctrl_frames_inc(ctrl_frames_inc)
    );

    ctrl_regs u_regs (
        .clk(line_clk),
        .rst(line_reset),
        .reg_we(reg_we),
        .reg_addr(reg_addr),
        .reg_wdata(reg_wdata),
        .reg_rdata(reg_rdata),
        .loopback_en(loopback_en),
        .swap_mac_en(swap_mac_en),
        .gtp_link(gtp_link),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc),
        .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc),
        .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc),
        .ctrl_frames_inc(ctrl_frames_inc)
    );
endmodule

`default_nettype wire
