// SPDX-License-Identifier: MIT
// Unified M1 control & status register bank (shared by 0x88B6 in-band mgmt
// and future SPI0 slave in later milestones).
`timescale 1ns/1ps
`default_nettype none

module ctrl_regs (
    input  wire        clk,
    input  wire        rst,
    // Register bus
    input  wire        reg_we,
    input  wire [15:0] reg_addr,
    input  wire [31:0] reg_wdata,
    output reg  [31:0] reg_rdata,
    // Control outputs
    output wire        loopback_en,
    output wire        swap_mac_en,
    // Status inputs
    input  wire        gtp_link,
    input  wire        rx_fifo_ovf_inc,
    input  wire        tx_fifo_ovf_inc,
    // Statistic pulse inputs
    input  wire        rx_frames_inc,
    input  wire        tx_frames_inc,
    input  wire        crc_err_inc,
    input  wire        ctrl_frames_inc
);
    localparam [31:0] MAGIC_VER = 32'ha7e5_0001;

    reg [1:0]  ctrl_cfg    = 2'b11; // [0]=loopback_en, [1]=swap_mac_en
    reg        rx_fifo_ovf = 1'b0;
    reg        tx_fifo_ovf = 1'b0;
    reg [31:0] rx_frames   = 32'd0;
    reg [31:0] tx_frames   = 32'd0;
    reg [31:0] crc_err     = 32'd0;
    reg [31:0] ctrl_frames = 32'd0;
    reg [31:0] scratch     = 32'd0;

    assign loopback_en = ctrl_cfg[0];
    assign swap_mac_en = ctrl_cfg[1];

    wire clear_stats = reg_we && (reg_addr == 16'h0004) && reg_wdata[31];

    always @(*) begin
        case (reg_addr)
            16'h0000: reg_rdata = MAGIC_VER;
            16'h0004: reg_rdata = {30'd0, ctrl_cfg};
            16'h0008: reg_rdata = {29'd0, tx_fifo_ovf, rx_fifo_ovf, gtp_link};
            16'h0010: reg_rdata = rx_frames;
            16'h0014: reg_rdata = tx_frames;
            16'h0018: reg_rdata = crc_err;
            16'h001c: reg_rdata = ctrl_frames;
            16'h0020: reg_rdata = scratch;
            default:  reg_rdata = 32'h0000_0000;
        endcase
    end

    always @(posedge clk) begin
        if (rst) begin
            ctrl_cfg    <= 2'b11;
            rx_fifo_ovf <= 1'b0;
            tx_fifo_ovf <= 1'b0;
            rx_frames   <= 32'd0;
            tx_frames   <= 32'd0;
            crc_err     <= 32'd0;
            ctrl_frames <= 32'd0;
            scratch     <= 32'd0;
        end else begin
            if (reg_we) begin
                case (reg_addr)
                    16'h0004: ctrl_cfg <= reg_wdata[1:0];
                    16'h0020: scratch  <= reg_wdata;
                    default: ;
                endcase
            end

            if (clear_stats) begin
                rx_fifo_ovf <= rx_fifo_ovf_inc;
                tx_fifo_ovf <= tx_fifo_ovf_inc;
                rx_frames   <= rx_frames_inc   ? 32'd1 : 32'd0;
                tx_frames   <= tx_frames_inc   ? 32'd1 : 32'd0;
                crc_err     <= crc_err_inc     ? 32'd1 : 32'd0;
                ctrl_frames <= ctrl_frames_inc ? 32'd1 : 32'd0;
            end else begin
                if (rx_fifo_ovf_inc) rx_fifo_ovf <= 1'b1;
                if (tx_fifo_ovf_inc) tx_fifo_ovf <= 1'b1;
                if (rx_frames_inc)   rx_frames   <= rx_frames   + 32'd1;
                if (tx_frames_inc)   tx_frames   <= tx_frames   + 32'd1;
                if (crc_err_inc)     crc_err     <= crc_err     + 32'd1;
                if (ctrl_frames_inc) ctrl_frames <= ctrl_frames + 32'd1;
            end
        end
    end
endmodule

`default_nettype wire
