// SPDX-License-Identifier: MIT
// Clause 36 16-bit running-disparity tracker (low octet first).
// Converts generic /I/ (16'h50bc, k=2'b01) to /I1/ (16'hc5bc) when RD is
// positive and /I2/ (16'h50bc) otherwise, leaving RD negative.
`timescale 1ns/1ps
`default_nettype none

module pcs_2500basex_idle (
    input  wire        clk,
    input  wire        rst,
    input  wire [15:0] data,
    input  wire [1:0]  k,
    output reg  [15:0] out_data    = 16'h50bc,
    output reg  [1:0]  out_k       = 2'b01,
    output reg         force_first = 1'b1
);
    function automatic toggle(input [7:0] v, input ctl);
        reg a;
        reg b;
        begin
            case (v[4:0])
                5'd0, 5'd1, 5'd2, 5'd4, 5'd8, 5'd15, 5'd16,
                5'd23, 5'd24, 5'd27, 5'd29, 5'd30, 5'd31: a = 1'b1;
                5'd28: a = ctl;
                default: a = 1'b0;
            endcase
            case (v[7:5])
                3'd0, 3'd4, 3'd7: b = 1'b1;
                default: b = 1'b0;
            endcase
            toggle = a ^ b;
        end
    endfunction

    reg [15:0] hold     = 16'h50bc;
    reg [1:0]  special  = 2'b01;
    reg        positive = 1'b0;
    reg        idle     = 1'b1;
    reg        parity   = 1'b0;

    always @(posedge clk) begin
        if (rst) begin
            hold        <= 16'h50bc;
            special     <= 2'b01;
            idle        <= 1'b1;
            parity      <= 1'b0;
            out_data    <= 16'h50bc;
            out_k       <= 2'b01;
            force_first <= 1'b1;
            positive    <= 1'b0;
        end else begin
            hold        <= data;
            special     <= k;
            idle        <= (k == 2'b01) && (data == 16'h50bc);
            parity      <= toggle(data[7:0], k[0]) ^ toggle(data[15:8], k[1]);
            out_data    <= (positive && idle) ? 16'hc5bc : hold;
            out_k       <= special;
            force_first <= 1'b0;
            positive    <= idle ? 1'b0 : (positive ^ parity);
        end
    end
endmodule

`default_nettype wire
