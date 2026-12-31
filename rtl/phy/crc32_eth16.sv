// SPDX-License-Identifier: MIT
// IEEE 802.3 reflected CRC-32 (polynomial 0xEDB88320).
// Combinational 8-bit and 16-bit (low octet first) step calculator.
`timescale 1ns/1ps
`default_nettype none

module crc32_eth16 (
    input  wire [31:0] crc_in,
    input  wire [15:0] data_in,
    output reg  [31:0] crc_out8,
    output reg  [31:0] crc_out16
);
    function automatic [31:0] crc32_step8(input [31:0] crc, input [7:0] d);
        integer i;
        reg [31:0] c;
        begin
            c = crc ^ {24'd0, d};
            for (i = 0; i < 8; i = i + 1) begin
                if (c[0])
                    c = (c >> 1) ^ 32'hedb8_8320;
                else
                    c = (c >> 1);
            end
            crc32_step8 = c;
        end
    endfunction

    always @(*) begin
        crc_out8  = crc32_step8(crc_in, data_in[7:0]);
        crc_out16 = crc32_step8(crc_out8, data_in[15:8]);
    end
endmodule

`default_nettype wire
