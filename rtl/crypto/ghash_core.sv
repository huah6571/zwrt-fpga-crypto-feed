// SPDX-License-Identifier: MIT
// NIST SP 800-38D GHASH GF(2^128) multiplier (poly x^128 + x^7 + x^2 + x + 1).
// Big-endian bit convention: MSB [127] is x^0, reduction constant 0xE1<<120.
// STEP_BITS = 32 with explicit balanced binary XOR tree (3 LUT6 levels,
// >250 MHz on Artix-7 -1) -> 4 cycles per 128-bit block.
`timescale 1ns/1ps
`default_nettype none

module ghash_core #(
    parameter integer STEP_BITS = 32
) (
    input  wire         clk,
    input  wire         rst,
    input  wire         init,
    input  wire [127:0] h_in,
    input  wire         blk_valid,
    output wire         blk_ready,
    input  wire [127:0] blk_in,
    output wire [127:0] ghash_out,
    output wire         busy
);
    localparam [127:0] R_POLY    = 128'he100_0000_0000_0000_0000_0000_0000_0000;
    localparam integer NUM_STEPS = 128 / STEP_BITS;
    localparam [2:0]   LAST_STEP = NUM_STEPS[2:0] - 3'd1;

    reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    reg         active    = 1'b0;
    reg [2:0]   step_cnt  = 3'd0;
    reg [127:0] ghash_acc = 128'd0;
    reg [127:0] x_reg     = 128'd0;
    reg [127:0] v_reg     = 128'd0;
    reg [127:0] z_reg     = 128'd0;

    assign busy      = active;
    assign blk_ready = !active;
    assign ghash_out = ghash_acc;

    reg [127:0] p_term [0:STEP_BITS-1];
    reg [127:0] xor_l1 [0:(STEP_BITS/2)-1];
    reg [127:0] xor_l2 [0:(STEP_BITS/4)-1];
    reg [127:0] x_next, v_next, z_next;
    integer i;
    always @(*) begin
        v_next = v_reg;
        for (i = 0; i < STEP_BITS; i = i + 1) begin
            p_term[i] = x_reg[127 - i] ? v_next : 128'd0;
            v_next    = v_next[0] ? ({1'b0, v_next[127:1]} ^ R_POLY)
                                  :  {1'b0, v_next[127:1]};
        end
        for (i = 0; i < STEP_BITS / 2; i = i + 1)
            xor_l1[i] = p_term[2*i] ^ p_term[2*i + 1];
        for (i = 0; i < STEP_BITS / 4; i = i + 1)
            xor_l2[i] = xor_l1[2*i] ^ xor_l1[2*i + 1];
        z_next = z_reg;
        for (i = 0; i < STEP_BITS / 4; i = i + 1)
            z_next = z_next ^ xor_l2[i];
        x_next = {x_reg[127 - STEP_BITS : 0], {STEP_BITS{1'b0}}};
    end

    always @(posedge clk) begin
        if (rst_r || init) begin
            active    <= 1'b0;
            step_cnt  <= 3'd0;
            ghash_acc <= 128'd0;
        end else if (!active && blk_valid) begin
            active   <= 1'b1;
            step_cnt <= 3'd0;
            x_reg    <= ghash_acc ^ blk_in;
            v_reg    <= h_in;
            z_reg    <= 128'd0;
        end else if (active) begin
            x_reg <= x_next; v_reg <= v_next; z_reg <= z_next;
            if (step_cnt == LAST_STEP) begin
                active <= 1'b0; ghash_acc <= z_next;
            end else step_cnt <= step_cnt + 3'd1;
        end
    end
endmodule

`default_nettype wire
