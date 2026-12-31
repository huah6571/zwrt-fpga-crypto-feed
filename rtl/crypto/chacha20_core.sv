// SPDX-License-Identifier: MIT
// Ultra-high-Fmax 100-cycle 20-round RFC 8439 ChaCha20 engines:
// - chacha20_lanes: pure 20-round lanes with 128-bit in-column shift readout
//   (exports only 128 wires/lane instead of 512, eliminating 1,536 global wires)
// - chacha20_core: standalone wrapper with P_FINAL for unit-test compatibility.
`timescale 1ns/1ps
`default_nettype none

module chacha20_lanes #(
    parameter integer N_LANES = 4
) (
    input  wire                   clk,
    input  wire                   rst,
    input  wire [N_LANES-1:0]     start,
    input  wire [N_LANES-1:0]     shift_row,
    input  wire [255:0]           key_le,
    input  wire [95:0]            nonce_le,
    input  wire [32*N_LANES-1:0]  counter_in,
    output wire [N_LANES-1:0]     busy,
    output reg  [N_LANES-1:0]     done = {N_LANES{1'b0}},
    output wire [128*N_LANES-1:0] row0_out,
    output wire                   block_done_pulse
);
    reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    genvar ln, wi, col;
    generate
        for (ln = 0; ln < N_LANES; ln = ln + 1) begin : gen_lane
            reg [31:0] w       [0:15];
            reg        running = 1'b0;
            reg [4:0]  rnd     = 5'd0;
            reg [2:0]  sub_cnt = 3'd0;
            (* keep = "true" *) reg sub_hi [0:3];

            assign busy[ln] = running;

            for (wi = 0; wi < 4; wi = wi + 1) begin : gen_r0
                assign row0_out[(ln*4 + wi)*32 +: 32] = w[wi];
            end

            wire [31:0] a_sum  [0:3];
            wire [31:0] c_sum  [0:3];
            wire [31:0] b_r12  [0:3];
            wire [31:0] b_r7   [0:3];
            wire [31:0] d_next [0:3];

            for (col = 0; col < 4; col = col + 1) begin : gen_col
                wire [31:0] va  = w[col];
                wire [31:0] vb  = w[4 + col];
                wire [31:0] vc  = w[8 + col];
                wire [31:0] vd  = w[12 + col];
                wire        shi = sub_hi[col];

                wire [31:0] xbc = vb ^ vc;
                wire [31:0] xda = vd ^ va;

                wire [31:0] r16 = {xda[15:0], xda[31:16]};
                wire [31:0] r12 = {xbc[19:0], xbc[31:20]};
                wire [31:0] r8  = {xda[23:0], xda[31:24]};
                wire [31:0] r7  = {xbc[24:0], xbc[31:25]};

                wire [31:0] dn  = shi ? r8  : r16;
                wire [31:0] ab  = shi ? r12 : vb;

                assign b_r12[col]  = r12;
                assign b_r7[col]   = r7;
                assign d_next[col] = dn;
                assign a_sum[col]  = va + ab;
                assign c_sum[col]  = vc + dn;
            end

            integer j;
            always @(posedge clk) begin
                if (rst_r) begin
                    running  <= 1'b0;
                    rnd      <= 5'd0;
                    sub_cnt  <= 3'd0;
                    done[ln] <= 1'b0;
                    for (j = 0; j < 4; j = j + 1)
                        sub_hi[j] <= 1'b0;
                end else begin
                    done[ln] <= 1'b0;
                    if (!running) begin
                        if (start[ln]) begin
                            running <= 1'b1;
                            rnd     <= 5'd0;
                            sub_cnt <= 3'd0;
                            for (j = 0; j < 4; j = j + 1)
                                sub_hi[j] <= 1'b0;
                            w[0] <= 32'h61707865;
                            w[1] <= 32'h3320646e;
                            w[2] <= 32'h79622d32;
                            w[3] <= 32'h6b206574;
                            for (j = 0; j < 8; j = j + 1)
                                w[4 + j] <= key_le[j*32 +: 32];
                            w[12] <= counter_in[ln*32 +: 32];
                            w[13] <= nonce_le[31:0];
                            w[14] <= nonce_le[63:32];
                            w[15] <= nonce_le[95:64];
                        end else if (shift_row[ln]) begin
                            for (j = 0; j < 4; j = j + 1) begin
                                w[j]     <= w[4 + j];
                                w[4 + j] <= w[8 + j];
                                w[8 + j] <= w[12 + j];
                            end
                        end
                    end else begin
                        case (sub_cnt)
                            3'd0: begin
                                for (j = 0; j < 4; j = j + 1)
                                    w[j] <= a_sum[j];
                                sub_cnt <= 3'd1;
                            end
                            3'd1: begin
                                for (j = 0; j < 4; j = j + 1) begin
                                    w[12 + j] <= d_next[j];
                                    w[8 + j]  <= c_sum[j];
                                    sub_hi[j] <= 1'b1;
                                end
                                sub_cnt <= 3'd2;
                            end
                            3'd2: begin
                                for (j = 0; j < 4; j = j + 1) begin
                                    w[4 + j] <= b_r12[j];
                                    w[j]     <= a_sum[j];
                                end
                                sub_cnt <= 3'd3;
                            end
                            3'd3: begin
                                for (j = 0; j < 4; j = j + 1) begin
                                    w[12 + j] <= d_next[j];
                                    w[8 + j]  <= c_sum[j];
                                end
                                sub_cnt <= 3'd4;
                            end
                            default: begin
                                if (!rnd[0]) begin
                                    w[4]  <= b_r7[1]; w[5]  <= b_r7[2]; w[6]  <= b_r7[3]; w[7]  <= b_r7[0];
                                    w[8]  <= w[10];   w[9]  <= w[11];   w[10] <= w[8];    w[11] <= w[9];
                                    w[12] <= w[15];   w[13] <= w[12];   w[14] <= w[13];   w[15] <= w[14];
                                end else begin
                                    w[4]  <= b_r7[3]; w[5]  <= b_r7[0]; w[6]  <= b_r7[1]; w[7]  <= b_r7[2];
                                    w[8]  <= w[10];   w[9]  <= w[11];   w[10] <= w[8];    w[11] <= w[9];
                                    w[12] <= w[13];   w[13] <= w[14];   w[14] <= w[15];   w[15] <= w[12];
                                end
                                sub_cnt <= 3'd0;
                                for (j = 0; j < 4; j = j + 1)
                                    sub_hi[j] <= 1'b0;
                                if (rnd == 5'd19) begin
                                    running  <= 1'b0;
                                    done[ln] <= 1'b1;
                                end else begin
                                    rnd <= rnd + 5'd1;
                                end
                            end
                        endcase
                    end
                end
            end
        end
    endgenerate

    assign block_done_pulse = |done;
endmodule

module chacha20_core #(
    parameter integer N_LANES = 2
) (
    input  wire                   clk,
    input  wire                   rst,
    input  wire [N_LANES-1:0]     start,
    input  wire [255:0]           key_le,
    input  wire [95:0]            nonce_le,
    input  wire [32*N_LANES-1:0]  counter_in,
    output wire [N_LANES-1:0]     busy,
    output reg  [N_LANES-1:0]     done = {N_LANES{1'b0}},
    output wire [512*N_LANES-1:0] block_out,
    output wire                   block_done_pulse
);
    reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    genvar ln, col;
    generate
        for (ln = 0; ln < N_LANES; ln = ln + 1) begin : gen_lane
            reg [31:0]  w          [0:15];
            reg [1:0]   phase_mode = 2'd0;
            reg [31:0]  ctr_init   = 32'd0;
            reg [4:0]   rnd        = 5'd0;
            reg [2:0]   sub_cnt    = 3'd0;
            reg         sub_hi     [0:3];
            reg [511:0] out_reg    = 512'd0;

            assign busy[ln] = (phase_mode != 2'd0);
            assign block_out[ln*512 +: 512] = out_reg;

            wire [31:0] a_sum  [0:3];
            wire [31:0] c_sum  [0:3];
            wire [31:0] b_r12  [0:3];
            wire [31:0] b_r7   [0:3];
            wire [31:0] d_next [0:3];

            for (col = 0; col < 4; col = col + 1) begin : gen_col
                wire [31:0] xbc = w[4 + col] ^ w[8 + col];
                wire [31:0] xda = w[12 + col] ^ w[col];
                wire [31:0] r16 = {xda[15:0], xda[31:16]};
                wire [31:0] r12 = {xbc[19:0], xbc[31:20]};
                wire [31:0] r8  = {xda[23:0], xda[31:24]};
                wire [31:0] r7  = {xbc[24:0], xbc[31:25]};
                wire [31:0] dn  = sub_hi[col] ? r8  : r16;
                wire [31:0] ab  = sub_hi[col] ? r12 : w[4 + col];
                assign b_r12[col]  = r12;
                assign b_r7[col]   = r7;
                assign d_next[col] = dn;
                assign a_sum[col]  = w[col] + ab;
                assign c_sum[col]  = w[8 + col] + dn;
            end

            integer j;
            always @(posedge clk) begin
                if (rst_r) begin
                    phase_mode <= 2'd0;
                    rnd        <= 5'd0;
                    sub_cnt    <= 3'd0;
                    done[ln]   <= 1'b0;
                    for (j = 0; j < 4; j = j + 1) sub_hi[j] <= 1'b0;
                end else begin
                    done[ln] <= 1'b0;
                    case (phase_mode)
                        2'd0: if (start[ln]) begin
                            phase_mode <= 2'd1;
                            rnd        <= 5'd0;
                            sub_cnt    <= 3'd0;
                            ctr_init   <= counter_in[ln*32 +: 32];
                            for (j = 0; j < 4; j = j + 1) sub_hi[j] <= 1'b0;
                            w[0] <= 32'h61707865; w[1] <= 32'h3320646e;
                            w[2] <= 32'h79622d32; w[3] <= 32'h6b206574;
                            for (j = 0; j < 8; j = j + 1) w[4 + j] <= key_le[j*32 +: 32];
                            w[12] <= counter_in[ln*32 +: 32];
                            w[13] <= nonce_le[31:0]; w[14] <= nonce_le[63:32]; w[15] <= nonce_le[95:64];
                        end
                        2'd1: case (sub_cnt)
                            3'd0: begin for (j = 0; j < 4; j = j + 1) w[j] <= a_sum[j]; sub_cnt <= 3'd1; end
                            3'd1: begin for (j = 0; j < 4; j = j + 1) begin w[12+j] <= d_next[j]; w[8+j] <= c_sum[j]; sub_hi[j] <= 1'b1; end sub_cnt <= 3'd2; end
                            3'd2: begin for (j = 0; j < 4; j = j + 1) begin w[4+j] <= b_r12[j]; w[j] <= a_sum[j]; end sub_cnt <= 3'd3; end
                            3'd3: begin for (j = 0; j < 4; j = j + 1) begin w[12+j] <= d_next[j]; w[8+j] <= c_sum[j]; end sub_cnt <= 3'd4; end
                            default: begin
                                if (!rnd[0]) begin
                                    w[4]<=b_r7[1]; w[5]<=b_r7[2]; w[6]<=b_r7[3]; w[7]<=b_r7[0];
                                    w[8]<=w[10];   w[9]<=w[11];   w[10]<=w[8];   w[11]<=w[9];
                                    w[12]<=w[15];  w[13]<=w[12];  w[14]<=w[13];  w[15]<=w[14];
                                end else begin
                                    w[4]<=b_r7[3]; w[5]<=b_r7[0]; w[6]<=b_r7[1]; w[7]<=b_r7[2];
                                    w[8]<=w[10];   w[9]<=w[11];   w[10]<=w[8];   w[11]<=w[9];
                                    w[12]<=w[13];  w[13]<=w[14];  w[14]<=w[15];  w[15]<=w[12];
                                end
                                sub_cnt <= 3'd0;
                                for (j = 0; j < 4; j = j + 1) sub_hi[j] <= 1'b0;
                                if (rnd == 5'd19) phase_mode <= 2'd2; else rnd <= rnd + 5'd1;
                            end
                        endcase
                        default: begin
                            out_reg[0*32+:32] <= w[0]+32'h61707865; out_reg[1*32+:32] <= w[1]+32'h3320646e;
                            out_reg[2*32+:32] <= w[2]+32'h79622d32; out_reg[3*32+:32] <= w[3]+32'h6b206574;
                            for (j = 0; j < 8; j = j + 1) out_reg[(4+j)*32+:32] <= w[4+j] + key_le[j*32+:32];
                            out_reg[12*32+:32] <= w[12]+ctr_init;      out_reg[13*32+:32] <= w[13]+nonce_le[31:0];
                            out_reg[14*32+:32] <= w[14]+nonce_le[63:32]; out_reg[15*32+:32] <= w[15]+nonce_le[95:64];
                            phase_mode <= 2'd0; done[ln] <= 1'b1;
                        end
                    endcase
                end
            end
        end
    endgenerate

    assign block_done_pulse = |done;
endmodule

`default_nettype wire
