// SPDX-License-Identifier: MIT
// High-throughput RFC 8439 Poly1305 authenticator using redundant radix-2^15
// (9 limbs x 15 bits) and 81 parallel DSP48E1 17x23 multipliers (9x9 full matrix).
// - Zero dynamic DSP B-input muxing -> 6 cycles/16B (2.67 Gbps @ 125 MHz).
`timescale 1ns/1ps
`default_nettype none

module poly1305_core (
    input  wire         clk,
    input  wire         rst,
    input  wire         init,
    input  wire [255:0] key_le,
    input  wire         blk_valid,
    output wire         blk_ready,
    input  wire [127:0] blk_le,
    input  wire [4:0]   blk_bytes,
    input  wire         finish,
    output reg          tag_valid = 1'b0,
    output reg  [127:0] tag_le    = 128'd0,
    output wire         busy
);
    localparam [4:0] S_IDLE     = 5'd0,  S_ADD      = 5'd1,  S_PIPE     = 5'd2,
                     S_FOLD     = 5'd3,  S_CARRY    = 5'd4,  S_COLL_LO  = 5'd5,
                     S_COLL_HI  = 5'd6,  S_FIN0_LO  = 5'd7,  S_FIN0_HI  = 5'd8,
                     S_FIN1_LO  = 5'd9,  S_FIN1_HI  = 5'd10, S_FIN2_LO  = 5'd11,
                     S_FIN2_HI  = 5'd12, S_FIN2_MUX = 5'd13, S_FIN3_LO  = 5'd14,
                     S_FIN3_HI  = 5'd15;

    reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    reg [4:0]   state     = S_IDLE;
    reg [1:0]   cy        = 2'd0;
    reg [14:0]  r_limb    [0:8];
    reg [22:0]  r160_limb [0:8];
    reg [15:0]  h_limb    [0:8];
    reg [127:0] s_pad     = 128'd0;
    reg [130:0] h_acc     = 131'd0;
    reg [63:0]  h_red_hi  = 64'd0;
    reg [129:0] blk_pad_r = 130'd0;
    reg         blk_pend  = 1'b0;
    reg [64:0]  h_add_lo  = 65'd0;

    reg [65:0]  fin_a_r = 66'd0, fin_b_r = 66'd0;
    reg         fin_ci_r = 1'b0, fin_hi_c = 1'b0;
    reg [62:0]  fin_hi_62 = 63'd0;

    reg [16:0]            a_limb [0:8];
    (* use_dsp = "yes" *) reg [39:0] prod   [0:8][0:8];
    reg [39:0]            prod_q [0:8][0:8];
    reg [42:0] cs0 [0:8], cs1 [0:8], cs2 [0:8], cs3 [0:8];
    reg [41:0] d_p [0:8];
    reg [22:0] sum_k0;
    reg [18:0] sum_k1;
    reg [16:0] sum_k [2:8];

    assign busy = (state != S_IDLE) || blk_pend;
    assign blk_ready = ((state == S_IDLE) ||
                        ((state == S_PIPE) && (cy == 2'd3)) ||
                        (state == S_FOLD)) && !blk_pend;

    wire [127:0] r_clamped = key_le[127:0] & 128'h0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;

    function automatic [129:0] pad_block_le(input [127:0] data, input [4:0] nb);
        integer b;
        begin
            pad_block_le = 130'd0;
            for (b = 0; b < 16; b = b + 1) begin
                if (b[4:0] < nb)       pad_block_le[b*8 +: 8] = data[b*8 +: 8];
                else if (b[4:0] == nb) pad_block_le[b*8 +: 8] = 8'h01;
            end
            if (nb == 5'd16) pad_block_le[128] = 1'b1;
        end
    endfunction

    function automatic [85:0] csa3_43(input [42:0] x, input [42:0] y, input [42:0] z);
        reg [42:0] s, c;
        begin
            s = x ^ y ^ z;
            c = {((x[41:0] & y[41:0]) | (x[41:0] & z[41:0]) | (y[41:0] & z[41:0])), 1'b0};
            csa3_43 = {c, s};
        end
    endfunction

    wire [14:0] m_limb [0:8];
    genvar mj;
    generate
        for (mj = 0; mj < 8; mj = mj + 1) begin : gen_mlimb
            assign m_limb[mj] = blk_pad_r[mj*15 +: 15];
        end
    endgenerate
    assign m_limb[8] = {5'd0, blk_pad_r[129:120]};

    wire [22:0] b_mat [0:8][0:8];
    wire [42:0] w_cs0 [0:8], w_cs1 [0:8], w_cs2 [0:8], w_cs3 [0:8];
    wire [41:0] d_sum [0:8];
    genvar fg, fj;
    generate
        for (fg = 0; fg < 9; fg = fg + 1) begin : gen_col_mat
            for (fj = 0; fj < 9; fj = fj + 1) begin : gen_b_elem
                if (fj <= fg) begin : gen_b_lo
                    assign b_mat[fg][fj] = {8'd0, r_limb[fg - fj]};
                end else begin : gen_b_hi
                    assign b_mat[fg][fj] = r160_limb[9 + fg - fj];
                end
            end
            wire [85:0] a0 = csa3_43({3'd0, prod_q[fg][0]}, {3'd0, prod_q[fg][1]}, {3'd0, prod_q[fg][2]});
            wire [85:0] b0 = csa3_43({3'd0, prod_q[fg][3]}, {3'd0, prod_q[fg][4]}, {3'd0, prod_q[fg][5]});
            wire [85:0] c0 = csa3_43({3'd0, prod_q[fg][6]}, {3'd0, prod_q[fg][7]}, {3'd0, prod_q[fg][8]});
            wire [85:0] d0 = csa3_43(a0[42:0], a0[85:43], b0[42:0]);
            wire [85:0] e0 = csa3_43(b0[85:43], c0[42:0], c0[85:43]);
            assign w_cs0[fg] = d0[42:0];  assign w_cs1[fg] = d0[85:43];
            assign w_cs2[fg] = e0[42:0];  assign w_cs3[fg] = e0[85:43];
            wire [85:0] f0 = csa3_43(cs0[fg], cs1[fg], cs2[fg]);
            wire [85:0] g0 = csa3_43(f0[42:0], f0[85:43], cs3[fg]);
            /* verilator lint_off UNUSEDSIGNAL */
            wire [42:0] tot43 = g0[42:0] + g0[85:43];
            /* verilator lint_on UNUSEDSIGNAL */
            assign d_sum[fg] = tot43[41:0];
        end
    endgenerate

    wire [14:0] f_l [0:8], f_m [0:8];
    wire [11:0] f_u [0:8];
    genvar fk;
    generate
        for (fk = 0; fk < 9; fk = fk + 1) begin : gen_fl
            assign f_l[fk] = d_p[fk][14:0];
            assign f_m[fk] = d_p[fk][29:15];
            assign f_u[fk] = d_p[fk][41:30];
        end
    endgenerate

    wire [15:0] mu_sum    = {1'b0, f_m[8]} + {4'd0, f_u[7]};
    /* verilator lint_off UNUSEDSIGNAL */
    wire [18:0] mu_x5     = {3'd0, mu_sum} + {1'b0, mu_sum, 2'b00};
    /* verilator lint_on UNUSEDSIGNAL */
    wire [17:0] sum_k0_hi = mu_x5[17:0] + {8'd0, f_l[0][14:5]};
    wire [18:0] u8_x160   = {f_u[8], 7'd0} + {2'd0, f_u[8], 5'd0};
    wire [8:0]  c8_x160   = {sum_k[8][16:15], 7'd0} + {2'd0, sum_k[8][16:15], 5'd0};
    wire [15:0] h_next [0:8];
    assign h_next[0] = {1'b0, sum_k0[14:0]} + {7'd0, c8_x160};
    assign h_next[1] = {1'b0, sum_k1[14:0]} + {8'd0, sum_k0[22:15]};
    assign h_next[2] = {1'b0, sum_k[2][14:0]} + {12'd0, sum_k1[18:15]};
    genvar hj;
    generate
        for (hj = 3; hj < 9; hj = hj + 1) begin : gen_hnext
            assign h_next[hj] = {1'b0, sum_k[hj][14:0]} + {14'd0, sum_k[hj - 1][16:15]};
        end
    endgenerate

    wire [8:0] c8_fin_x5 = {1'b0, h_limb[8][15:10], 2'b00} + {3'd0, h_limb[8][15:10]};
    wire [129:0] c_lo = {
        h_limb[8][9:0],
        h_limb[7][14:0], h_limb[6][14:0], h_limb[5][14:0], h_limb[4][14:0],
        h_limb[3][14:0], h_limb[2][14:0], h_limb[1][14:0], h_limb[0][14:0]
    };
    wire [129:0] c_hi = {
        9'd0, h_limb[7][15], 14'd0, h_limb[6][15], 14'd0, h_limb[5][15],
        14'd0, h_limb[4][15], 14'd0, h_limb[3][15], 14'd0, h_limb[2][15],
        14'd0, h_limb[1][15], 14'd0, h_limb[0][15], 6'd0, c8_fin_x5
    };

    /* verilator lint_off UNUSEDSIGNAL */
    wire [66:0] fin_sum_c = {fin_a_r, 1'b1} + {fin_b_r, fin_ci_r};
    /* verilator lint_on UNUSEDSIGNAL */
    wire [65:0]  fin_sum  = fin_sum_c[66:1];
    wire [127:0] h_red_w  = fin_hi_c ? {fin_hi_62, h_add_lo} : h_acc[127:0];

    integer j, g;
    always @(posedge clk) begin
        if (rst_r) begin
            state <= S_IDLE; cy <= 2'd0; blk_pend <= 1'b0; tag_valid <= 1'b0;
        end else begin
            tag_valid <= 1'b0;
            if (init) begin
                state <= S_IDLE; cy <= 2'd0; blk_pend <= 1'b0;
                h_acc <= 131'd0; s_pad <= key_le[255:128];
                for (j = 0; j < 9; j = j + 1) h_limb[j] <= 16'd0;
                for (j = 0; j < 8; j = j + 1) begin
                    r_limb[j]    <= r_clamped[j*15 +: 15];
                    r160_limb[j] <= {1'b0, r_clamped[j*15 +: 15], 7'd0} +
                                    {3'd0, r_clamped[j*15 +: 15], 5'd0};
                end
                r_limb[8]    <= {7'd0, r_clamped[127:120]};
                r160_limb[8] <= {8'd0, r_clamped[127:120], 7'd0} +
                                {10'd0, r_clamped[127:120], 5'd0};
            end else begin
                case (state)
                    S_IDLE: begin
                        if (blk_valid && !blk_pend) begin
                            blk_pad_r <= pad_block_le(blk_le, blk_bytes); state <= S_ADD;
                        end else if (finish && !blk_pend) begin
                            fin_a_r <= {1'b0, c_lo[64:0]}; fin_b_r <= {1'b0, c_hi[64:0]};
                            fin_ci_r <= 1'b0; state <= S_COLL_LO;
                        end
                    end
                    S_ADD: begin
                        for (j = 0; j < 9; j = j + 1)
                            a_limb[j] <= {1'b0, h_limb[j]} + {2'b00, m_limb[j]};
                        cy <= 2'd0; state <= S_PIPE;
                    end
                    S_PIPE: begin
                        if ((cy == 2'd3) && blk_valid && !blk_pend) begin
                            blk_pad_r <= pad_block_le(blk_le, blk_bytes); blk_pend <= 1'b1;
                        end
                        for (g = 0; g < 9; g = g + 1) begin
                            for (j = 0; j < 9; j = j + 1) begin
                                prod[g][j]   <= {23'd0, a_limb[j]} * {17'd0, b_mat[g][j]};
                                prod_q[g][j] <= prod[g][j];
                            end
                            cs0[g] <= w_cs0[g]; cs1[g] <= w_cs1[g];
                            cs2[g] <= w_cs2[g]; cs3[g] <= w_cs3[g];
                        end
                        if (cy == 2'd3) begin
                            for (g = 0; g < 9; g = g + 1) d_p[g] <= d_sum[g];
                            state <= S_FOLD;
                        end else cy <= cy + 2'd1;
                    end
                    S_FOLD: begin
                        if (blk_valid && !blk_pend) begin
                            blk_pad_r <= pad_block_le(blk_le, blk_bytes); blk_pend <= 1'b1;
                        end
                        sum_k0 <= {sum_k0_hi, f_l[0][4:0]};
                        sum_k1 <= {4'd0, f_l[1]} + {4'd0, f_m[0]} + u8_x160;
                        for (j = 2; j < 9; j = j + 1)
                            sum_k[j] <= {2'd0, f_l[j]} + {2'd0, f_m[j - 1]} + {5'd0, f_u[j - 2]};
                        state <= S_CARRY;
                    end
                    S_CARRY: begin
                        for (j = 0; j < 9; j = j + 1) h_limb[j] <= h_next[j];
                        if (blk_pend) begin
                            blk_pend <= 1'b0;
                            for (j = 0; j < 9; j = j + 1)
                                a_limb[j] <= {1'b0, h_next[j]} + {2'b00, m_limb[j]};
                            cy <= 2'd0; state <= S_PIPE;
                        end else state <= S_IDLE;
                    end
                    S_COLL_LO: begin
                        h_acc[64:0] <= fin_sum[64:0]; fin_a_r <= {1'b0, c_lo[129:65]};
                        fin_b_r <= {1'b0, c_hi[129:65]}; fin_ci_r <= fin_sum[65]; state <= S_COLL_HI;
                    end
                    S_COLL_HI: begin
                        h_acc[130:65] <= fin_sum[65:0]; fin_a_r <= {1'b0, h_acc[64:0]};
                        fin_b_r <= fin_sum[65] ? 66'd5 : 66'd0; fin_ci_r <= 1'b0; state <= S_FIN0_LO;
                    end
                    S_FIN0_LO: begin
                        h_acc[64:0] <= fin_sum[64:0]; fin_a_r <= {1'b0, h_acc[129:65]};
                        fin_b_r <= 66'd0; fin_ci_r <= fin_sum[65]; state <= S_FIN0_HI;
                    end
                    S_FIN0_HI: begin
                        h_acc[130:65] <= fin_sum[65:0]; fin_a_r <= {1'b0, h_acc[64:0]};
                        fin_b_r <= fin_sum[65] ? 66'd5 : 66'd0; fin_ci_r <= 1'b0; state <= S_FIN1_LO;
                    end
                    S_FIN1_LO: begin
                        h_acc[64:0] <= fin_sum[64:0]; fin_a_r <= {1'b0, h_acc[129:65]};
                        fin_b_r <= 66'd0; fin_ci_r <= fin_sum[65]; state <= S_FIN1_HI;
                    end
                    S_FIN1_HI: begin
                        h_acc[130:65] <= fin_sum[65:0]; fin_a_r <= {1'b0, h_acc[64:0]};
                        fin_b_r <= 66'd5; fin_ci_r <= 1'b0; state <= S_FIN2_LO;
                    end
                    S_FIN2_LO: begin
                        h_add_lo <= fin_sum[64:0]; fin_a_r <= h_acc[130:65];
                        fin_b_r <= 66'd0; fin_ci_r <= fin_sum[65]; state <= S_FIN2_HI;
                    end
                    S_FIN2_HI: begin
                        fin_hi_c <= fin_sum[65]; fin_hi_62 <= fin_sum[62:0]; state <= S_FIN2_MUX;
                    end
                    S_FIN2_MUX: begin
                        h_red_hi <= h_red_w[127:64]; fin_a_r <= {2'b00, h_red_w[63:0]};
                        fin_b_r <= {2'b00, s_pad[63:0]}; fin_ci_r <= 1'b0; state <= S_FIN3_LO;
                    end
                    S_FIN3_LO: begin
                        tag_le[63:0] <= fin_sum[63:0]; fin_a_r <= {2'b00, h_red_hi};
                        fin_b_r <= {2'b00, s_pad[127:64]}; fin_ci_r <= fin_sum[64]; state <= S_FIN3_HI;
                    end
                    S_FIN3_HI: begin
                        tag_le[127:64] <= fin_sum[63:0]; tag_valid <= 1'b1; state <= S_IDLE;
                    end
                    default: state <= S_IDLE;
                endcase
            end
        end
    end
endmodule

`default_nettype wire
