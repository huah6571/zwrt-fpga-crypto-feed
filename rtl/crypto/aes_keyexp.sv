// SPDX-License-Identifier: MIT
// FIPS 197 AES-128/256 key expansion (8-word shift register + 2-cycle pipeline,
// 4 shared S-boxes). Includes registered 1-cycle cache check (4x64b compare)
// for >200 MHz closure in openXC7 on Artix-7 XC7A100T.
`timescale 1ns/1ps
`default_nettype none

module aes_keyexp (
    input  wire            clk,
    input  wire            rst,
    input  wire            start,
    input  wire            is256,
    input  wire [255:0]    key_in,
    output wire            ready,
    output reg             done      = 1'b0,
    output reg             out_is256 = 1'b0,
    output wire [1919:0]   rk_flat
);
    localparam [1:0] K_IDLE  = 2'd0,
                     K_CHECK = 2'd1,
                     K_EXP   = 2'd2;

    reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    reg [1:0]   kstate = K_IDLE;
    reg [31:0]  w  [0:59];
    reg [31:0]  sr [0:7]; // sr[0]=w[idx-1], sr[3]=w[idx-4], sr[7]=w[idx-8]

    reg         cache_valid = 1'b0;
    reg         cache_is256 = 1'b0;
    reg [255:0] cache_key   = 256'd0;

    // Registered request & 4x64-bit cache compare bits
    reg         req_is256 = 1'b0;
    reg [255:0] req_key   = 256'd0;
    reg [3:0]   eq4       = 4'd0;

    reg         phase     = 1'b0; // 0=SubBytes/Rcon stage, 1=XOR/write/shift stage
    reg [5:0]   idx       = 6'd0;
    reg [5:0]   max_idx   = 6'd44;
    reg         cur_is256 = 1'b0;

    // Pipeline registers between phase 0 and phase 1
    reg [31:0]  sb_out_r  = 32'd0;
    reg [31:0]  prev_w_r  = 32'd0;
    reg [31:0]  prev_nk_r = 32'd0;
    reg         do_rot_r  = 1'b0;
    reg         do_sub_r  = 1'b0;
    reg [7:0]   rcon_r    = 8'd0;

    wire [31:0] prev_w  = sr[0];
    wire [31:0] prev_nk = cur_is256 ? sr[7] : sr[3];
    wire        do_rot  = cur_is256 ? (idx[2:0] == 3'd0) : (idx[1:0] == 2'd0);
    wire        do_sub  = cur_is256 ? (idx[2:0] == 3'd4) : 1'b0;
    wire [31:0] sb_in   = do_rot ? {prev_w[23:0], prev_w[31:24]} : prev_w;
    wire [31:0] sb_out;

    aes_sbox u_sb3 (.a(sb_in[31:24]), .y(sb_out[31:24]));
    aes_sbox u_sb2 (.a(sb_in[23:16]), .y(sb_out[23:16]));
    aes_sbox u_sb1 (.a(sb_in[15:8]),  .y(sb_out[15:8]));
    aes_sbox u_sb0 (.a(sb_in[7:0]),   .y(sb_out[7:0]));

    reg [7:0] rcon;
    wire [3:0] rcon_idx = cur_is256 ? {1'b0, idx[5:3]} : idx[5:2];
    always @(*) begin
        case (rcon_idx)
            4'd1:  rcon = 8'h01;
            4'd2:  rcon = 8'h02;
            4'd3:  rcon = 8'h04;
            4'd4:  rcon = 8'h08;
            4'd5:  rcon = 8'h10;
            4'd6:  rcon = 8'h20;
            4'd7:  rcon = 8'h40;
            4'd8:  rcon = 8'h80;
            4'd9:  rcon = 8'h1b;
            4'd10: rcon = 8'h36;
            default: rcon = 8'h00;
        endcase
    end

    wire [31:0] temp_w_r = do_rot_r ? (sb_out_r ^ {rcon_r, 24'd0}) :
                           do_sub_r ? sb_out_r : prev_w_r;
    wire [31:0] next_w   = prev_nk_r ^ temp_w_r;

    wire [255:0] key_masked = is256 ? key_in : {key_in[255:128], 128'd0};

    assign ready = (kstate == K_IDLE);

    genvar g;
    generate
        for (g = 0; g < 15; g = g + 1) begin : gen_rk
            assign rk_flat[g*128 +: 128] = {w[g*4], w[g*4+1], w[g*4+2], w[g*4+3]};
        end
    endgenerate

    integer k;
    always @(posedge clk) begin
        if (rst_r) begin
            kstate      <= K_IDLE;
            phase       <= 1'b0;
            done        <= 1'b0;
            idx         <= 6'd0;
            max_idx     <= 6'd44;
            cur_is256   <= 1'b0;
            out_is256   <= 1'b0;
            cache_valid <= 1'b0;
            cache_is256 <= 1'b0;
            req_is256   <= 1'b0;
            eq4         <= 4'd0;
            do_rot_r    <= 1'b0;
            do_sub_r    <= 1'b0;
        end else begin
            done <= 1'b0;
            case (kstate)
                K_IDLE: begin
                    if (start) begin
                        req_is256 <= is256;
                        req_key   <= key_masked;
                        eq4[0]    <= (cache_key[63:0]    == key_masked[63:0]);
                        eq4[1]    <= (cache_key[127:64]  == key_masked[127:64]);
                        eq4[2]    <= (cache_key[191:128] == key_masked[191:128]);
                        eq4[3]    <= (cache_key[255:192] == key_masked[255:192]);
                        kstate    <= K_CHECK;
                    end
                end

                K_CHECK: begin
                    if (cache_valid && (cache_is256 == req_is256) && (&eq4)) begin
                        done      <= 1'b1;
                        out_is256 <= req_is256;
                        kstate    <= K_IDLE;
                    end else begin
                        cur_is256   <= req_is256;
                        out_is256   <= req_is256;
                        cache_valid <= 1'b0;
                        cache_is256 <= req_is256;
                        cache_key   <= req_key;
                        phase       <= 1'b0;
                        w[0] <= req_key[255:224];
                        w[1] <= req_key[223:192];
                        w[2] <= req_key[191:160];
                        w[3] <= req_key[159:128];
                        if (req_is256) begin
                            w[4]    <= req_key[127:96];
                            w[5]    <= req_key[95:64];
                            w[6]    <= req_key[63:32];
                            w[7]    <= req_key[31:0];
                            sr[0]   <= req_key[31:0];
                            sr[1]   <= req_key[63:32];
                            sr[2]   <= req_key[95:64];
                            sr[3]   <= req_key[127:96];
                            sr[4]   <= req_key[159:128];
                            sr[5]   <= req_key[191:160];
                            sr[6]   <= req_key[223:192];
                            sr[7]   <= req_key[255:224];
                            idx     <= 6'd8;
                            max_idx <= 6'd60;
                        end else begin
                            sr[0]   <= req_key[159:128];
                            sr[1]   <= req_key[191:160];
                            sr[2]   <= req_key[223:192];
                            sr[3]   <= req_key[255:224];
                            sr[4]   <= 32'd0;
                            sr[5]   <= 32'd0;
                            sr[6]   <= 32'd0;
                            sr[7]   <= 32'd0;
                            idx     <= 6'd4;
                            max_idx <= 6'd44;
                        end
                        kstate <= K_EXP;
                    end
                end

                K_EXP: begin
                    if (!phase) begin
                        sb_out_r  <= sb_out;
                        prev_w_r  <= prev_w;
                        prev_nk_r <= prev_nk;
                        do_rot_r  <= do_rot;
                        do_sub_r  <= do_sub;
                        rcon_r    <= rcon;
                        phase     <= 1'b1;
                    end else begin
                        w[idx] <= next_w;
                        sr[0]  <= next_w;
                        for (k = 1; k < 8; k = k + 1)
                            sr[k] <= sr[k - 1];
                        phase <= 1'b0;
                        if ((idx + 6'd1) == max_idx) begin
                            done        <= 1'b1;
                            cache_valid <= 1'b1;
                            kstate      <= K_IDLE;
                        end else begin
                            idx <= idx + 6'd1;
                        end
                    end
                end

                default: kstate <= K_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
