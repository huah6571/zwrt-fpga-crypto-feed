// SPDX-License-Identifier: MIT
// Unified 128-bit streaming AEAD engine dispatching by 512-slot key_table entry:
//   alg 2'd0 -> AES-128-GCM
//   alg 2'd1 -> AES-256-GCM
//   alg 2'd2 -> ChaCha20-Poly1305
// Invalid slots or unsupported algorithms fail cleanly with done_auth_ok=0.
`timescale 1ns/1ps
`default_nettype none

module aead_engine (
    input  wire         clk,
    input  wire         rst,
    // Key table read port
    output wire         kt_rd_en,
    output wire [8:0]   kt_rd_addr,
    input  wire         kt_rd_valid,
    input  wire         kt_rd_dir,
    input  wire [1:0]   kt_rd_alg,
    input  wire [255:0] kt_rd_key,
    // Command
    input  wire         cmd_valid,
    output wire         cmd_ready,
    input  wire [8:0]   cmd_key_id,
    input  wire         cmd_decrypt,
    input  wire [95:0]  cmd_nonce,
    input  wire [15:0]  cmd_aad_len,
    input  wire [15:0]  cmd_data_len,
    input  wire [127:0] cmd_exp_tag,
    // Stream in
    input  wire         in_valid,
    output wire         in_ready,
    input  wire [127:0] in_data,
    input  wire [4:0]   in_bytes,
    input  wire         in_is_aad,
    input  wire         in_last,
    // Stream out
    output wire         out_valid,
    input  wire         out_ready,
    output wire [127:0] out_data,
    output wire [4:0]   out_bytes,
    output wire         out_last,
    // Completion
    output reg          done_valid   = 1'b0,
    output reg  [127:0] done_tag     = 128'd0,
    output reg          done_auth_ok = 1'b0,
    // Stats pulses
    output wire         aes_block_pulse,
    output wire         chacha_block_pulse,
    output wire         auth_fail_pulse
);
    localparam [2:0] ST_IDLE   = 3'd0,
                     ST_LOOKUP = 3'd1,
                     ST_ISSUE  = 3'd2,
                     ST_RUN_A  = 3'd3,
                     ST_RUN_C  = 3'd4,
                     ST_BAD    = 3'd5;

    reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    reg [2:0]   state      = ST_IDLE;
    reg         r_decrypt  = 1'b0;
    reg [95:0]  r_nonce    = 96'd0;
    reg [15:0]  r_aad_len  = 16'd0;
    reg [15:0]  r_data_len = 16'd0;
    reg [127:0] r_exp_tag  = 128'd0;
    reg         r_is_cc    = 1'b0;
    reg         r_is256    = 1'b0;
    reg [255:0] r_key      = 256'd0;

    wire unused_dir = kt_rd_dir;

    wire         a_cmd_ready, a_in_ready, a_out_valid, a_out_last, a_done_valid, a_done_ok;
    wire [127:0] a_out_data, a_done_tag;
    wire [4:0]   a_out_bytes;

    wire         c_cmd_ready, c_in_ready, c_out_valid, c_out_last, c_done_valid, c_done_ok;
    wire [127:0] c_out_data, c_done_tag;
    wire [4:0]   c_out_bytes;

    wire a_cmd_valid = (state == ST_ISSUE) && !r_is_cc;
    wire c_cmd_valid = (state == ST_ISSUE) &&  r_is_cc;

    aes_gcm_core u_gcm (
        .clk(clk), .rst(rst),
        .cmd_valid(a_cmd_valid), .cmd_ready(a_cmd_ready),
        .cmd_decrypt(r_decrypt), .cmd_is256(r_is256),
        .cmd_key(r_key), .cmd_nonce(r_nonce),
        .cmd_aad_len(r_aad_len), .cmd_data_len(r_data_len),
        .cmd_exp_tag(r_exp_tag),
        .in_valid(in_valid && (state == ST_RUN_A)), .in_ready(a_in_ready),
        .in_data(in_data), .in_bytes(in_bytes),
        .in_is_aad(in_is_aad), .in_last(in_last),
        .out_valid(a_out_valid), .out_ready(out_ready),
        .out_data(a_out_data), .out_bytes(a_out_bytes), .out_last(a_out_last),
        .done_valid(a_done_valid), .done_tag(a_done_tag), .done_auth_ok(a_done_ok),
        .aes_block_pulse(aes_block_pulse)
    );

    chacha20_poly1305_core u_cc (
        .clk(clk), .rst(rst),
        .cmd_valid(c_cmd_valid), .cmd_ready(c_cmd_ready),
        .cmd_decrypt(r_decrypt),
        .cmd_key(r_key), .cmd_nonce(r_nonce),
        .cmd_aad_len(r_aad_len), .cmd_data_len(r_data_len),
        .cmd_exp_tag(r_exp_tag),
        .in_valid(in_valid && (state == ST_RUN_C)), .in_ready(c_in_ready),
        .in_data(in_data), .in_bytes(in_bytes),
        .in_is_aad(in_is_aad), .in_last(in_last),
        .out_valid(c_out_valid), .out_ready(out_ready),
        .out_data(c_out_data), .out_bytes(c_out_bytes), .out_last(c_out_last),
        .done_valid(c_done_valid), .done_tag(c_done_tag), .done_auth_ok(c_done_ok),
        .chacha_block_pulse(chacha_block_pulse)
    );

    assign kt_rd_en   = (state == ST_IDLE) && cmd_valid;
    assign kt_rd_addr = cmd_key_id;
    assign cmd_ready = (state == ST_IDLE);
    assign in_ready  = (state == ST_RUN_A) ? a_in_ready :
                       (state == ST_RUN_C) ? c_in_ready : 1'b0;

    assign out_valid = (state == ST_RUN_A) ? a_out_valid :
                       (state == ST_RUN_C) ? c_out_valid : 1'b0;
    assign out_data  = (state == ST_RUN_A) ? a_out_data  : c_out_data;
    assign out_bytes = (state == ST_RUN_A) ? a_out_bytes : c_out_bytes;
    assign out_last  = (state == ST_RUN_A) ? a_out_last  : c_out_last;

    assign auth_fail_pulse = done_valid && !done_auth_ok;

    always @(posedge clk) begin
        if (rst_r) begin
            state        <= ST_IDLE;
            done_valid   <= 1'b0;
            done_auth_ok <= 1'b0;
        end else begin
            done_valid <= 1'b0;
            case (state)
                ST_IDLE: begin
                    if (cmd_valid) begin
                        r_decrypt  <= cmd_decrypt;
                        r_nonce    <= cmd_nonce;
                        r_aad_len  <= cmd_aad_len;
                        r_data_len <= cmd_data_len;
                        r_exp_tag  <= cmd_exp_tag;
                        state      <= ST_LOOKUP;
                    end
                end
                ST_LOOKUP: begin
                    if (!kt_rd_valid || kt_rd_alg == 2'd3) begin
                        state <= ST_BAD;
                    end else begin
                        r_is_cc <= (kt_rd_alg == 2'd2);
                        r_is256 <= (kt_rd_alg == 2'd1);
                        r_key   <= kt_rd_key;
                        state   <= ST_ISSUE;
                    end
                end
                ST_ISSUE: begin
                    if (!r_is_cc && a_cmd_ready)
                        state <= ST_RUN_A;
                    else if (r_is_cc && c_cmd_ready)
                        state <= ST_RUN_C;
                end
                ST_RUN_A: begin
                    if (a_done_valid) begin
                        done_valid   <= 1'b1;
                        done_tag     <= a_done_tag;
                        done_auth_ok <= a_done_ok;
                        state        <= ST_IDLE;
                    end
                end
                ST_RUN_C: begin
                    if (c_done_valid) begin
                        done_valid   <= 1'b1;
                        done_tag     <= c_done_tag;
                        done_auth_ok <= c_done_ok;
                        state        <= ST_IDLE;
                    end
                end
                ST_BAD: begin
                    done_valid   <= 1'b1;
                    done_tag     <= 128'd0;
                    done_auth_ok <= 1'b0;
                    state        <= ST_IDLE;
                end
                default: state <= ST_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
