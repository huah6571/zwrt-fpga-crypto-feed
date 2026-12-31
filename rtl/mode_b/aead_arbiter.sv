// SPDX-License-Identifier: MIT
// Registered non-preemptive 2-client arbiter for shared aead_engine on crypto_clk:
//   Client 0 (priority): m2_crypto_cdc (0x88B6 1-block KAT mailbox)
//   Client 1:            mode_b_engine (0x88B5 batched AEAD)
// Registers command, input-stream, and done slices (reset-free data regs) to
// sever u_arb control fanout from aead_engine's internal .CE pins.
`timescale 1ns/1ps
`default_nettype none

module aead_arbiter (
    input  wire         clk,
    input  wire         rst,
    // Client 0: KAT mailbox
    input  wire         c0_cmd_valid,
    output wire         c0_cmd_ready,
    input  wire [8:0]   c0_cmd_key_id,
    input  wire         c0_cmd_decrypt,
    input  wire [95:0]  c0_cmd_nonce,
    input  wire [15:0]  c0_cmd_aad_len,
    input  wire [15:0]  c0_cmd_data_len,
    input  wire [127:0] c0_cmd_exp_tag,
    input  wire         c0_in_valid,
    output wire         c0_in_ready,
    input  wire [127:0] c0_in_data,
    input  wire [4:0]   c0_in_bytes,
    input  wire         c0_in_is_aad,
    input  wire         c0_in_last,
    output wire         c0_out_valid,
    input  wire         c0_out_ready,
    output wire [127:0] c0_out_data,
    output reg          c0_done_valid   = 1'b0,
    output reg  [127:0] c0_done_tag     = 128'd0,
    output reg          c0_done_auth_ok = 1'b0,
    // Client 1: Mode B engine
    input  wire         c1_cmd_valid,
    output wire         c1_cmd_ready,
    input  wire [8:0]   c1_cmd_key_id,
    input  wire         c1_cmd_decrypt,
    input  wire [95:0]  c1_cmd_nonce,
    input  wire [15:0]  c1_cmd_aad_len,
    input  wire [15:0]  c1_cmd_data_len,
    input  wire [127:0] c1_cmd_exp_tag,
    input  wire         c1_in_valid,
    output wire         c1_in_ready,
    input  wire [127:0] c1_in_data,
    input  wire [4:0]   c1_in_bytes,
    input  wire         c1_in_is_aad,
    input  wire         c1_in_last,
    output wire         c1_out_valid,
    input  wire         c1_out_ready,
    output wire [127:0] c1_out_data,
    output wire [4:0]   c1_out_bytes,
    output wire         c1_out_last,
    output reg          c1_done_valid   = 1'b0,
    output reg  [127:0] c1_done_tag     = 128'd0,
    output reg          c1_done_auth_ok = 1'b0,
    // Shared aead_engine port
    output reg          e_cmd_valid    = 1'b0,
    input  wire         e_cmd_ready,
    output reg  [8:0]   e_cmd_key_id   = 9'd0,
    output reg          e_cmd_decrypt  = 1'b0,
    output reg  [95:0]  e_cmd_nonce    = 96'd0,
    output reg  [15:0]  e_cmd_aad_len  = 16'd0,
    output reg  [15:0]  e_cmd_data_len = 16'd0,
    output reg  [127:0] e_cmd_exp_tag  = 128'd0,
    output reg          e_in_valid     = 1'b0,
    input  wire         e_in_ready,
    output reg  [127:0] e_in_data      = 128'd0,
    output reg  [4:0]   e_in_bytes     = 5'd0,
    output reg          e_in_is_aad    = 1'b0,
    output reg          e_in_last      = 1'b0,
    input  wire         e_out_valid,
    output wire         e_out_ready,
    input  wire [127:0] e_out_data,
    input  wire [4:0]   e_out_bytes,
    input  wire         e_out_last,
    input  wire         e_done_valid,
    input  wire [127:0] e_done_tag,
    input  wire         e_done_auth_ok
);
    localparam [1:0] ARB_IDLE  = 2'd0,
                     ARB_ISSUE = 2'd1,
                     ARB_RUN   = 2'd2,
                     ARB_DONE  = 2'd3;

    reg [2:0] rst_p = 3'b111;
    always @(posedge clk) rst_p <= {rst_p[1:0], rst};
    wire rst_r = rst_p[2];

    reg [1:0] arb_st = ARB_IDLE;
    reg       owner  = 1'b0; // 0 = c0 (KAT), 1 = c1 (Mode B)

    assign c0_cmd_ready = (arb_st == ARB_IDLE);
    assign c1_cmd_ready = (arb_st == ARB_IDLE) && !c0_cmd_valid;

    wire in_can_load = (arb_st == ARB_RUN) && (!e_in_valid || e_in_ready) && !e_done_valid;
    assign c0_in_ready = in_can_load && !owner;
    assign c1_in_ready = in_can_load &&  owner;

    assign e_out_ready  = (arb_st == ARB_RUN) ? (owner ? c1_out_ready : c0_out_ready) : 1'b1;
    assign c0_out_valid = (arb_st == ARB_RUN) && !owner && e_out_valid;
    assign c1_out_valid = (arb_st == ARB_RUN) &&  owner && e_out_valid;
    assign c0_out_data  = e_out_data;
    assign c1_out_data  = e_out_data;
    assign c1_out_bytes = e_out_bytes;
    assign c1_out_last  = e_out_last;

    // Reset-free data holding registers (cmd, in, done payloads)
    always @(posedge clk) begin
        if ((arb_st == ARB_IDLE) && (c0_cmd_valid || c1_cmd_valid)) begin
            e_cmd_key_id   <= c0_cmd_valid ? c0_cmd_key_id   : c1_cmd_key_id;
            e_cmd_decrypt  <= c0_cmd_valid ? c0_cmd_decrypt  : c1_cmd_decrypt;
            e_cmd_nonce    <= c0_cmd_valid ? c0_cmd_nonce    : c1_cmd_nonce;
            e_cmd_aad_len  <= c0_cmd_valid ? c0_cmd_aad_len  : c1_cmd_aad_len;
            e_cmd_data_len <= c0_cmd_valid ? c0_cmd_data_len : c1_cmd_data_len;
            e_cmd_exp_tag  <= c0_cmd_valid ? c0_cmd_exp_tag  : c1_cmd_exp_tag;
        end
        if (in_can_load && (owner ? c1_in_valid : c0_in_valid)) begin
            e_in_data   <= owner ? c1_in_data   : c0_in_data;
            e_in_bytes  <= owner ? c1_in_bytes  : c0_in_bytes;
            e_in_is_aad <= owner ? c1_in_is_aad : c0_in_is_aad;
            e_in_last   <= owner ? c1_in_last   : c0_in_last;
        end
        if ((arb_st == ARB_RUN) && e_done_valid) begin
            c0_done_tag     <= e_done_tag;
            c1_done_tag     <= e_done_tag;
            c0_done_auth_ok <= e_done_auth_ok;
            c1_done_auth_ok <= e_done_auth_ok;
        end
    end

    always @(posedge clk) begin
        if (rst_r) begin
            arb_st        <= ARB_IDLE;
            owner         <= 1'b0;
            e_cmd_valid   <= 1'b0;
            e_in_valid    <= 1'b0;
            c0_done_valid <= 1'b0;
            c1_done_valid <= 1'b0;
        end else begin
            c0_done_valid <= 1'b0;
            c1_done_valid <= 1'b0;

            case (arb_st)
                ARB_IDLE: begin
                    e_cmd_valid <= 1'b0;
                    e_in_valid  <= 1'b0;
                    if (c0_cmd_valid || c1_cmd_valid) begin
                        owner       <= !c0_cmd_valid;
                        e_cmd_valid <= 1'b1;
                        arb_st      <= ARB_ISSUE;
                    end
                end
                ARB_ISSUE: begin
                    if (e_cmd_ready) begin
                        e_cmd_valid <= 1'b0;
                        arb_st      <= ARB_RUN;
                    end
                end
                ARB_RUN: begin
                    if (e_done_valid) begin
                        e_in_valid    <= 1'b0;
                        c0_done_valid <= !owner;
                        c1_done_valid <=  owner;
                        arb_st        <= ARB_DONE;
                    end else if (in_can_load) begin
                        e_in_valid <= owner ? c1_in_valid : c0_in_valid;
                    end
                end
                ARB_DONE: begin
                    arb_st <= ARB_IDLE;
                end
                default: arb_st <= ARB_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
