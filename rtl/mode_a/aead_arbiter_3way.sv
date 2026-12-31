// SPDX-License-Identifier: MIT
// Registered non-preemptive 3-client arbiter for shared aead_engine on crypto_clk:
//   Client 0 (highest): m2_crypto_cdc (0x88B6 1-block diagnostic KAT mailbox)
//   Client 1 (Mode B):  mode_b_engine (0x88B5 CPU batched AEAD offload)
//   Client 2 (Mode A):  mode_a_engine (0x8100 4-VLAN NPU WireGuard / SS-2022 tunnel)
// Supports fair Round-Robin (qos_ma_prio=0) or Mode-A Strict Priority (qos_ma_prio=1).
`timescale 1ns/1ps
`default_nettype none

module aead_arbiter_3way (
    input  wire         clk,
    input  wire         rst,
    input  wire         qos_ma_prio,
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
    // Client 2: Mode A engine
    input  wire         c2_cmd_valid,
    output wire         c2_cmd_ready,
    input  wire [8:0]   c2_cmd_key_id,
    input  wire         c2_cmd_decrypt,
    input  wire [95:0]  c2_cmd_nonce,
    input  wire [15:0]  c2_cmd_aad_len,
    input  wire [15:0]  c2_cmd_data_len,
    input  wire [127:0] c2_cmd_exp_tag,
    input  wire         c2_in_valid,
    output wire         c2_in_ready,
    input  wire [127:0] c2_in_data,
    input  wire [4:0]   c2_in_bytes,
    input  wire         c2_in_is_aad,
    input  wire         c2_in_last,
    output wire         c2_out_valid,
    input  wire         c2_out_ready,
    output wire [127:0] c2_out_data,
    output wire [4:0]   c2_out_bytes,
    output wire         c2_out_last,
    output reg          c2_done_valid   = 1'b0,
    output reg  [127:0] c2_done_tag     = 128'd0,
    output reg          c2_done_auth_ok = 1'b0,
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

    (* keep = "true" *) reg [2:0] rst_p = 3'b111;
    always @(posedge clk) rst_p <= {rst_p[1:0], rst};
    wire rst_r = rst_p[2];

    reg [1:0] arb_st  = ARB_IDLE;
    reg [1:0] owner   = 2'd0; // 0=c0(KAT), 1=c1(Mode B), 2=c2(Mode A)
    reg       rr_ma   = 1'b1; // 1 = prefer Mode A next when both c1 & c2 valid

    wire prefer_c2 = qos_ma_prio || rr_ma;
    wire grant_c0  = c0_cmd_valid;
    wire grant_c2  = !c0_cmd_valid && c2_cmd_valid && (!c1_cmd_valid || prefer_c2);
    wire grant_c1  = !c0_cmd_valid && c1_cmd_valid && (!c2_cmd_valid || !prefer_c2);
    assign c0_cmd_ready = (arb_st == ARB_IDLE);
    assign c1_cmd_ready = (arb_st == ARB_IDLE) && grant_c1;
    assign c2_cmd_ready = (arb_st == ARB_IDLE) && grant_c2;

    reg         isk_valid = 1'b0, isk_is_aad = 1'b0, isk_last = 1'b0;
    reg [127:0] isk_data  = 128'd0;
    reg [4:0]   isk_bytes = 5'd0;
    reg         o_valid   = 1'b0, sk_valid  = 1'b0, done_pend = 1'b0;
    reg [127:0] o_data    = 128'd0, sk_data = 128'd0;
    reg [4:0]   o_bytes   = 5'd0,   sk_bytes = 5'd0;
    reg         o_last    = 1'b0,   sk_last  = 1'b0;

    wire in_can_load = (arb_st == ARB_RUN) && !isk_valid && !e_done_valid && !done_pend;
    assign c0_in_ready = in_can_load && (owner == 2'd0);
    assign c1_in_ready = in_can_load && (owner == 2'd1);
    assign c2_in_ready = in_can_load && (owner == 2'd2);

    wire         sel_in_valid  = (owner == 2'd0) ? c0_in_valid  : ((owner == 2'd1) ? c1_in_valid  : c2_in_valid);
    wire [127:0] sel_in_data   = (owner == 2'd0) ? c0_in_data   : ((owner == 2'd1) ? c1_in_data   : c2_in_data);
    wire [4:0]   sel_in_bytes  = (owner == 2'd0) ? c0_in_bytes  : ((owner == 2'd1) ? c1_in_bytes  : c2_in_bytes);
    wire         sel_in_is_aad = (owner == 2'd0) ? c0_in_is_aad : ((owner == 2'd1) ? c1_in_is_aad : c2_in_is_aad);
    wire         sel_in_last   = (owner == 2'd0) ? c0_in_last   : ((owner == 2'd1) ? c1_in_last   : c2_in_last);
    wire         push_in       = in_can_load && sel_in_valid;
    wire         pop_in        = e_in_valid && e_in_ready;
    wire         sel_out_ready = (owner == 2'd0) ? c0_out_ready :
                                 (owner == 2'd1) ? c1_out_ready : c2_out_ready;

    assign e_out_ready  = (arb_st == ARB_RUN) && !sk_valid;
    wire   push_out     = e_out_valid && e_out_ready;
    wire   pop_out      = o_valid && sel_out_ready;
    wire   out_empty_nx = !push_out && !sk_valid && (!o_valid || pop_out);

    assign c0_out_valid = (owner == 2'd0) && o_valid;
    assign c1_out_valid = (owner == 2'd1) && o_valid;
    assign c2_out_valid = (owner == 2'd2) && o_valid;
    assign c0_out_data  = o_data;
    assign c1_out_data  = o_data;
    assign c2_out_data  = o_data;
    assign c1_out_bytes = o_bytes;
    assign c1_out_last  = o_last;
    assign c2_out_bytes = o_bytes;
    assign c2_out_last  = o_last;

    // Reset-free data holding registers (cmd, in, done payloads)
    always @(posedge clk) begin
        if ((arb_st == ARB_IDLE) && (grant_c0 || grant_c1 || grant_c2)) begin
            e_cmd_key_id   <= grant_c0 ? c0_cmd_key_id   : (grant_c1 ? c1_cmd_key_id   : c2_cmd_key_id);
            e_cmd_decrypt  <= grant_c0 ? c0_cmd_decrypt  : (grant_c1 ? c1_cmd_decrypt  : c2_cmd_decrypt);
            e_cmd_nonce    <= grant_c0 ? c0_cmd_nonce    : (grant_c1 ? c1_cmd_nonce    : c2_cmd_nonce);
            e_cmd_aad_len  <= grant_c0 ? c0_cmd_aad_len  : (grant_c1 ? c1_cmd_aad_len  : c2_cmd_aad_len);
            e_cmd_data_len <= grant_c0 ? c0_cmd_data_len : (grant_c1 ? c1_cmd_data_len : c2_cmd_data_len);
            e_cmd_exp_tag  <= grant_c0 ? c0_cmd_exp_tag  : (grant_c1 ? c1_cmd_exp_tag  : c2_cmd_exp_tag);
        end
        if (isk_valid && pop_in) begin
            e_in_data   <= isk_data;
            e_in_bytes  <= isk_bytes;
            e_in_is_aad <= isk_is_aad;
            e_in_last   <= isk_last;
        end else if (push_in && (!e_in_valid || pop_in)) begin
            e_in_data   <= sel_in_data;
            e_in_bytes  <= sel_in_bytes;
            e_in_is_aad <= sel_in_is_aad;
            e_in_last   <= sel_in_last;
        end
        if (push_in && e_in_valid && !pop_in) begin
            isk_data   <= sel_in_data;
            isk_bytes  <= sel_in_bytes;
            isk_is_aad <= sel_in_is_aad;
            isk_last   <= sel_in_last;
        end
        if ((arb_st == ARB_RUN) && e_done_valid) begin
            c0_done_tag     <= e_done_tag;
            c1_done_tag     <= e_done_tag;
            c2_done_tag     <= e_done_tag;
            c0_done_auth_ok <= e_done_auth_ok;
            c1_done_auth_ok <= e_done_auth_ok;
            c2_done_auth_ok <= e_done_auth_ok;
        end
        if (sk_valid && pop_out) begin
            o_data  <= sk_data;
            o_bytes <= sk_bytes;
            o_last  <= sk_last;
        end else if (push_out && (!o_valid || pop_out)) begin
            o_data  <= e_out_data;
            o_bytes <= e_out_bytes;
            o_last  <= e_out_last;
        end
        if (push_out && o_valid && !pop_out) begin
            sk_data  <= e_out_data;
            sk_bytes <= e_out_bytes;
            sk_last  <= e_out_last;
        end
    end

    always @(posedge clk) begin
        if (rst_r) begin
            arb_st <= ARB_IDLE; owner <= 2'd0; rr_ma <= 1'b1;
            e_cmd_valid <= 1'b0; e_in_valid <= 1'b0; isk_valid <= 1'b0;
            o_valid <= 1'b0; sk_valid <= 1'b0; done_pend <= 1'b0;
            c0_done_valid <= 1'b0; c1_done_valid <= 1'b0; c2_done_valid <= 1'b0;
        end else begin
            c0_done_valid <= 1'b0; c1_done_valid <= 1'b0; c2_done_valid <= 1'b0;
            case (arb_st)
                ARB_IDLE: begin
                    e_cmd_valid <= 1'b0; e_in_valid <= 1'b0; isk_valid <= 1'b0;
                    o_valid <= 1'b0; sk_valid <= 1'b0; done_pend <= 1'b0;
                    if (grant_c0 || grant_c1 || grant_c2) begin
                        owner       <= grant_c0 ? 2'd0 : (grant_c1 ? 2'd1 : 2'd2);
                        if (grant_c1) rr_ma <= 1'b1;
                        if (grant_c2) rr_ma <= 1'b0;
                        e_cmd_valid <= 1'b1;
                        arb_st      <= ARB_ISSUE;
                    end
                end
                ARB_ISSUE: if (e_cmd_ready) begin
                    e_cmd_valid <= 1'b0; arb_st <= ARB_RUN;
                end
                ARB_RUN: begin
                    if (sk_valid && pop_out)
                        sk_valid <= 1'b0;
                    else if (!sk_valid) begin
                        if (!o_valid && push_out)                 o_valid  <= 1'b1;
                        else if (o_valid && pop_out && !push_out) o_valid  <= 1'b0;
                        else if (o_valid && !pop_out && push_out) sk_valid <= 1'b1;
                    end
                    if (e_done_valid || done_pend) begin
                        e_in_valid <= 1'b0;
                        isk_valid  <= 1'b0;
                    end else if (isk_valid && pop_in) begin
                        isk_valid <= 1'b0;
                    end else if (!isk_valid) begin
                        if (!e_in_valid && push_in)                   e_in_valid <= 1'b1;
                        else if (e_in_valid && pop_in && !push_in)    e_in_valid <= 1'b0;
                        else if (e_in_valid && !pop_in && push_in)    isk_valid  <= 1'b1;
                    end
                    if ((e_done_valid || done_pend) && out_empty_nx) begin
                        done_pend     <= 1'b0;
                        c0_done_valid <= (owner == 2'd0);
                        c1_done_valid <= (owner == 2'd1);
                        c2_done_valid <= (owner == 2'd2);
                        arb_st        <= ARB_DONE;
                    end else if (e_done_valid) begin
                        done_pend <= 1'b1;
                    end
                end
                default: arb_st <= ARB_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
