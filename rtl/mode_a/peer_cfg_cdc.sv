// SPDX-License-Identifier: MIT
// Mode A Peer Session Configuration CDC Bridge (line_clk -> crypto_clk) +
// line_clk fast 4-Peer VLAN filter table + crypto_clk -> line_clk stat toggles.
`timescale 1ns/1ps
`default_nettype none

module peer_cfg_cdc (
    input  wire         line_clk,
    input  wire         line_rst,
    // Single-word peer staging write from m4_ctrl_regs (line_clk, >=42 clk spacing)
    input  wire         l_pword_we,
    input  wire [4:0]   l_pword_idx,
    input  wire [31:0]  l_pword_data,
    output wire [3:0]   l_peer_valid_mask,
    // Fast 1-cycle VLAN match lookup for m4_frame_engine (line_clk)
    input  wire [11:0]  l_query_vid,
    output wire         l_query_vid_hit,
    // Mode A stat pulses synchronized back to line_clk
    output reg          l_ma_enc_inc    = 1'b0,
    output reg          l_ma_dec_inc    = 1'b0,
    output reg          l_ma_auth_inc   = 1'b0,
    output reg          l_ma_replay_inc = 1'b0,
    output reg          l_ma_proto_inc  = 1'b0,
    // crypto_clk domain outputs to mode_a_engine
    input  wire         crypto_clk,
    input  wire         crypto_rst,
    output reg          c_pword_we      = 1'b0,
    output reg  [4:0]   c_pword_idx     = 5'd0,
    output reg  [31:0]  c_pword_data    = 32'd0,
    // Mode A stat pulses from mode_a_engine (crypto_clk)
    input  wire         c_ma_enc_inc,
    input  wire         c_ma_dec_inc,
    input  wire         c_ma_auth_inc,
    input  wire         c_ma_replay_inc,
    input  wire         c_ma_proto_inc
);
    reg [3:0]  pv_l = 4'b0000;
    reg [11:0] evid_l [0:3];
    reg [11:0] dvid_l [0:3];
    assign l_peer_valid_mask = pv_l;

    assign l_query_vid_hit =
        (pv_l[0] && ((l_query_vid == evid_l[0]) || (l_query_vid == dvid_l[0]))) ||
        (pv_l[1] && ((l_query_vid == evid_l[1]) || (l_query_vid == dvid_l[1]))) ||
        (pv_l[2] && ((l_query_vid == evid_l[2]) || (l_query_vid == dvid_l[2]))) ||
        (pv_l[3] && ((l_query_vid == evid_l[3]) || (l_query_vid == dvid_l[3])));

    // Toggle-handshake CDC for single 32-bit peer config word
    reg        req_tog_l   = 1'b0;
    reg [4:0]  hold_idx_l  = 5'd0;
    reg [31:0] hold_data_l = 32'd0;
    reg [11:0] evid_stg_l  = 12'd0;
    reg [11:0] dvid_stg_l  = 12'd0;
    reg [2:0]  req_sync_c  = 3'b000;

    // 5 toggle-pulse CDC channels for Mode A telemetry
    reg [4:0] tog_c = 5'd0;
    reg [4:0] s1_l = 5'd0, s2_l = 5'd0, s3_l = 5'd0;
    integer k;
    initial begin
        for (k = 0; k < 4; k = k + 1) begin
            evid_l[k] = 12'd0;
            dvid_l[k] = 12'd0;
        end
    end

    always @(posedge line_clk) begin
        if (l_pword_we) begin
            hold_idx_l  <= l_pword_idx;
            hold_data_l <= l_pword_data;
            if (l_pword_idx == 5'd8) evid_stg_l <= l_pword_data[27:16];
            if (l_pword_idx == 5'd9) dvid_stg_l <= l_pword_data[27:16];
            if ((l_pword_idx == 5'd16) && l_pword_data[31]) begin
                evid_l[l_pword_data[1:0]] <= evid_stg_l;
                dvid_l[l_pword_data[1:0]] <= dvid_stg_l;
            end
        end
        if (line_rst) begin
            pv_l <= 4'b0000;
            req_tog_l <= 1'b0;
            s1_l <= 5'd0; s2_l <= 5'd0; s3_l <= 5'd0;
            l_ma_enc_inc <= 1'b0; l_ma_dec_inc <= 1'b0;
            l_ma_auth_inc <= 1'b0; l_ma_replay_inc <= 1'b0; l_ma_proto_inc <= 1'b0;
        end else begin
            if (l_pword_we) begin
                if ((l_pword_idx == 5'd16) && l_pword_data[31])
                    pv_l[l_pword_data[1:0]] <= l_pword_data[2];
                req_tog_l <= ~req_tog_l;
            end
            s1_l <= tog_c;
            s2_l <= s1_l;
            s3_l <= s2_l;
            l_ma_enc_inc    <= s3_l[0] ^ s2_l[0];
            l_ma_dec_inc    <= s3_l[1] ^ s2_l[1];
            l_ma_auth_inc   <= s3_l[2] ^ s2_l[2];
            l_ma_replay_inc <= s3_l[3] ^ s2_l[3];
            l_ma_proto_inc  <= s3_l[4] ^ s2_l[4];
        end
    end

    wire c_req_edge = req_sync_c[2] ^ req_sync_c[1];
    always @(posedge crypto_clk) begin
        if (c_req_edge) begin
            c_pword_idx  <= hold_idx_l;
            c_pword_data <= hold_data_l;
        end
        if (crypto_rst) begin
            req_sync_c <= 3'b000;
            c_pword_we <= 1'b0;
            tog_c      <= 5'd0;
        end else begin
            req_sync_c <= {req_sync_c[1:0], req_tog_l};
            c_pword_we <= c_req_edge;
            if (c_ma_enc_inc)    tog_c[0] <= ~tog_c[0];
            if (c_ma_dec_inc)    tog_c[1] <= ~tog_c[1];
            if (c_ma_auth_inc)   tog_c[2] <= ~tog_c[2];
            if (c_ma_replay_inc) tog_c[3] <= ~tog_c[3];
            if (c_ma_proto_inc)  tog_c[4] <= ~tog_c[4];
        end
    end
endmodule

`default_nettype wire
