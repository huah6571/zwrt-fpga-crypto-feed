// SPDX-License-Identifier: MIT
// High-throughput RFC 8439 ChaCha20-Poly1305 AEAD engine:
// - 6-lane parallel chacha20_lanes (ctr 0 OTK + ctr 1..5 in Wave 1 -> 100-cycle
//   single-wave completion for <=320B chunks, 3.84 Gbps keystream @ 125 MHz)
// - 81-DSP 6-cycle/16B poly1305_core -> 2.67 Gbps sustained AEAD @ 125 MHz.
`timescale 1ns/1ps
`default_nettype none

module chacha20_poly1305_core (
    input  wire         clk,
    input  wire         rst,
    input  wire         cmd_valid,
    output wire         cmd_ready,
    input  wire         cmd_decrypt,
    input  wire [255:0] cmd_key,
    input  wire [95:0]  cmd_nonce,
    input  wire [15:0]  cmd_aad_len,
    input  wire [15:0]  cmd_data_len,
    input  wire [127:0] cmd_exp_tag,
    input  wire         in_valid,
    output wire         in_ready,
    input  wire [127:0] in_data,
    input  wire [4:0]   in_bytes,
    input  wire         in_is_aad,
    input  wire         in_last,
    output reg          out_valid = 1'b0,
    input  wire         out_ready,
    output reg  [127:0] out_data  = 128'd0,
    output reg  [4:0]   out_bytes = 5'd0,
    output reg          out_last  = 1'b0,
    output reg          done_valid   = 1'b0,
    output reg  [127:0] done_tag     = 128'd0,
    output reg          done_auth_ok = 1'b0,
    output wire         chacha_block_pulse
);
    function automatic [127:0] bswap128(input [127:0] v);
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1) bswap128[i*8 +: 8] = v[127 - 8*i -: 8];
        end
    endfunction
    function automatic [255:0] bswap256(input [255:0] v);
        integer i;
        begin
            for (i = 0; i < 32; i = i + 1) bswap256[i*8 +: 8] = v[255 - 8*i -: 8];
        end
    endfunction
    function automatic [95:0] bswap96(input [95:0] v);
        integer i;
        begin
            for (i = 0; i < 12; i = i + 1) bswap96[i*8 +: 8] = v[95 - 8*i -: 8];
        end
    endfunction
    function automatic [127:0] byte_mask_be(input [4:0] nb);
        integer b;
        begin
            byte_mask_be = 128'd0;
            for (b = 0; b < 16; b = b + 1)
                if (b[4:0] < nb) byte_mask_be[127 - 8*b -: 8] = 8'hff;
        end
    endfunction

    localparam [2:0] ST_IDLE     = 3'd0, ST_WAIT_OTK = 3'd1, ST_OTK_ADD0 = 3'd2,
                     ST_OTK_ADD1 = 3'd3, ST_STREAM   = 3'd4, ST_LEN_BLK  = 3'd5,
                     ST_FINISH   = 3'd6, ST_WAIT_TAG = 3'd7;

    reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    reg [2:0]   state      = ST_IDLE;
    reg         r_decrypt  = 1'b0;
    reg [255:0] r_key_le   = 256'd0;
    reg [95:0]  r_nonce_le = 96'd0;
    reg [15:0]  r_aad_len  = 16'd0, r_data_len = 16'd0;
    reg [127:0] r_exp_tag  = 128'd0;

    reg [5:0]    cc_start = 6'b000000;
    reg [31:0]   cc_ctr0 = 32'd0, cc_ctr1 = 32'd1, cc_ctr2 = 32'd2;
    reg [31:0]   cc_ctr3 = 32'd3, cc_ctr4 = 32'd4, cc_ctr5 = 32'd5;
    wire [5:0]   cc_busy, cc_done;
    wire [767:0] cc_row0;

    reg [127:0] lane_row_r     = 128'd0;
    reg [31:0]  lane_ctr_r     = 32'd0;
    reg         lane_row_valid = 1'b0;
    reg [127:0] ks_word_be     = 128'd0;
    reg         ks_word_valid  = 1'b0;

    reg [5:0]   ks_valid      = 6'b000000;
    reg [2:0]   ks_sel        = 3'd1;
    (* keep = "true" *) reg [2:0] ks_sel_r [0:3];
    reg [1:0]   pull_sub      = 2'd0;
    reg [31:0]  next_ctr      = 32'd1;
    reg [12:0]  blocks_rem    = 13'd0;
    reg         blocks_more_r = 1'b0, otk_ready = 1'b0;
    reg [15:0]  aad_rem = 16'd0, data_rem = 16'd0;
    reg         aad_done = 1'b0, data_done = 1'b0;
    reg         p_feed_valid = 1'b0;
    reg [127:0] p_feed_le    = 128'd0;

    wire do_pull_row  = (state == ST_STREAM) && !data_done && !lane_row_valid && ks_valid[ks_sel];
    wire ks_word_step = (state == ST_STREAM) && !data_done &&  lane_row_valid && !ks_word_valid;
    wire otk_pull0    = (state == ST_WAIT_OTK) && cc_done[0] && !otk_ready;

    wire [5:0] cc_shift = {
        do_pull_row && (pull_sub != 2'd3) && (ks_sel == 3'd5),
        do_pull_row && (pull_sub != 2'd3) && (ks_sel == 3'd4),
        do_pull_row && (pull_sub != 2'd3) && (ks_sel == 3'd3),
        do_pull_row && (pull_sub != 2'd3) && (ks_sel == 3'd2),
        do_pull_row && (pull_sub != 2'd3) && (ks_sel == 3'd1),
        otk_pull0 || (do_pull_row && (pull_sub != 2'd3) && (ks_sel == 3'd0))
    };

    chacha20_lanes #(.N_LANES(6)) u_cc (
        .clk(clk), .rst(rst), .start(cc_start), .shift_row(cc_shift),
        .key_le(r_key_le), .nonce_le(r_nonce_le),
        .counter_in({cc_ctr5, cc_ctr4, cc_ctr3, cc_ctr2, cc_ctr1, cc_ctr0}),
        .busy(cc_busy), .done(cc_done), .row0_out(cc_row0),
        .block_done_pulse(chacha_block_pulse)
    );

    reg [127:0] row0_sel;
    integer sg;
    always @(*) begin
        for (sg = 0; sg < 4; sg = sg + 1) begin
            case (ks_sel_r[sg])
                3'd0: row0_sel[sg*32 +: 32] = cc_row0[(0*128 + sg*32) +: 32];
                3'd1: row0_sel[sg*32 +: 32] = cc_row0[(1*128 + sg*32) +: 32];
                3'd2: row0_sel[sg*32 +: 32] = cc_row0[(2*128 + sg*32) +: 32];
                3'd3: row0_sel[sg*32 +: 32] = cc_row0[(3*128 + sg*32) +: 32];
                3'd4: row0_sel[sg*32 +: 32] = cc_row0[(4*128 + sg*32) +: 32];
                default: row0_sel[sg*32 +: 32] = cc_row0[(5*128 + sg*32) +: 32];
            endcase
        end
    end

    wire [31:0] sel_ctr = (ks_sel == 3'd0) ? cc_ctr0 :
                          (ks_sel == 3'd1) ? cc_ctr1 :
                          (ks_sel == 3'd2) ? cc_ctr2 :
                          (ks_sel == 3'd3) ? cc_ctr3 :
                          (ks_sel == 3'd4) ? cc_ctr4 : cc_ctr5;
    wire [2:0]  ks_sel_nxt = (ks_sel == 3'd5) ? 3'd0 : (ks_sel + 3'd1);

    reg          p_init   = 1'b0;
    reg [255:0]  p_key_le = 256'd0;
    wire         p_ready, p_tag_valid, p_busy;
    wire [127:0] p_tag_le;

    (* keep = "true" *) reg [1:0] add_sb [0:3];
    localparam [127:0] CHACHA_CONST = {32'h6b206574, 32'h79622d32, 32'h3320646e, 32'h61707865};
    wire [127:0] row3_w = {r_nonce_le, lane_ctr_r};
    wire [127:0] add128_out;
    genvar aw;
    generate
        for (aw = 0; aw < 4; aw = aw + 1) begin : gen_add128
            wire [31:0] wb = (add_sb[aw] == 2'd0) ? CHACHA_CONST[aw*32 +: 32] :
                             (add_sb[aw] == 2'd1) ? r_key_le[aw*32 +: 32] :
                             (add_sb[aw] == 2'd2) ? r_key_le[(4 + aw)*32 +: 32] :
                                                    row3_w[aw*32 +: 32];
            assign add128_out[aw*32 +: 32] = lane_row_r[aw*32 +: 32] + wb;
        end
    endgenerate

    wire [127:0] in_mask    = byte_mask_be(in_bytes);
    wire [127:0] aad_masked = in_data & in_mask;
    wire [127:0] out_masked = (in_data ^ ks_word_be) & in_mask;
    wire [127:0] ct_masked  = r_decrypt ? aad_masked : out_masked;

    wire can_out     = !out_valid || out_ready;
    wire p_can_feed  = !p_feed_valid || p_ready;
    wire p_avail     = p_can_feed && !p_init;
    wire accept_aad  = (state == ST_STREAM) && !aad_done && in_valid && in_is_aad && p_avail;
    wire accept_data = (state == ST_STREAM) && aad_done && !data_done && in_valid && !in_is_aad &&
                       ks_word_valid && p_avail && can_out;
    wire send_len    = (state == ST_LEN_BLK) && p_avail;
    wire send_fin    = (state == ST_FINISH) && !p_feed_valid && p_ready && !p_init && !p_busy;
    wire [127:0] len_blk_le = {48'd0, r_data_len, 48'd0, r_aad_len};
    wire aad_is_end  = (aad_rem[15:5] == 11'd0) && (aad_rem[4:0] == in_bytes);
    wire data_is_end = (data_rem[15:5] == 11'd0) && (data_rem[4:0] == in_bytes);

    poly1305_core u_poly (
        .clk(clk), .rst(rst), .init(p_init), .key_le(p_key_le),
        .blk_valid(p_feed_valid), .blk_ready(p_ready), .blk_le(p_feed_le),
        .blk_bytes(5'd16), .finish(send_fin),
        .tag_valid(p_tag_valid), .tag_le(p_tag_le), .busy(p_busy)
    );

    assign cmd_ready = (state == ST_IDLE);
    assign in_ready  = (state == ST_STREAM) &&
                       ((!aad_done && in_is_aad && p_avail) ||
                        (aad_done && !data_done && !in_is_aad && ks_word_valid && p_avail && can_out));

    wire [127:0] tag_be     = bswap128(p_tag_le);
    wire [12:0]  cmd_blks_w = {3'd0, cmd_data_len[15:6]} + {12'd0, (|cmd_data_len[5:0])};

    integer ri;
    always @(posedge clk) begin
        if (rst_r) begin
            state <= ST_IDLE; cc_start <= 6'b000000; ks_valid <= 6'b000000;
            lane_row_valid <= 1'b0; ks_word_valid <= 1'b0; ks_sel <= 3'd1;
            for (ri = 0; ri < 4; ri = ri + 1) begin ks_sel_r[ri] <= 3'd1; add_sb[ri] <= 2'd0; end
            pull_sub <= 2'd0; next_ctr <= 32'd1; blocks_rem <= 13'd0;
            blocks_more_r <= 1'b0; otk_ready <= 1'b0;
            aad_rem <= 16'd0; data_rem <= 16'd0; aad_done <= 1'b0; data_done <= 1'b0;
            p_init <= 1'b0; p_feed_valid <= 1'b0; out_valid <= 1'b0;
            done_valid <= 1'b0; done_auth_ok <= 1'b0;
        end else begin
            cc_start <= 6'b000000; p_init <= 1'b0; done_valid <= 1'b0;
            if (out_valid && out_ready) out_valid <= 1'b0;
            if (p_feed_valid && p_ready) p_feed_valid <= 1'b0;

            if (cc_done[0]) begin
                if (!otk_ready && (state == ST_WAIT_OTK)) begin
                    lane_row_r <= cc_row0[127:0];
                    for (ri = 0; ri < 4; ri = ri + 1) add_sb[ri] <= 2'd0;
                    state <= ST_OTK_ADD0;
                end else ks_valid[0] <= 1'b1;
            end
            if (cc_done[1]) ks_valid[1] <= 1'b1;
            if (cc_done[2]) ks_valid[2] <= 1'b1;
            if (cc_done[3]) ks_valid[3] <= 1'b1;
            if (cc_done[4]) ks_valid[4] <= 1'b1;
            if (cc_done[5]) ks_valid[5] <= 1'b1;

            if (accept_aad || accept_data || send_len) begin
                p_feed_valid <= 1'b1;
                p_feed_le    <= accept_aad  ? bswap128(aad_masked) :
                                accept_data ? bswap128(ct_masked)  : len_blk_le;
            end

            case (state)
                ST_IDLE: if (cmd_valid) begin
                    r_decrypt <= cmd_decrypt; r_key_le <= bswap256(cmd_key);
                    r_nonce_le <= bswap96(cmd_nonce); r_aad_len <= cmd_aad_len;
                    r_data_len <= cmd_data_len; r_exp_tag <= cmd_exp_tag;
                    ks_valid <= 6'b000000; lane_row_valid <= 1'b0; ks_word_valid <= 1'b0;
                    ks_sel <= 3'd1;
                    for (ri = 0; ri < 4; ri = ri + 1) ks_sel_r[ri] <= 3'd1;
                    pull_sub <= 2'd0; otk_ready <= 1'b0;
                    aad_rem <= cmd_aad_len; data_rem <= cmd_data_len;
                    aad_done <= (cmd_aad_len == 16'd0); data_done <= (cmd_data_len == 16'd0);
                    p_feed_valid <= 1'b0;
                    cc_ctr0 <= 32'd0; cc_ctr1 <= 32'd1; cc_ctr2 <= 32'd2;
                    cc_ctr3 <= 32'd3; cc_ctr4 <= 32'd4; cc_ctr5 <= 32'd5;
                    cc_start[0] <= 1'b1;
                    cc_start[1] <= (cmd_blks_w >= 13'd1);
                    cc_start[2] <= (cmd_blks_w >= 13'd2);
                    cc_start[3] <= (cmd_blks_w >= 13'd3);
                    cc_start[4] <= (cmd_blks_w >= 13'd4);
                    cc_start[5] <= (cmd_blks_w >= 13'd5);
                    if (cmd_blks_w >= 13'd5) begin
                        blocks_rem <= cmd_blks_w - 13'd5;
                        blocks_more_r <= (cmd_blks_w > 13'd5);
                        next_ctr <= 32'd6;
                    end else begin
                        blocks_rem <= 13'd0; blocks_more_r <= 1'b0;
                        next_ctr <= {19'd0, cmd_blks_w} + 32'd1;
                    end
                    state <= ST_WAIT_OTK;
                end
                ST_WAIT_OTK: ;
                ST_OTK_ADD0: begin
                    p_key_le[127:0] <= add128_out; lane_row_r <= cc_row0[127:0];
                    for (ri = 0; ri < 4; ri = ri + 1) add_sb[ri] <= 2'd1;
                    if (blocks_more_r) begin
                        cc_ctr0 <= next_ctr; cc_start[0] <= 1'b1;
                        next_ctr <= next_ctr + 32'd1;
                        blocks_rem <= blocks_rem - 13'd1;
                        blocks_more_r <= (blocks_rem != 13'd1);
                    end
                    state <= ST_OTK_ADD1;
                end
                ST_OTK_ADD1: begin
                    p_key_le[255:128] <= add128_out; p_init <= 1'b1;
                    otk_ready <= 1'b1; lane_row_valid <= 1'b0; state <= ST_STREAM;
                end
                ST_STREAM: begin
                    if (do_pull_row) begin
                        lane_row_r <= row0_sel; lane_ctr_r <= sel_ctr; lane_row_valid <= 1'b1;
                        for (ri = 0; ri < 4; ri = ri + 1) add_sb[ri] <= pull_sub;
                        if (pull_sub == 2'd3) begin
                            pull_sub <= 2'd0; ks_valid[ks_sel] <= 1'b0;
                            if (blocks_more_r && !cc_busy[ks_sel]) begin
                                case (ks_sel)
                                    3'd0: begin cc_ctr0 <= next_ctr; cc_start[0] <= 1'b1; end
                                    3'd1: begin cc_ctr1 <= next_ctr; cc_start[1] <= 1'b1; end
                                    3'd2: begin cc_ctr2 <= next_ctr; cc_start[2] <= 1'b1; end
                                    3'd3: begin cc_ctr3 <= next_ctr; cc_start[3] <= 1'b1; end
                                    3'd4: begin cc_ctr4 <= next_ctr; cc_start[4] <= 1'b1; end
                                    default: begin cc_ctr5 <= next_ctr; cc_start[5] <= 1'b1; end
                                endcase
                                next_ctr <= next_ctr + 32'd1;
                                blocks_rem <= blocks_rem - 13'd1;
                                blocks_more_r <= (blocks_rem != 13'd1);
                            end
                            ks_sel <= ks_sel_nxt;
                            for (ri = 0; ri < 4; ri = ri + 1) ks_sel_r[ri] <= ks_sel_nxt;
                        end else pull_sub <= pull_sub + 2'd1;
                    end
                    if (ks_word_step) begin
                        ks_word_be <= bswap128(add128_out); ks_word_valid <= 1'b1; lane_row_valid <= 1'b0;
                    end
                    if (accept_aad) begin
                        aad_rem <= aad_rem - {11'd0, in_bytes};
                        if (aad_is_end) aad_done <= 1'b1;
                    end
                    if (accept_data) begin
                        out_valid <= 1'b1; out_data <= out_masked; out_bytes <= in_bytes;
                        out_last <= in_last || data_is_end;
                        data_rem <= data_rem - {11'd0, in_bytes}; ks_word_valid <= 1'b0;
                        if (data_is_end) begin data_done <= 1'b1; lane_row_valid <= 1'b0; end
                    end
                    if (aad_done && data_done) state <= ST_LEN_BLK;
                end
                ST_LEN_BLK: if (send_len) state <= ST_FINISH;
                ST_FINISH:  if (send_fin) state <= ST_WAIT_TAG;
                ST_WAIT_TAG: if (p_tag_valid && can_out) begin
                    done_valid <= 1'b1; done_tag <= tag_be;
                    done_auth_ok <= !r_decrypt || (tag_be == r_exp_tag);
                    state <= ST_IDLE;
                end
                default: state <= ST_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
