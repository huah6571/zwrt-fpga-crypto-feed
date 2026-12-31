// SPDX-License-Identifier: MIT
// Mode B (EtherType 0x88B5, magic 0xF701) batched AEAD engine on crypto_clk.
// Pipelined 1-word/cycle RX BRAM streamer + 4-entry 64b skid FIFO +
// 64b->128b pair packer + fully parallel RX->AEAD feed & AEAD->TX drain.
`timescale 1ns/1ps
`default_nettype none

module mode_b_engine #(
    parameter integer ORDER    = 4,
    parameter [19:0]  WDOG_MAX = 20'hfffff
) (
    input  wire                     clk,
    input  wire                     rst,
    // RX ring (from mode_b_reorder_ring)
    input  wire [(1<<ORDER)-1:0]    rx_valid_mask,
    input  wire [8*(1<<ORDER)-1:0]  rx_tag_flat,
    input  wire [ORDER-1:0]         rx_head_idx,
    output reg  [ORDER-1:0]         rx_sel   = {ORDER{1'b0}},
    input  wire [11:0]              rx_rd_len,
    output reg          rx_re    = 1'b0,
    output reg  [7:0]   rx_raddr = 8'd0,
    input  wire [63:0]  rx_rdata,
    output reg          rx_pop   = 1'b0,
    // TX ring (to mode_b_cdc_ring)
    input  wire         tx_full,
    output reg          tx_we    = 1'b0,
    output reg  [7:0]   tx_waddr = 8'd0,
    output reg  [63:0]  tx_wdata = 64'd0,
    output reg          tx_commit     = 1'b0,
    output reg  [11:0]  tx_commit_len = 12'd0,
    // AEAD arbiter client 1
    output reg          cmd_valid    = 1'b0,
    input  wire         cmd_ready,
    output reg  [8:0]   cmd_key_id   = 9'd0,
    output reg          cmd_decrypt  = 1'b0,
    output reg  [95:0]  cmd_nonce    = 96'd0,
    output reg  [15:0]  cmd_aad_len  = 16'd0,
    output reg  [15:0]  cmd_data_len = 16'd0,
    output reg  [127:0] cmd_exp_tag  = 128'd0,
    output reg          in_valid     = 1'b0,
    input  wire         in_ready,
    output reg  [127:0] in_data      = 128'd0,
    output reg  [4:0]   in_bytes     = 5'd0,
    output reg          in_is_aad    = 1'b0,
    output reg          in_last      = 1'b0,
    input  wire         out_valid,
    output wire         out_ready,
    input  wire [127:0] out_data,
    input  wire [4:0]   out_bytes,
    input  wire         out_last,
    input  wire         done_valid,
    input  wire [127:0] done_tag,
    input  wire         done_auth_ok,
    // Stats pulses (crypto_clk)
    output reg          mb_ops_inc  = 1'b0,
    output reg          mb_drop_inc = 1'b0
);
    wire unused_mb = out_last & (^eth_w2[63:48]) & (^jw0[47:0]) & (^jw3[63:48]) &
                     (^stat_wdata[15:8]) & (^j_aad_start[11]) &
                     (^j_data_start[11]) & (^j_tag_start[11]) & (^j_aad_len[15:12]) &
                     (^j_data_len[15:12]) & (^rd_prev[7:0]);

    // Distinct-depth local reset pipe (prevents Yosys opt_merge)
    reg [4:0] rst_p = 5'b11111;
    always @(posedge clk) rst_p <= {rst_p[3:0], rst};
    wire rst_r = rst_p[4];

    function automatic [127:0] bswap128(input [127:0] v);
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1)
                bswap128[127 - 8*i -: 8] = v[8*i +: 8];
        end
    endfunction

    function automatic [63:0] byte_mask64(input [3:0] n);
        integer i;
        begin
            byte_mask64 = 64'd0;
            for (i = 0; i < 8; i = i + 1)
                if (i < n) byte_mask64[8*i +: 8] = 8'hff;
        end
    endfunction

    // Pipelined RX BRAM streamer (rd_s1 == 1 when rx_rdata is valid)
    reg         rd_s1        = 1'b0;
    reg         rx_pop_d     = 1'b0;
    reg         rd_stream_en = 1'b0;
    reg [7:0]   rd_addr      = 8'd0;
    reg [2:0]   rd_off       = 3'd0;
    reg         rd_primed    = 1'b0;
    reg [9:0]   rd_words_rem = 10'd0;
    reg [63:0]  rd_prev      = 64'd0;

    // 4-entry 64-bit alignment skid FIFO
    reg [63:0]  afifo  [0:3];
    reg [1:0]   af_wr  = 2'd0;
    reg [1:0]   af_rd  = 2'd0;
    reg [2:0]   af_cnt = 3'd0;

    // 64b -> 128b pair packer state
    reg         feed_half = 1'b0;
    reg [63:0]  feed_lo   = 64'd0;
    reg [15:0]  feed_rem  = 16'd0;

    // Byte-stream TX accumulator (LE bytes -> 64-bit tx_mem words)
    reg [63:0]  tx_acc     = 64'd0;
    reg [2:0]   tx_acc_cnt = 3'd0;
    reg [7:0]   tx_widx    = 8'd0;
    reg [63:0]  snap_acc   = 64'd0;
    reg [2:0]   snap_cnt   = 3'd0;
    reg [7:0]   snap_widx  = 8'd0;

    localparam [4:0]
        S_IDLE       = 5'd0,  S_ETH_RD     = 5'd1,  S_ETH_WR     = 5'd2,
        S_JOB_HDR    = 5'd3,  S_JOB_CHK    = 5'd4,  S_TAG_INIT   = 5'd5,
        S_TAG_FILL   = 5'd6,  S_PAY_INIT   = 5'd7,  S_CMD_WAIT   = 5'd8,
        S_AAD_LOOP   = 5'd9,  S_DATA_SNAP  = 5'd10, S_DATA_LOOP  = 5'd11,
        S_JOB_FIN    = 5'd12, S_ZERO_FILL  = 5'd13, S_TAG_OUT    = 5'd14,
        S_PAD_OUT    = 5'd15, S_PATCH_STAT = 5'd16, S_FLUSH      = 5'd17,
        S_DROP       = 5'd18, S_CONT_ABORT = 5'd19;
    localparam [1:0]
        ABORT_IDLE   = 2'd0,  ABORT_DROP   = 2'd1,
        ABORT_RETRY  = 2'd2,  ABORT_BAD    = 2'd3;
    reg [4:0]   st      = S_IDLE;
    reg [2:0]   sub     = 3'd0;
    reg [2:0]   cap_sub = 3'd0;
    reg         st_data_loop_r = 1'b0;

    reg [11:0]  frame_len = 12'd0;
    reg [63:0]  eth_w0 = 64'd0, eth_w1 = 64'd0, eth_w2 = 64'd0;
    reg [7:0]   job_count = 8'd0;
    reg [7:0]   job_idx   = 8'd0;
    reg [11:0]  job_base  = 12'd22;

    reg [63:0]  jw0 = 64'd0, jw1 = 64'd0, jw2 = 64'd0, jw3 = 64'd0;
    reg [7:0]   stat_waddr = 8'd0;
    reg [63:0]  stat_wdata = 64'd0;
    reg [7:0]   job_status = 8'd0;

    reg [15:0]  j_key_id     = 16'd0;
    reg [7:0]   j_op_alg     = 8'd0;
    reg [15:0]  j_aad_len    = 16'd0;
    reg [15:0]  j_data_len   = 16'd0;
    reg [95:0]  j_nonce      = 96'd0;
    reg [11:0]  j_aad_start  = 12'd0;
    reg [11:0]  j_data_start = 12'd0;
    reg [11:0]  j_tag_start  = 12'd0;
    reg [11:0]  j_next_base  = 12'd0;
    reg [15:0]  j_total_len  = 16'd0;
    reg [2:0]   j_pad_len    = 3'd0;
    reg         j_bad_param  = 1'b0;
    reg         cont_active  = 1'b0;
    reg         cont_dec     = 1'b0;
    reg         cont_ord_en  = 1'b0;
    reg [2:0]   cont_stream  = 3'd0;
    reg [3:0]   cont_exp_seq = 4'd0;
    reg [15:0]  cont_rem     = 16'd0;
    reg [19:0]  cont_wdog    = 20'd0;
    reg [1:0]   abort_mode   = 2'd0;

    localparam integer DEPTH = (1 << ORDER);
    reg             sel_hit, orphan_hit;
    reg [ORDER-1:0] sel_slot, orphan_slot, s_idx;
    reg [7:0]       s_tag;
    integer         sk;
    always @(*) begin
        sel_hit = 1'b0; sel_slot = {ORDER{1'b0}};
        orphan_hit = 1'b0; orphan_slot = {ORDER{1'b0}};
        s_idx = {ORDER{1'b0}}; s_tag = 8'd0;
        for (sk = 0; sk < DEPTH; sk = sk + 1) begin
            s_idx = rx_head_idx + sk[ORDER-1:0];
            s_tag = rx_tag_flat[s_idx*8 +: 8];
            if (rx_valid_mask[s_idx]) begin
                if (!orphan_hit) begin orphan_hit = 1'b1; orphan_slot = s_idx; end
                if (!sel_hit) begin
                    if (cont_active) begin
                        if (!cont_ord_en || (s_tag == {1'b1, cont_stream, cont_exp_seq})) begin
                            sel_hit = 1'b1; sel_slot = s_idx;
                        end
                    end else if (!s_tag[7] || (s_tag[3:0] == 4'd0)) begin
                        sel_hit = 1'b1; sel_slot = s_idx;
                    end
                end
            end
        end
    end
    wire        j_cont_next  = j_op_alg[6];
    wire        j_cont_more  = j_op_alg[5];
    wire        j_base_bad   = (j_key_id[15:9] != 7'd0) || (j_op_alg[3:0] > 4'd2) || j_op_alg[4];

    // Parallel output drainer state
    reg [15:0]  out_seen = 16'd0;
    reg         out_hi_v = 1'b0;
    reg [3:0]   out_hi_n = 4'd0;
    reg [63:0]  out_hi_d = 64'd0;
    reg [15:0]  zero_rem = 16'd0;
    reg [1:0]   tag_sub  = 2'd0;

    reg         done_seen  = 1'b0;
    reg [127:0] done_tag_r = 128'd0;
    reg         done_ok_r  = 1'b0;

    // 1-cycle registered TX push pipeline
    reg         tx_push_en = 1'b0;
    reg [3:0]   tx_push_n  = 4'd0;
    reg [63:0]  tx_push_d  = 64'd0;
    reg         txp_v      = 1'b0;
    reg [3:0]   txp_n      = 4'd0;
    reg [63:0]  txp_d      = 64'd0;
    wire [63:0]  tx_push_m = txp_d & byte_mask64(txp_n);
    wire [127:0] tx_merged = {64'd0, tx_acc} | ({64'd0, tx_push_m} << {tx_acc_cnt, 3'b000});
    wire [3:0]   tx_sum    = {1'b0, tx_acc_cnt} + txp_n;

    // Constant-offset 8:1 aligner (zero barrel shift)
    reg [63:0] aligned_w;
    always @(*) begin
        case (rd_off)
            3'd0: aligned_w = rx_rdata;
            3'd1: aligned_w = {rx_rdata[7:0],  rd_prev[63:8]};
            3'd2: aligned_w = {rx_rdata[15:0], rd_prev[63:16]};
            3'd3: aligned_w = {rx_rdata[23:0], rd_prev[63:24]};
            3'd4: aligned_w = {rx_rdata[31:0], rd_prev[63:32]};
            3'd5: aligned_w = {rx_rdata[39:0], rd_prev[63:40]};
            3'd6: aligned_w = {rx_rdata[47:0], rd_prev[63:48]};
            default: aligned_w = {rx_rdata[55:0], rd_prev[63:56]};
        endcase
    end
    // Zero-CARRY4 streaming helpers
    wire [63:0] af_head      = afifo[af_rd];
    wire        feed_le8     = !(|feed_rem[15:4]) && (!feed_rem[3] || (feed_rem[2:0] == 3'd0));
    wire [3:0]  feed_chunk_n = feed_le8 ? feed_rem[3:0] : 4'd8;
    wire [63:0] af_head_m    = af_head & byte_mask64(feed_chunk_n);
    wire        in_can_accept = !in_valid || in_ready;

    wire [2:0]  af_reserved  = af_cnt + {2'd0, rx_re} + {2'd0, rd_s1};
    wire        rx_can_issue = rd_stream_en && (rd_words_rem != 10'd0) &&
                               (af_reserved < 3'd4) && !(done_seen && !done_ok_r);

    // Parallel AEAD output helper (zero CARRY4)
    assign out_ready = (st_data_loop_r && !out_hi_v) || (st == S_CONT_ABORT);
    wire [127:0] out_le_w     = bswap128(out_data);
    wire         out_has_hi   = out_bytes[4] || (out_bytes[3] && (|out_bytes[2:0]));
    wire [3:0]   out_lo_n     = out_has_hi ? 4'd8 : out_bytes[3:0];
    wire [3:0]   out_hi_rem_w = out_bytes[4] ? 4'd8 : {1'b0, out_bytes[2:0]};

    wire [3:0]   zero_push_n  = (|zero_rem[15:3]) ? 4'd8 : {1'b0, zero_rem[2:0]};
    wire [127:0] tag_le_bytes = bswap128(done_tag_r);

    // FIFO pop control (combinational, mirrors sequential logic)
    reg af_pop;
    wire af_push = rd_s1 && rd_stream_en && rd_primed;

    always @(*) begin
        tx_push_en = 1'b0;
        tx_push_n  = 4'd0;
        tx_push_d  = 64'd0;
        af_pop     = 1'b0;
        case (st)
            S_ETH_WR: begin
                tx_push_en = 1'b1;
                if (sub == 3'd0) begin
                    tx_push_n = 4'd8;
                    tx_push_d = {eth_w0[15:0], eth_w1[31:0], eth_w0[63:48]};
                end else if (sub == 3'd1) begin
                    tx_push_n = 4'd8;
                    tx_push_d = {eth_w1[63:48], eth_w1[47:32], eth_w0[47:16]};
                end else begin
                    tx_push_n = 4'd6;
                    tx_push_d = {16'd0, eth_w2[47:32], (eth_w2[31:24] | 8'h80), eth_w2[23:0]};
                end
            end
            S_JOB_CHK: begin
                tx_push_en = 1'b1;
                if (sub == 3'd0) begin
                    tx_push_n = 4'd2; tx_push_d = {48'd0, jw0[63:48]};
                end else if (sub == 3'd1) begin
                    tx_push_n = 4'd8; tx_push_d = jw1;
                end else if (sub == 3'd2) begin
                    tx_push_n = 4'd8; tx_push_d = jw2;
                end else begin
                    tx_push_n = 4'd6; tx_push_d = {16'd0, jw3[47:0]};
                end
            end
            S_TAG_FILL: if (af_cnt != 3'd0) af_pop = 1'b1;
            S_AAD_LOOP: begin
                if ((af_cnt != 3'd0) && (feed_rem != 16'd0)) begin
                    if (j_bad_param || (done_seen && !done_ok_r) || (!feed_half && !feed_le8) || in_can_accept) begin
                        af_pop = 1'b1; tx_push_en = 1'b1;
                        tx_push_n = feed_chunk_n; tx_push_d = af_head;
                    end
                end
            end
            S_DATA_LOOP: begin
                if (!(done_seen && !done_ok_r) && (af_cnt != 3'd0) && (feed_rem != 16'd0)) begin
                    if ((!feed_half && !feed_le8) || in_can_accept) af_pop = 1'b1;
                end
                if (out_hi_v) begin
                    tx_push_en = 1'b1; tx_push_n = out_hi_n; tx_push_d = out_hi_d;
                end else if (out_valid) begin
                    tx_push_en = 1'b1; tx_push_n = out_lo_n; tx_push_d = out_le_w[63:0];
                end
            end
            S_ZERO_FILL: if (zero_rem != 16'd0) begin
                tx_push_en = 1'b1; tx_push_n = zero_push_n; tx_push_d = 64'd0;
            end
            S_TAG_OUT: begin
                tx_push_en = 1'b1; tx_push_n = 4'd8;
                tx_push_d = (tag_sub == 2'd0) ? tag_le_bytes[63:0] : tag_le_bytes[127:64];
            end
            S_PAD_OUT: if (j_pad_len != 3'd0) begin
                tx_push_en = 1'b1; tx_push_n = {1'b0, j_pad_len}; tx_push_d = 64'd0;
            end
            default: ;
        endcase
    end
    always @(posedge clk) begin
        if (rst_r) begin
            st <= S_IDLE; sub <= 3'd0; cap_sub <= 3'd0; st_data_loop_r <= 1'b0;
            rx_re <= 1'b0; rx_raddr <= 8'd0; rx_pop <= 1'b0; rx_pop_d <= 1'b0; rx_sel <= {ORDER{1'b0}};
            tx_we <= 1'b0; tx_waddr <= 8'd0; tx_wdata <= 64'd0;
            tx_commit <= 1'b0; tx_commit_len <= 12'd0;
            cmd_valid <= 1'b0; in_valid <= 1'b0;
            mb_ops_inc <= 1'b0; mb_drop_inc <= 1'b0;
            rd_s1 <= 1'b0; rd_stream_en <= 1'b0; rd_words_rem <= 10'd0; rd_primed <= 1'b0;
            af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0;
            feed_half <= 1'b0; feed_rem <= 16'd0;
            tx_acc <= 64'd0; tx_acc_cnt <= 3'd0; tx_widx <= 8'd0;
            out_hi_v <= 1'b0; done_seen <= 1'b0; done_ok_r <= 1'b0;
            txp_v <= 1'b0; txp_n <= 4'd0; txp_d <= 64'd0;
            cont_active <= 1'b0; cont_dec <= 1'b0; cont_ord_en <= 1'b0;
            cont_stream <= 3'd0; cont_exp_seq <= 4'd0;
            cont_rem <= 16'd0; cont_wdog <= 20'd0; abort_mode <= 2'd0;
        end else begin
            rx_re <= 1'b0; rx_pop <= 1'b0;
            tx_we <= 1'b0; tx_commit <= 1'b0;
            mb_ops_inc <= 1'b0; mb_drop_inc <= 1'b0;

            rd_s1 <= rx_re;
            rx_pop_d <= rx_pop;

            if (done_valid) begin
                done_seen  <= 1'b1;
                done_tag_r <= done_tag;
                done_ok_r  <= done_auth_ok;
            end

            // Stage 1: register TX push request
            txp_v <= tx_push_en && (tx_push_n != 4'd0);
            txp_n <= tx_push_n;
            txp_d <= tx_push_d;

            // Stage 2: execute registered byte-stream TX push
            if (txp_v) begin
                if (tx_sum >= 4'd8) begin
                    tx_we      <= 1'b1;
                    tx_waddr   <= tx_widx;
                    tx_wdata   <= tx_merged[63:0];
                    tx_widx    <= tx_widx + 8'd1;
                    tx_acc     <= tx_merged[127:64];
                    tx_acc_cnt <= tx_sum[2:0];
                end else begin
                    tx_acc     <= tx_merged[63:0];
                    tx_acc_cnt <= tx_sum[2:0];
                end
            end

            // Background pipelined RX BRAM streamer (1 word/cycle)
            if (rx_can_issue) begin
                rx_re        <= 1'b1;
                rx_raddr     <= rd_addr;
                rd_addr      <= rd_addr + 8'd1;
                rd_words_rem <= rd_words_rem - 10'd1;
            end
            if (rd_s1 && rd_stream_en) begin
                rd_prev <= rx_rdata;
                if (!rd_primed)
                    rd_primed <= 1'b1;
                else begin
                    afifo[af_wr] <= aligned_w;
                    af_wr        <= af_wr + 2'd1;
                end
            end
            if (af_pop) af_rd <= af_rd + 2'd1;
            af_cnt <= af_cnt + {2'd0, af_push} - {2'd0, af_pop};

            case (st)
                S_IDLE: begin
                    rd_stream_en <= 1'b0; rd_words_rem <= 10'd0; st_data_loop_r <= 1'b0;
                    af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0;
                    feed_half <= 1'b0; out_hi_v <= 1'b0;
                    tx_acc <= 64'd0; tx_acc_cnt <= 3'd0; tx_widx <= 8'd0;
                    sub <= 3'd0; cap_sub <= 3'd0;
                    if (!tx_full && !rx_pop && !rx_pop_d && !tx_commit) begin
                        if (sel_hit) begin
                            cont_wdog <= 20'd0; rx_sel <= sel_slot;
                            rx_re <= 1'b1; rx_raddr <= 8'd0; sub <= 3'd1; st <= S_ETH_RD;
                        end else if (cont_active) begin
                            if ((cont_wdog == WDOG_MAX) || (&rx_valid_mask)) begin
                                cont_wdog <= 20'd0; abort_mode <= ABORT_IDLE;
                                done_seen <= 1'b0; in_valid <= 1'b0; st <= S_CONT_ABORT;
                            end else cont_wdog <= cont_wdog + 20'd1;
                        end else if (orphan_hit) begin
                            if ((cont_wdog == WDOG_MAX) || (&rx_valid_mask)) begin
                                cont_wdog <= 20'd0; rx_sel <= orphan_slot;
                                rx_re <= 1'b1; rx_raddr <= 8'd0; sub <= 3'd1; st <= S_ETH_RD;
                            end else cont_wdog <= cont_wdog + 20'd1;
                        end else cont_wdog <= 20'd0;
                    end
                end
                S_ETH_RD: begin
                    if (sub == 3'd1) frame_len <= rx_rd_len;
                    if (sub < 3'd3) begin
                        rx_re <= 1'b1; rx_raddr <= {5'd0, sub}; sub <= sub + 3'd1;
                    end
                    if (rd_s1) begin
                        if (cap_sub == 3'd0) begin
                            eth_w0 <= rx_rdata; cap_sub <= 3'd1;
                        end else if (cap_sub == 3'd1) begin
                            eth_w1 <= rx_rdata; cap_sub <= 3'd2;
                        end else begin
                            eth_w2 <= rx_rdata; job_count <= rx_rdata[23:16];
                            job_idx <= 8'd0; job_base <= 12'd22; sub <= 3'd0; cap_sub <= 3'd0;
                            if (frame_len < 12'd60 || frame_len > 12'd1966 ||
                                rx_rdata[23:16] == 8'd0 || rx_rdata[23:16] > 8'd32) begin
                                if (cont_active) begin
                                    abort_mode <= ABORT_DROP; done_seen <= 1'b0; in_valid <= 1'b0; st <= S_CONT_ABORT;
                                end else st <= S_DROP;
                            end else st <= S_ETH_WR;
                        end
                    end
                end
                S_ETH_WR: begin
                    if (sub == 3'd0)      sub <= 3'd1;
                    else if (sub == 3'd1) sub <= 3'd2;
                    else begin
                        sub <= 3'd0; cap_sub <= 3'd0;
                        if (job_base + 12'd40 > frame_len) begin
                            if (cont_active) begin
                                abort_mode <= ABORT_DROP; done_seen <= 1'b0; in_valid <= 1'b0; st <= S_CONT_ABORT;
                            end else st <= S_DROP;
                        end else begin
                            rx_re <= 1'b1; rx_raddr <= job_base[10:3]; sub <= 3'd1; st <= S_JOB_HDR;
                        end
                    end
                end
                S_JOB_HDR: begin
                    if (job_base + 12'd40 > frame_len) begin
                        if (cont_active) begin
                            abort_mode <= ABORT_DROP; done_seen <= 1'b0; in_valid <= 1'b0; st <= S_CONT_ABORT;
                        end else st <= S_DROP;
                    end
                    else begin
                        if (sub < 3'd4) begin
                            rx_re <= 1'b1; rx_raddr <= job_base[10:3] + {5'd0, sub}; sub <= sub + 3'd1;
                        end
                        if (rd_s1) case (cap_sub)
                            3'd0: begin jw0 <= rx_rdata; cap_sub <= 3'd1; end
                            3'd1: begin jw1 <= rx_rdata; cap_sub <= 3'd2; end
                            3'd2: begin jw2 <= rx_rdata; cap_sub <= 3'd3; end
                            default: begin jw3 <= rx_rdata; sub <= 3'd0; cap_sub <= 3'd0; st <= S_JOB_CHK; end
                        endcase
                    end
                end
                S_JOB_CHK: begin
                    if (sub == 3'd0) begin
                        j_key_id    <= {jw0[55:48], jw0[63:56]};
                        j_op_alg    <= jw1[7:0];
                        j_aad_len   <= {jw1[23:16], jw1[31:24]};
                        j_data_len  <= {jw1[39:32], jw1[47:40]};
                        j_total_len <= {jw3[23:16], jw3[31:24]};
                        j_nonce     <= {jw1[55:48], jw1[63:56], jw2[7:0], jw2[15:8],
                                        jw2[23:16], jw2[31:24], jw2[39:32], jw2[47:40],
                                        jw2[55:48], jw2[63:56], jw3[7:0], jw3[15:8]};
                        j_aad_start <= job_base + 12'd24;
                        stat_waddr  <= job_base[10:3] + 8'd1; stat_wdata <= jw1; sub <= 3'd1;
                    end else if (sub == 3'd1) begin
                        j_data_start <= j_aad_start + j_aad_len[11:0];
                        j_pad_len    <= 3'd0 - (j_aad_len[2:0] + j_data_len[2:0]);
                        case ({j_cont_next, j_cont_more})
                            2'b00: j_bad_param <= j_base_bad;
                            2'b01: j_bad_param <= j_base_bad || (j_data_len == 16'd0) ||
                                                  (j_data_len[3:0] != 4'd0) || (j_total_len <= j_data_len);
                            2'b11: j_bad_param <= j_base_bad || !cont_active || (j_op_alg[7] != cont_dec) ||
                                                  (j_aad_len != 16'd0) || (j_data_len == 16'd0) ||
                                                  (j_data_len[3:0] != 4'd0) || (j_data_len >= cont_rem);
                            default: j_bad_param <= j_base_bad || !cont_active || (j_op_alg[7] != cont_dec) ||
                                                    (j_aad_len != 16'd0) || (j_data_len == 16'd0) ||
                                                    (j_data_len != cont_rem);
                        endcase
                        sub <= 3'd2;
                    end else if (sub == 3'd2) begin
                        j_tag_start <= j_data_start + j_data_len[11:0]; sub <= 3'd3;
                    end else begin
                        j_next_base <= j_tag_start + 12'd16 + {9'd0, j_pad_len}; sub <= 3'd0;
                        if (j_aad_len > 16'd1860 || j_data_len > 16'd1860 ||
                            (j_tag_start + 12'd16 + {9'd0, j_pad_len}) > frame_len) begin
                            if (cont_active) begin
                                abort_mode <= ABORT_DROP; done_seen <= 1'b0; in_valid <= 1'b0; st <= S_CONT_ABORT;
                            end else st <= S_DROP;
                        end else if (cont_active && (!j_cont_next || j_bad_param)) begin
                            abort_mode <= (!j_cont_next) ? ABORT_RETRY : ABORT_BAD;
                            done_seen <= 1'b0; in_valid <= 1'b0; st <= S_CONT_ABORT;
                        end else st <= S_TAG_INIT;
                    end
                end
                S_TAG_INIT: begin
                    done_seen <= 1'b0; done_ok_r <= 1'b0; in_valid <= 1'b0;
                    out_seen <= 16'd0; out_hi_v <= 1'b0; feed_half <= 1'b0;
                    af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0;
                    if (j_bad_param || j_cont_next || !j_op_alg[7]) begin
                        if (!j_cont_next) cmd_exp_tag <= 128'd0;
                        rd_stream_en <= 1'b0; st <= S_PAY_INIT;
                    end else begin
                        rd_addr <= j_tag_start[10:3]; rd_off <= j_tag_start[2:0];
                        rd_primed <= (j_tag_start[2:0] == 3'd0);
                        rd_words_rem <= 10'd2 + {9'd0, (j_tag_start[2:0] != 3'd0)};
                        rd_stream_en <= 1'b1; st <= S_TAG_FILL;
                    end
                end
                S_TAG_FILL: if (af_cnt != 3'd0) begin
                    if (!feed_half) begin
                        feed_lo <= af_head; feed_half <= 1'b1;
                    end else begin
                        cmd_exp_tag <= bswap128({af_head, feed_lo}); feed_half <= 1'b0;
                        rd_stream_en <= 1'b0; rd_words_rem <= 10'd0; st <= S_PAY_INIT;
                    end
                end
                S_PAY_INIT: if (!rx_re && !rd_s1) begin
                    af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0; feed_half <= 1'b0;
                    if (j_aad_len != 16'd0) begin
                        rd_addr <= j_aad_start[10:3]; rd_off <= j_aad_start[2:0];
                        rd_primed <= (j_aad_start[2:0] == 3'd0);
                        rd_words_rem <= {1'b0, j_aad_len[11:3]} + {9'd0, (|j_aad_len[2:0])} +
                                        {9'd0, (j_aad_start[2:0] != 3'd0)};
                        rd_stream_en <= 1'b1; feed_rem <= j_aad_len;
                    end else if (!j_bad_param && (j_data_len != 16'd0)) begin
                        // Prefetch Data while awaiting cmd_ready + key_table lookup
                        rd_addr <= j_data_start[10:3]; rd_off <= j_data_start[2:0];
                        rd_primed <= (j_data_start[2:0] == 3'd0);
                        rd_words_rem <= {1'b0, j_data_len[11:3]} + {9'd0, (|j_data_len[2:0])} +
                                        {9'd0, (j_data_start[2:0] != 3'd0)};
                        rd_stream_en <= 1'b1; feed_rem <= j_data_len;
                    end else begin
                        rd_stream_en <= 1'b0; rd_words_rem <= 10'd0; feed_rem <= 16'd0;
                    end
                    if (j_bad_param) begin
                        job_status <= 8'h02;
                        if (j_aad_len != 16'd0) st <= S_AAD_LOOP;
                        else begin
                            zero_rem <= j_data_len + 16'd16 + {13'd0, j_pad_len}; st <= S_ZERO_FILL;
                        end
                    end else if (j_cont_next) begin
                        st <= S_DATA_SNAP;
                    end else begin
                        cmd_valid <= 1'b1; cmd_key_id <= j_key_id[8:0]; cmd_decrypt <= j_op_alg[7];
                        cmd_nonce <= j_nonce; cmd_aad_len <= j_aad_len;
                        cmd_data_len <= j_cont_more ? j_total_len : j_data_len;
                        st <= S_CMD_WAIT;
                    end
                end
                S_CMD_WAIT: if (cmd_valid && cmd_ready) begin
                    cmd_valid <= 1'b0;
                    st <= (j_aad_len != 16'd0) ? S_AAD_LOOP : S_DATA_SNAP;
                end
                S_AAD_LOOP: begin
                    if (in_valid && in_ready) in_valid <= 1'b0;
                    if (done_seen && !done_ok_r) in_valid <= 1'b0;
                    if (feed_rem == 16'd0) begin
                        if (j_bad_param) begin
                            rd_stream_en <= 1'b0; rd_words_rem <= 10'd0;
                            zero_rem <= j_data_len + 16'd16 + {13'd0, j_pad_len}; st <= S_ZERO_FILL;
                        end else if (in_can_accept) begin
                            rd_stream_en <= 1'b0; rd_words_rem <= 10'd0; st <= S_DATA_SNAP;
                        end
                    end else if (af_cnt != 3'd0) begin
                        if (j_bad_param || (done_seen && !done_ok_r))
                            feed_rem <= feed_rem - {12'd0, feed_chunk_n};
                        else if (!feed_half && !feed_le8) begin
                            feed_lo <= af_head; feed_half <= 1'b1; feed_rem <= feed_rem - 16'd8;
                        end else if (in_can_accept) begin
                            in_valid <= 1'b1; in_is_aad <= 1'b1; in_last <= feed_le8;
                            in_bytes <= feed_half ? (5'd8 + {1'b0, feed_chunk_n}) : {1'b0, feed_chunk_n};
                            in_data  <= feed_half ? bswap128({af_head_m, feed_lo}) : bswap128({64'd0, af_head_m});
                            feed_half <= 1'b0; feed_rem <= feed_rem - {12'd0, feed_chunk_n};
                        end
                    end
                end
                S_DATA_SNAP: begin
                    if ((j_aad_len == 16'd0) && !j_bad_param) begin
                        if (!txp_v) begin
                            snap_acc <= tx_acc; snap_cnt <= tx_acc_cnt; snap_widx <= tx_widx;
                            if (done_seen && !done_ok_r) begin
                                rd_stream_en <= 1'b0; rd_words_rem <= 10'd0;
                                job_status <= 8'h01;
                                zero_rem <= j_data_len + 16'd16 + {13'd0, j_pad_len};
                                st <= S_ZERO_FILL;
                            end else begin
                                st_data_loop_r <= 1'b1; st <= S_DATA_LOOP;
                            end
                        end
                    end else if (!txp_v && !rx_re && !rd_s1) begin
                        snap_acc <= tx_acc; snap_cnt <= tx_acc_cnt; snap_widx <= tx_widx;
                        af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0; feed_half <= 1'b0;
                        if (done_seen && !done_ok_r) begin
                            rd_stream_en <= 1'b0; rd_words_rem <= 10'd0;
                            job_status <= 8'h01;
                            zero_rem <= j_data_len + 16'd16 + {13'd0, j_pad_len};
                            st <= S_ZERO_FILL;
                        end else begin
                            if (j_data_len != 16'd0) begin
                                rd_addr <= j_data_start[10:3]; rd_off <= j_data_start[2:0];
                                rd_primed <= (j_data_start[2:0] == 3'd0);
                                rd_words_rem <= {1'b0, j_data_len[11:3]} + {9'd0, (|j_data_len[2:0])} +
                                                {9'd0, (j_data_start[2:0] != 3'd0)};
                                rd_stream_en <= 1'b1; feed_rem <= j_data_len;
                            end else begin
                                rd_stream_en <= 1'b0; rd_words_rem <= 10'd0; feed_rem <= 16'd0;
                            end
                            st_data_loop_r <= 1'b1; st <= S_DATA_LOOP;
                        end
                    end
                end
                S_DATA_LOOP: begin
                    // Parallel channel 1: RX -> AEAD feeder
                    if (in_valid && in_ready) in_valid <= 1'b0;
                    if (done_seen && !done_ok_r) begin
                        in_valid <= 1'b0; rd_stream_en <= 1'b0; rd_words_rem <= 10'd0;
                    end else if ((af_cnt != 3'd0) && (feed_rem != 16'd0)) begin
                        if (!feed_half && !feed_le8) begin
                            feed_lo <= af_head; feed_half <= 1'b1; feed_rem <= feed_rem - 16'd8;
                        end else if (in_can_accept) begin
                            in_valid <= 1'b1; in_is_aad <= 1'b0; in_last <= feed_le8 && !j_cont_more;
                            in_bytes <= feed_half ? (5'd8 + {1'b0, feed_chunk_n}) : {1'b0, feed_chunk_n};
                            in_data  <= feed_half ? bswap128({af_head_m, feed_lo}) : bswap128({64'd0, af_head_m});
                            feed_half <= 1'b0; feed_rem <= feed_rem - {12'd0, feed_chunk_n};
                        end
                    end
                    // Parallel channel 2: AEAD -> TX drainer
                    if (out_hi_v) out_hi_v <= 1'b0;
                    else if (out_valid) begin
                        out_seen <= out_seen + {11'd0, out_bytes};
                        if (out_has_hi) begin
                            out_hi_v <= 1'b1; out_hi_n <= out_hi_rem_w; out_hi_d <= out_le_w[127:64];
                        end
                    end else if (j_cont_more ? ((done_seen && !done_ok_r) ||
                                                ((out_seen == j_data_len) && (feed_rem == 16'd0) && !in_valid))
                                             : (done_seen && (!done_ok_r || (out_seen == j_data_len)))) begin
                        in_valid <= 1'b0; rd_stream_en <= 1'b0; rd_words_rem <= 10'd0;
                        st_data_loop_r <= 1'b0; st <= S_JOB_FIN;
                    end
                end
                S_JOB_FIN: if (!txp_v && !rx_re && !rd_s1) begin
                    cont_wdog <= 20'd0;
                    if (j_cont_more) begin
                        if (done_seen && !done_ok_r) begin
                            cont_active <= 1'b0; cont_ord_en <= 1'b0; cont_exp_seq <= 4'd0; cont_rem <= 16'd0;
                            tx_acc <= snap_acc; tx_acc_cnt <= snap_cnt; tx_widx <= snap_widx;
                            job_status <= 8'h01;
                            zero_rem <= j_data_len + 16'd16 + {13'd0, j_pad_len}; st <= S_ZERO_FILL;
                        end else begin
                            cont_active <= 1'b1; cont_dec <= j_op_alg[7];
                            if (!j_cont_next) begin
                                cont_ord_en  <= eth_w2[39];
                                cont_stream  <= eth_w2[38:36];
                                cont_exp_seq <= 4'd1;
                            end else begin
                                cont_exp_seq <= cont_exp_seq + 4'd1;
                            end
                            cont_rem <= j_cont_next ? (cont_rem - j_data_len) : (j_total_len - j_data_len);
                            done_tag_r <= 128'd0; job_status <= 8'h00; tag_sub <= 2'd0; st <= S_TAG_OUT;
                        end
                    end else begin
                        cont_active <= 1'b0; cont_ord_en <= 1'b0; cont_exp_seq <= 4'd0; cont_rem <= 16'd0;
                        if (done_ok_r) begin
                            job_status <= 8'h00; tag_sub <= 2'd0; st <= S_TAG_OUT;
                        end else begin
                            tx_acc <= snap_acc; tx_acc_cnt <= snap_cnt; tx_widx <= snap_widx;
                            job_status <= 8'h01;
                            zero_rem <= j_data_len + 16'd16 + {13'd0, j_pad_len}; st <= S_ZERO_FILL;
                        end
                    end
                end
                S_ZERO_FILL: if (zero_rem == 16'd0) st <= S_PATCH_STAT;
                             else zero_rem <= zero_rem - {12'd0, zero_push_n};
                S_TAG_OUT: if (tag_sub == 2'd0) tag_sub <= 2'd1;
                           else st <= (j_pad_len != 3'd0) ? S_PAD_OUT : S_PATCH_STAT;
                S_PAD_OUT: st <= S_PATCH_STAT;
                S_PATCH_STAT: if (!txp_v && !rx_re && !rd_s1) begin
                    tx_we <= 1'b1; tx_waddr <= stat_waddr;
                    tx_wdata <= {stat_wdata[63:16], job_status, stat_wdata[7:0]};
                    mb_ops_inc <= 1'b1; done_seen <= 1'b0;
                    if ((job_idx + 8'd1) == job_count) st <= S_FLUSH;
                    else begin
                        job_idx <= job_idx + 8'd1; job_base <= j_next_base;
                        rx_re <= 1'b1; rx_raddr <= j_next_base[10:3];
                        sub <= 3'd1; cap_sub <= 3'd0; st <= S_JOB_HDR;
                    end
                end
                S_FLUSH: if (!txp_v) begin
                    if (tx_acc_cnt != 3'd0) begin
                        tx_we <= 1'b1; tx_waddr <= tx_widx;
                        tx_wdata <= tx_acc & byte_mask64({1'b0, tx_acc_cnt});
                    end
                    tx_commit <= 1'b1; tx_commit_len <= frame_len; rx_pop <= 1'b1; st <= S_IDLE;
                end
                S_DROP: if (!rx_re && !rd_s1) begin
                    rd_stream_en <= 1'b0; rd_words_rem <= 10'd0;
                    rx_pop <= 1'b1; mb_drop_inc <= 1'b1; st <= S_IDLE;
                end
                S_CONT_ABORT: begin
                    if (in_valid && in_ready) in_valid <= 1'b0;
                    if (done_seen) begin
                        in_valid <= 1'b0; cont_active <= 1'b0; cont_ord_en <= 1'b0;
                        cont_exp_seq <= 4'd0; cont_rem <= 16'd0;
                        cont_wdog <= 20'd0; done_seen <= 1'b0; done_ok_r <= 1'b0;
                        if (abort_mode == ABORT_IDLE) st <= S_IDLE;
                        else if (abort_mode == ABORT_DROP) st <= S_DROP;
                        else if (abort_mode == ABORT_RETRY) st <= S_TAG_INIT;
                        else begin
                            job_status <= 8'h02;
                            af_wr <= 2'd0; af_rd <= 2'd0; af_cnt <= 3'd0; feed_half <= 1'b0;
                            if (j_aad_len != 16'd0) begin
                                rd_addr <= j_aad_start[10:3]; rd_off <= j_aad_start[2:0];
                                rd_primed <= (j_aad_start[2:0] == 3'd0);
                                rd_words_rem <= {1'b0, j_aad_len[11:3]} + {9'd0, (|j_aad_len[2:0])} +
                                                {9'd0, (j_aad_start[2:0] != 3'd0)};
                                rd_stream_en <= 1'b1; feed_rem <= j_aad_len;
                                st <= S_AAD_LOOP;
                            end else begin
                                zero_rem <= j_data_len + 16'd16 + {13'd0, j_pad_len};
                                st <= S_ZERO_FILL;
                            end
                        end
                    end else if ((cont_rem != 16'd0) && in_can_accept) begin
                        in_valid <= 1'b1; in_is_aad <= 1'b0; in_data <= 128'd0;
                        if (cont_rem > 16'd16) begin
                            in_bytes <= 5'd16; in_last <= 1'b0; cont_rem <= cont_rem - 16'd16;
                        end else begin
                            in_bytes <= cont_rem[4:0]; in_last <= 1'b1; cont_rem <= 16'd0;
                        end
                    end
                end
                default: st <= S_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
