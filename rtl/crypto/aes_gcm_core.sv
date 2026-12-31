// SPDX-License-Identifier: MIT
// Streaming 128-bit NIST SP 800-38D AES-128/256-GCM AEAD engine.
// Big-endian network byte order throughout (byte 0 = MSB).
// Caches key schedule & H = AES_K(0) for zero-overhead repeated-key packets.
`timescale 1ns/1ps
`default_nettype none

module aes_gcm_core (
    input  wire         clk,
    input  wire         rst,
    // Command
    input  wire         cmd_valid,
    output wire         cmd_ready,
    input  wire         cmd_decrypt,
    input  wire         cmd_is256,
    input  wire [255:0] cmd_key,
    input  wire [95:0]  cmd_nonce,
    input  wire [15:0]  cmd_aad_len,
    input  wire [15:0]  cmd_data_len,
    input  wire [127:0] cmd_exp_tag,
    // Streaming input (AAD beats first, then data beats)
    input  wire         in_valid,
    output wire         in_ready,
    input  wire [127:0] in_data,
    input  wire [4:0]   in_bytes,
    input  wire         in_is_aad,
    input  wire         in_last,
    // Streaming output (data beats only)
    output reg          out_valid = 1'b0,
    input  wire         out_ready,
    output reg  [127:0] out_data  = 128'd0,
    output reg  [4:0]   out_bytes = 5'd0,
    output reg          out_last  = 1'b0,
    // Completion
    output reg          done_valid   = 1'b0,
    output reg  [127:0] done_tag     = 128'd0,
    output reg          done_auth_ok = 1'b0,
    // Stats
    output wire         aes_block_pulse
);
    localparam [2:0] ST_IDLE      = 3'd0,
                     ST_KEYLOAD   = 3'd1,
                     ST_WAIT_H    = 3'd2,
                     ST_STREAM    = 3'd3,
                     ST_LEN_BLK   = 3'd4,
                     ST_WAIT_GH   = 3'd5;

    reg [2:0]   state = ST_IDLE;

    // Captured command
    reg         r_decrypt  = 1'b0;
    reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    reg         r_is256    = 1'b0;
    reg [255:0] r_key      = 256'd0;
    reg [95:0]  r_nonce    = 96'd0;
    reg [15:0]  r_aad_len  = 16'd0;
    reg [15:0]  r_data_len = 16'd0;
    reg [127:0] r_exp_tag  = 128'd0;

    // Cached H = AES_K(0)
    reg         h_valid    = 1'b0;
    reg         h_is256    = 1'b0;
    reg [255:0] h_key      = 256'd0;
    reg [127:0] h_reg      = 128'd0;

    // EJ0 and CTR sequencing (8-entry keystream reorder buffer)
    reg         ej0_req_sent = 1'b0;
    reg         ej0_done     = 1'b0;
    reg [127:0] ej0_reg      = 128'd0;
    reg [31:0]  ctr_val      = 32'd2;
    reg [12:0]  ctr_rem      = 13'd0;
    reg         ctr_more_r   = 1'b0;
    reg [2:0]   req_seq      = 3'd0;
    reg [2:0]   head_seq     = 3'd0;
    reg [7:0]   slot_busy    = 8'd0;
    reg [7:0]   ks_ready     = 8'd0;
    reg [127:0] ks_buf [0:7];

    reg [15:0]  aad_seen     = 16'd0;
    reg [15:0]  data_seen    = 16'd0;
    reg         aad_done     = 1'b0;
    reg         data_done    = 1'b0;
    reg         h_req_sent   = 1'b0;

    // Byte mask from in_bytes (1..16)
    function automatic [127:0] byte_mask(input [4:0] nb);
        integer b;
        begin
            byte_mask = 128'd0;
            for (b = 0; b < 16; b = b + 1) begin
                if (b[4:0] < nb)
                    byte_mask[127 - 8*b -: 8] = 8'hff;
            end
        end
    endfunction

    wire [127:0] in_mask = byte_mask(in_bytes);

    // AES core instance
    wire         aes_key_ready, aes_key_done;
    wire         aes_req_ready, aes_rsp_valid;
    wire [127:0] aes_rsp_block;
    wire [3:0]   aes_rsp_tag;

    wire aes_key_valid = (state == ST_KEYLOAD) && aes_key_ready;
    wire need_h_req    = (state == ST_WAIT_H) && !h_req_sent;
    wire need_ej0_req  = (state == ST_STREAM) && !ej0_req_sent;
    wire need_ctr_req  = (state == ST_STREAM) && ej0_req_sent &&
                         ctr_more_r && !slot_busy[req_seq];

    wire         aes_req_valid = need_h_req || need_ej0_req || need_ctr_req;
    wire [127:0] aes_req_block = need_h_req   ? 128'd0 :
                                 need_ej0_req ? {r_nonce, 32'd1} :
                                                {r_nonce, ctr_val};
    wire [3:0]   aes_req_tag   = need_h_req   ? 4'he :
                                 need_ej0_req ? 4'hf :
                                                {1'b0, req_seq};

    aes_core #(.N_LANES(6)) u_aes (
        .clk(clk),
        .rst(rst),
        .key_valid(aes_key_valid),
        .key_is256(r_is256),
        .key_in(r_key),
        .key_ready(aes_key_ready),
        .key_done(aes_key_done),
        .req_valid(aes_req_valid),
        .req_ready(aes_req_ready),
        .req_block(aes_req_block),
        .req_tag(aes_req_tag),
        .rsp_valid(aes_rsp_valid),
        .rsp_block(aes_rsp_block),
        .rsp_tag(aes_rsp_tag),
        .block_done_pulse(aes_block_pulse)
    );

    // GHASH core instance
    wire         gh_blk_ready, gh_busy;
    wire [127:0] gh_out;
    wire         gh_init = (state == ST_IDLE) && cmd_valid;

    wire accept_aad  = (state == ST_STREAM) && !aad_done && in_valid && in_is_aad && gh_blk_ready;
    wire can_out     = !out_valid || out_ready;
    wire accept_data = (state == ST_STREAM) && aad_done && !data_done && in_valid && !in_is_aad &&
                       ks_ready[head_seq] && gh_blk_ready && can_out;
    wire send_len    = (state == ST_LEN_BLK) && gh_blk_ready && !gh_busy && ej0_done;

    wire [127:0] masked_in  = in_data & in_mask;
    wire [127:0] out_masked = (in_data ^ ks_buf[head_seq]) & in_mask;
    wire [127:0] ct_masked  = r_decrypt ? masked_in : out_masked;
    wire [127:0] len_block  = {45'd0, r_aad_len, 3'b000, 45'd0, r_data_len, 3'b000};

    wire         gh_blk_valid = accept_aad || accept_data || send_len;
    wire [127:0] gh_blk_in    = accept_aad  ? masked_in :
                                accept_data ? ct_masked :
                                              len_block;

    ghash_core #(.STEP_BITS(32)) u_ghash (
        .clk(clk),
        .rst(rst),
        .init(gh_init),
        .h_in(h_reg),
        .blk_valid(gh_blk_valid),
        .blk_ready(gh_blk_ready),
        .blk_in(gh_blk_in),
        .ghash_out(gh_out),
        .busy(gh_busy)
    );

    assign cmd_ready = (state == ST_IDLE);
    assign in_ready  = (state == ST_STREAM) &&
                       ((!aad_done && in_is_aad && gh_blk_ready) ||
                        (aad_done && !data_done && !in_is_aad && ks_ready[head_seq] && gh_blk_ready && can_out));

    wire [255:0] cmd_key_masked = cmd_is256 ? cmd_key : {cmd_key[255:128], 128'd0};
    wire h_cache_hit = h_valid && (h_is256 == cmd_is256) && (h_key == cmd_key_masked);
    wire [127:0] final_tag = gh_out ^ ej0_reg;

    always @(posedge clk) begin
        if (rst_r) begin
            state        <= ST_IDLE;
            h_valid      <= 1'b0;
            ej0_req_sent <= 1'b0;
            ej0_done     <= 1'b0;
            ctr_val      <= 32'd2;
            ctr_rem      <= 13'd0;
            ctr_more_r   <= 1'b0;
            req_seq      <= 3'd0;
            head_seq     <= 3'd0;
            slot_busy    <= 8'd0;
            ks_ready     <= 8'd0;
            aad_seen     <= 16'd0;
            data_seen    <= 16'd0;
            aad_done     <= 1'b0;
            data_done    <= 1'b0;
            h_req_sent   <= 1'b0;
            out_valid    <= 1'b0;
            done_valid   <= 1'b0;
            done_auth_ok <= 1'b0;
        end else begin
            done_valid <= 1'b0;
            if (out_valid && out_ready)
                out_valid <= 1'b0;

            // Capture AES responses in any active state
            if (aes_rsp_valid) begin
                if (aes_rsp_tag == 4'he) begin
                    h_reg   <= aes_rsp_block;
                    h_valid <= 1'b1;
                    h_is256 <= r_is256;
                    h_key   <= r_is256 ? r_key : {r_key[255:128], 128'd0};
                    state   <= ST_STREAM;
                end else if (aes_rsp_tag == 4'hf) begin
                    ej0_reg  <= aes_rsp_block;
                    ej0_done <= 1'b1;
                end else begin
                    ks_buf[aes_rsp_tag[2:0]]   <= aes_rsp_block;
                    ks_ready[aes_rsp_tag[2:0]] <= 1'b1;
                end
            end

            case (state)
                ST_IDLE: begin
                    if (cmd_valid) begin
                        r_decrypt    <= cmd_decrypt;
                        r_is256      <= cmd_is256;
                        r_key        <= cmd_key;
                        r_nonce      <= cmd_nonce;
                        r_aad_len    <= cmd_aad_len;
                        r_data_len   <= cmd_data_len;
                        r_exp_tag    <= cmd_exp_tag;
                        ej0_req_sent <= 1'b0;
                        ej0_done     <= 1'b0;
                        ctr_val      <= 32'd2;
                        ctr_rem      <= {1'b0, cmd_data_len[15:4]} + {12'd0, (|cmd_data_len[3:0])};
                        ctr_more_r   <= (cmd_data_len != 16'd0);
                        req_seq      <= 3'd0;
                        head_seq     <= 3'd0;
                        slot_busy    <= 8'd0;
                        ks_ready     <= 8'd0;
                        aad_seen     <= 16'd0;
                        data_seen    <= 16'd0;
                        aad_done     <= (cmd_aad_len == 16'd0);
                        data_done    <= (cmd_data_len == 16'd0);
                        h_req_sent   <= 1'b0;
                        if (h_cache_hit) begin
                            state <= ST_STREAM;
                        end else begin
                            h_valid <= 1'b0;
                            state   <= ST_KEYLOAD;
                        end
                    end
                end

                ST_KEYLOAD: begin
                    if (aes_key_done)
                        state <= ST_WAIT_H;
                end

                ST_WAIT_H: begin
                    if (need_h_req && aes_req_ready)
                        h_req_sent <= 1'b1;
                end

                ST_STREAM: begin
                    if (need_ej0_req && aes_req_ready) begin
                        ej0_req_sent <= 1'b1;
                    end else if (need_ctr_req && aes_req_ready) begin
                        slot_busy[req_seq] <= 1'b1;
                        ctr_val            <= ctr_val + 32'd1;
                        ctr_rem            <= ctr_rem - 13'd1;
                        ctr_more_r         <= (ctr_rem != 13'd1);
                        req_seq            <= req_seq + 3'd1;
                    end

                    if (accept_aad) begin
                        aad_seen <= aad_seen + {11'd0, in_bytes};
                        if ((aad_seen + {11'd0, in_bytes}) >= r_aad_len)
                            aad_done <= 1'b1;
                    end

                    if (accept_data) begin
                        out_valid          <= 1'b1;
                        out_data           <= out_masked;
                        out_bytes          <= in_bytes;
                        out_last           <= in_last || ((data_seen + {11'd0, in_bytes}) >= r_data_len);
                        ks_ready[head_seq] <= 1'b0;
                        slot_busy[head_seq]<= 1'b0;
                        head_seq           <= head_seq + 3'd1;
                        data_seen          <= data_seen + {11'd0, in_bytes};
                        if ((data_seen + {11'd0, in_bytes}) >= r_data_len)
                            data_done <= 1'b1;
                    end

                    if (aad_done && data_done)
                        state <= ST_LEN_BLK;
                end

                ST_LEN_BLK: begin
                    if (send_len)
                        state <= ST_WAIT_GH;
                end

                ST_WAIT_GH: begin
                    if (!gh_busy && can_out) begin
                        done_valid   <= 1'b1;
                        done_tag     <= final_tag;
                        done_auth_ok <= !r_decrypt || (final_tag == r_exp_tag);
                        state        <= ST_IDLE;
                    end
                end

                default: state <= ST_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
