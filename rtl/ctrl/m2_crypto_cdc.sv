// SPDX-License-Identifier: MIT
// Clock-domain crossing bridge for Milestone 2:
//   line_clk (156.25 MHz, m2_ctrl_regs) <-> crypto_clk (83.33 MHz, key_table + aead_engine)
// Uses toggle handshakes with 2-FF synchronizers for:
//   1. Key-table writes (512-slot BRAM)
//   2. 1-block KAT mailbox commands, AAD/data beats, output beat, and completion
//   3. Stat pulse counters (aes_blocks, chacha_blocks, auth_fail)
`timescale 1ns/1ps
`default_nettype none

module m2_crypto_cdc (
    // Line clock domain (156.25 MHz, m2_ctrl_regs side)
    input  wire         line_clk,
    input  wire         line_rst,
    input  wire         l_kt_wr_en,
    input  wire [8:0]   l_kt_wr_addr,
    input  wire         l_kt_wr_valid,
    input  wire         l_kt_wr_dir,
    input  wire [1:0]   l_kt_wr_alg,
    input  wire [255:0] l_kt_wr_key,
    input  wire         l_kat_cmd_valid,
    output wire         l_kat_cmd_ready,
    input  wire [8:0]   l_kat_cmd_key_id,
    input  wire         l_kat_cmd_decrypt,
    input  wire [95:0]  l_kat_cmd_nonce,
    input  wire [15:0]  l_kat_cmd_aad_len,
    input  wire [15:0]  l_kat_cmd_data_len,
    input  wire [127:0] l_kat_cmd_exp_tag,
    input  wire         l_kat_in_valid,
    output wire         l_kat_in_ready,
    input  wire [127:0] l_kat_in_data,
    input  wire [4:0]   l_kat_in_bytes,
    input  wire         l_kat_in_is_aad,
    input  wire         l_kat_in_last,
    output reg          l_kat_out_valid  = 1'b0,
    input  wire         l_kat_out_ready,
    output reg  [127:0] l_kat_out_data   = 128'd0,
    output reg          l_kat_done_valid = 1'b0,
    output reg  [127:0] l_kat_done_tag   = 128'd0,
    output reg          l_kat_done_auth_ok = 1'b0,
    output reg          l_aes_blk_pulse  = 1'b0,
    output reg          l_cc_blk_pulse   = 1'b0,
    output reg          l_auth_fail_pulse = 1'b0,

    // Crypto clock domain (83.33 MHz, key_table + aead_engine side)
    input  wire         crypto_clk,
    input  wire         crypto_rst,
    output reg          c_kt_wr_en    = 1'b0,
    output reg  [8:0]   c_kt_wr_addr  = 9'd0,
    output reg          c_kt_wr_valid = 1'b0,
    output reg          c_kt_wr_dir   = 1'b0,
    output reg  [1:0]   c_kt_wr_alg   = 2'd0,
    output reg  [255:0] c_kt_wr_key   = 256'd0,
    output reg          c_cmd_valid   = 1'b0,
    input  wire         c_cmd_ready,
    output reg  [8:0]   c_cmd_key_id  = 9'd0,
    output reg          c_cmd_decrypt = 1'b0,
    output reg  [95:0]  c_cmd_nonce   = 96'd0,
    output reg  [15:0]  c_cmd_aad_len = 16'd0,
    output reg  [15:0]  c_cmd_data_len = 16'd0,
    output reg  [127:0] c_cmd_exp_tag = 128'd0,
    output reg          c_in_valid    = 1'b0,
    input  wire         c_in_ready,
    output reg  [127:0] c_in_data     = 128'd0,
    output reg  [4:0]   c_in_bytes    = 5'd0,
    output reg          c_in_is_aad   = 1'b0,
    output reg          c_in_last     = 1'b0,
    input  wire         c_out_valid,
    output wire         c_out_ready,
    input  wire [127:0] c_out_data,
    input  wire         c_done_valid,
    input  wire [127:0] c_done_tag,
    input  wire         c_done_auth_ok,
    input  wire         c_aes_blk_pulse,
    input  wire         c_cc_blk_pulse,
    input  wire         c_auth_fail_pulse
);
    // Keep unused input lint-clean (m2_ctrl_regs always latches kat_out_data)
    wire _unused_ok = l_kat_out_ready & l_kat_in_is_aad & l_kat_in_last;

    // ------------------------------------------------------------------
    // 1. Key-table write toggle CDC (line_clk -> crypto_clk)
    // ------------------------------------------------------------------
    reg         kt_tog_l  = 1'b0;
    reg [8:0]   kt_addr_h = 9'd0;
    reg         kt_val_h  = 1'b0;
    reg         kt_dir_h  = 1'b0;
    reg [1:0]   kt_alg_h  = 2'd0;
    reg [255:0] kt_key_h  = 256'd0;
    (* keep = "true" *) reg [3:0] cap_kt_q = 4'd0;

    // Un-mergeable depth-3 local line_clk reset pipe
    reg [2:0] lrst_pipe = 3'b111;
    wire      lrst_r    = lrst_pipe[2];
    always @(posedge line_clk) lrst_pipe <= {lrst_pipe[1:0], line_rst};

    always @(posedge line_clk) begin
        if (lrst_r) begin
            kt_tog_l <= 1'b0;
            cap_kt_q <= 4'd0;
        end else begin
            cap_kt_q <= {4{l_kt_wr_en}};
            if (l_kt_wr_en) begin
                kt_addr_h <= l_kt_wr_addr;
                kt_val_h  <= l_kt_wr_valid;
                kt_dir_h  <= l_kt_wr_dir;
                kt_alg_h  <= l_kt_wr_alg;
            end
            if (cap_kt_q[0])
                kt_tog_l <= ~kt_tog_l;
        end
    end

    reg [2:0] kt_tog_sync = 3'b000;
    always @(posedge crypto_clk) begin
        if (crypto_rst) begin
            kt_tog_sync <= 3'b000;
            c_kt_wr_en  <= 1'b0;
        end else begin
            kt_tog_sync <= {kt_tog_sync[1:0], kt_tog_l};
            c_kt_wr_en  <= 1'b0;
            if (kt_tog_sync[2] ^ kt_tog_sync[1]) begin
                c_kt_wr_en    <= 1'b1;
                c_kt_wr_addr  <= kt_addr_h;
                c_kt_wr_valid <= kt_val_h;
                c_kt_wr_dir   <= kt_dir_h;
                c_kt_wr_alg   <= kt_alg_h;
                c_kt_wr_key   <= kt_key_h;
            end
        end
    end

    // ------------------------------------------------------------------
    // 2. KAT mailbox toggle handshake CDC
    // ------------------------------------------------------------------
    localparam [2:0] L_IDLE   = 3'd0,
                     L_GET_IN = 3'd1,
                     L_WAIT   = 3'd2,
                     L_OUT    = 3'd3,
                     L_DONE   = 3'd4,
                     L_ARM    = 3'd5;

    reg [2:0]   lstate      = L_IDLE;
    reg         req_tog_l   = 1'b0;
    reg [8:0]   h_key_id    = 9'd0;
    reg         h_decrypt   = 1'b0;
    reg [95:0]  h_nonce     = 96'd0;
    reg [15:0]  h_aad_len   = 16'd0;
    reg [15:0]  h_data_len  = 16'd0;
    reg [127:0] h_exp_tag   = 128'd0;
    reg         h_has_aad   = 1'b0;
    reg         h_has_data  = 1'b0;
    reg         l_need_aad  = 1'b0;
    reg         l_need_data = 1'b0;
    reg [127:0] h_aad_data  = 128'd0;
    reg [4:0]   h_aad_bytes = 5'd0;
    reg [127:0] h_din_data  = 128'd0;
    reg [4:0]   h_din_bytes = 5'd0;

    reg         rsp_tog_c    = 1'b0;
    reg [127:0] h_out_data   = 128'd0;
    reg [127:0] h_done_tag   = 128'd0;
    reg         h_done_ok    = 1'b0;
    reg         h_out_seen   = 1'b0;

    reg [2:0]   rsp_sync_l = 3'b000;
    reg [127:0] in_data_r  = 128'd0;
    (* keep = "true" *) reg [3:0] cap_cmd_q = 4'd0;
    (* keep = "true" *) reg [3:0] cap_aad_q = 4'd0;
    (* keep = "true" *) reg [3:0] cap_din_q = 4'd0;

    assign l_kat_cmd_ready = (lstate == L_IDLE);
    assign l_kat_in_ready  = (lstate == L_GET_IN);

    // Reset-free wide holding-register captures (lrst_r never gates data .CE)
    always @(posedge line_clk) begin
        in_data_r <= l_kat_in_data;
        if (cap_kt_q[0])  kt_key_h[63:0]     <= l_kt_wr_key[63:0];
        if (cap_kt_q[1])  kt_key_h[127:64]   <= l_kt_wr_key[127:64];
        if (cap_kt_q[2])  kt_key_h[191:128]  <= l_kt_wr_key[191:128];
        if (cap_kt_q[3])  kt_key_h[255:192]  <= l_kt_wr_key[255:192];
        if (cap_cmd_q[0]) h_nonce[47:0]      <= l_kat_cmd_nonce[47:0];
        if (cap_cmd_q[1]) h_nonce[95:48]     <= l_kat_cmd_nonce[95:48];
        if (cap_cmd_q[2]) h_exp_tag[63:0]    <= l_kat_cmd_exp_tag[63:0];
        if (cap_cmd_q[3]) h_exp_tag[127:64]  <= l_kat_cmd_exp_tag[127:64];
        if (cap_aad_q[0]) h_aad_data[31:0]   <= in_data_r[31:0];
        if (cap_aad_q[1]) h_aad_data[63:32]  <= in_data_r[63:32];
        if (cap_aad_q[2]) h_aad_data[95:64]  <= in_data_r[95:64];
        if (cap_aad_q[3]) h_aad_data[127:96] <= in_data_r[127:96];
        if (cap_din_q[0]) h_din_data[31:0]   <= in_data_r[31:0];
        if (cap_din_q[1]) h_din_data[63:32]  <= in_data_r[63:32];
        if (cap_din_q[2]) h_din_data[95:64]  <= in_data_r[95:64];
        if (cap_din_q[3]) h_din_data[127:96] <= in_data_r[127:96];
    end

    always @(posedge line_clk) begin
        if (lrst_r) begin
            lstate             <= L_IDLE;
            req_tog_l          <= 1'b0;
            rsp_sync_l         <= 3'b000;
            l_kat_out_valid    <= 1'b0;
            l_kat_done_valid   <= 1'b0;
            l_kat_done_auth_ok <= 1'b0;
            l_need_aad         <= 1'b0;
            l_need_data        <= 1'b0;
            h_has_aad          <= 1'b0;
            h_has_data         <= 1'b0;
            cap_cmd_q          <= 4'd0;
            cap_aad_q          <= 4'd0;
            cap_din_q          <= 4'd0;
        end else begin
            rsp_sync_l       <= {rsp_sync_l[1:0], rsp_tog_c};
            l_kat_out_valid  <= 1'b0;
            l_kat_done_valid <= 1'b0;
            cap_cmd_q        <= 4'd0;
            cap_aad_q        <= 4'd0;
            cap_din_q        <= 4'd0;

            case (lstate)
                L_IDLE: begin
                    if (l_kat_cmd_valid) begin
                        h_key_id    <= l_kat_cmd_key_id;
                        h_decrypt   <= l_kat_cmd_decrypt;
                        h_aad_len   <= l_kat_cmd_aad_len;
                        h_data_len  <= l_kat_cmd_data_len;
                        h_has_aad   <= (l_kat_cmd_aad_len  != 16'd0);
                        h_has_data  <= (l_kat_cmd_data_len != 16'd0);
                        l_need_aad  <= (l_kat_cmd_aad_len  != 16'd0);
                        l_need_data <= (l_kat_cmd_data_len != 16'd0);
                        cap_cmd_q   <= 4'b1111;
                        if (l_kat_cmd_aad_len != 16'd0 || l_kat_cmd_data_len != 16'd0)
                            lstate <= L_GET_IN;
                        else
                            lstate <= L_ARM;
                    end
                end

                L_GET_IN: begin
                    if (l_kat_in_valid) begin
                        if (l_need_aad) begin
                            cap_aad_q   <= 4'b1111;
                            h_aad_bytes <= l_kat_in_bytes;
                            l_need_aad  <= 1'b0;
                            if (!l_need_data)
                                lstate <= L_ARM;
                        end else if (l_need_data) begin
                            cap_din_q   <= 4'b1111;
                            h_din_bytes <= l_kat_in_bytes;
                            l_need_data <= 1'b0;
                            lstate      <= L_ARM;
                        end
                    end
                end

                L_ARM: begin
                    req_tog_l <= ~req_tog_l;
                    lstate    <= L_WAIT;
                end

                L_WAIT: begin
                    if (rsp_sync_l[2] ^ rsp_sync_l[1]) begin
                        if (h_out_seen)
                            lstate <= L_OUT;
                        else
                            lstate <= L_DONE;
                    end
                end

                L_OUT: begin
                    l_kat_out_valid <= 1'b1;
                    l_kat_out_data  <= h_out_data;
                    lstate          <= L_DONE;
                end

                L_DONE: begin
                    l_kat_done_valid   <= 1'b1;
                    l_kat_done_tag     <= h_done_tag;
                    l_kat_done_auth_ok <= h_done_ok;
                    lstate             <= L_IDLE;
                end

                default: lstate <= L_IDLE;
            endcase
        end
    end

    localparam [2:0] C_IDLE = 3'd0,
                     C_CMD  = 3'd1,
                     C_AAD  = 3'd2,
                     C_DATA = 3'd3,
                     C_WAIT = 3'd4;

    reg [2:0] cstate     = C_IDLE;
    reg [2:0] req_sync_c = 3'b000;
    assign c_out_ready   = 1'b1;

    always @(posedge crypto_clk) begin
        if (crypto_rst) begin
            cstate      <= C_IDLE;
            req_sync_c  <= 3'b000;
            rsp_tog_c   <= 1'b0;
            c_cmd_valid <= 1'b0;
            c_in_valid  <= 1'b0;
            h_out_seen  <= 1'b0;
        end else begin
            req_sync_c <= {req_sync_c[1:0], req_tog_l};
            if (c_out_valid) begin
                h_out_data <= c_out_data;
                h_out_seen <= 1'b1;
            end
            case (cstate)
                C_IDLE: begin
                    c_cmd_valid <= 1'b0;
                    c_in_valid  <= 1'b0;
                    if (req_sync_c[2] ^ req_sync_c[1]) begin
                        c_cmd_valid    <= 1'b1;
                        c_cmd_key_id   <= h_key_id;
                        c_cmd_decrypt  <= h_decrypt;
                        c_cmd_nonce    <= h_nonce;
                        c_cmd_aad_len  <= h_aad_len;
                        c_cmd_data_len <= h_data_len;
                        c_cmd_exp_tag  <= h_exp_tag;
                        h_out_seen     <= 1'b0;
                        cstate         <= C_CMD;
                    end
                end

                C_CMD: begin
                    if (c_cmd_valid && c_cmd_ready) begin
                        c_cmd_valid <= 1'b0;
                        if (h_has_aad) begin
                            c_in_valid  <= 1'b1;
                            c_in_data   <= h_aad_data;
                            c_in_bytes  <= h_aad_bytes;
                            c_in_is_aad <= 1'b1;
                            c_in_last   <= !h_has_data;
                            cstate      <= C_AAD;
                        end else if (h_has_data) begin
                            c_in_valid  <= 1'b1;
                            c_in_data   <= h_din_data;
                            c_in_bytes  <= h_din_bytes;
                            c_in_is_aad <= 1'b0;
                            c_in_last   <= 1'b1;
                            cstate      <= C_DATA;
                        end else begin
                            cstate <= C_WAIT;
                        end
                    end
                end

                C_AAD: begin
                    if (c_done_valid) begin
                        c_in_valid <= 1'b0;
                        h_done_tag <= c_done_tag;
                        h_done_ok  <= c_done_auth_ok;
                        rsp_tog_c  <= ~rsp_tog_c;
                        cstate     <= C_IDLE;
                    end else if (c_in_valid && c_in_ready) begin
                        if (h_has_data) begin
                            c_in_valid  <= 1'b1;
                            c_in_data   <= h_din_data;
                            c_in_bytes  <= h_din_bytes;
                            c_in_is_aad <= 1'b0;
                            c_in_last   <= 1'b1;
                            cstate      <= C_DATA;
                        end else begin
                            c_in_valid <= 1'b0;
                            cstate     <= C_WAIT;
                        end
                    end
                end

                C_DATA: begin
                    if (c_done_valid) begin
                        c_in_valid <= 1'b0;
                        h_done_tag <= c_done_tag;
                        h_done_ok  <= c_done_auth_ok;
                        rsp_tog_c  <= ~rsp_tog_c;
                        cstate     <= C_IDLE;
                    end else if (c_in_valid && c_in_ready) begin
                        c_in_valid <= 1'b0;
                        cstate     <= C_WAIT;
                    end
                end

                C_WAIT: begin
                    if (c_done_valid) begin
                        h_done_tag <= c_done_tag;
                        h_done_ok  <= c_done_auth_ok;
                        rsp_tog_c  <= ~rsp_tog_c;
                        cstate     <= C_IDLE;
                    end
                end

                default: cstate <= C_IDLE;
            endcase
        end
    end

    // ------------------------------------------------------------------
    // 3. Stats pulse toggle CDC (crypto_clk -> line_clk)
    // ------------------------------------------------------------------
    reg aes_tog_c = 1'b0, cc_tog_c = 1'b0, af_tog_c = 1'b0;
    always @(posedge crypto_clk) begin
        if (crypto_rst) begin
            aes_tog_c <= 1'b0;
            cc_tog_c  <= 1'b0;
            af_tog_c  <= 1'b0;
        end else begin
            if (c_aes_blk_pulse)   aes_tog_c <= ~aes_tog_c;
            if (c_cc_blk_pulse)    cc_tog_c  <= ~cc_tog_c;
            if (c_auth_fail_pulse) af_tog_c  <= ~af_tog_c;
        end
    end

    reg [2:0] aes_sync_l = 3'b000, cc_sync_l = 3'b000, af_sync_l = 3'b000;
    always @(posedge line_clk) begin
        if (line_rst) begin
            aes_sync_l        <= 3'b000;
            cc_sync_l         <= 3'b000;
            af_sync_l         <= 3'b000;
            l_aes_blk_pulse   <= 1'b0;
            l_cc_blk_pulse    <= 1'b0;
            l_auth_fail_pulse <= 1'b0;
        end else begin
            aes_sync_l        <= {aes_sync_l[1:0], aes_tog_c};
            cc_sync_l         <= {cc_sync_l[1:0],  cc_tog_c};
            af_sync_l         <= {af_sync_l[1:0],  af_tog_c};
            l_aes_blk_pulse   <= aes_sync_l[2] ^ aes_sync_l[1];
            l_cc_blk_pulse    <= cc_sync_l[2]  ^ cc_sync_l[1];
            l_auth_fail_pulse <= af_sync_l[2]  ^ af_sync_l[1];
        end
    end
endmodule

`default_nettype wire
