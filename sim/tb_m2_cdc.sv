// SPDX-License-Identifier: MIT
// Dual-clock async CDC testbench: line_clk=156.25 MHz <-> crypto_clk=83.33 MHz
// Verifies key_table writes, AES-128-GCM (ENC + bad-tag reject),
// ChaCha20-Poly1305 (ENC), and stats counter pulses across m2_crypto_cdc.
`timescale 100ps/1ps
`default_nettype none

module tb_m2_cdc;
    reg line_clk   = 1'b0;
    reg crypto_clk = 1'b0;
    always #32 line_clk   <= ~line_clk;  // 156.25 MHz (6.4 ns)
    always #60 crypto_clk <= ~crypto_clk;//  83.33 MHz (12.0 ns)

    reg line_rst   = 1'b1;
    reg crypto_rst = 1'b1;

    reg         reg_we    = 1'b0;
    reg  [15:0] reg_addr  = 16'd0;
    reg  [31:0] reg_wdata = 32'd0;
    wire [31:0] reg_rdata;
    wire        loopback_en, swap_mac_en;

    wire         l_kt_wr_en, l_kt_wr_valid, l_kt_wr_dir;
    wire [8:0]   l_kt_wr_addr;
    wire [1:0]   l_kt_wr_alg;
    wire [255:0] l_kt_wr_key;
    wire         l_kat_cmd_valid, l_kat_cmd_ready, l_kat_cmd_decrypt;
    wire [8:0]   l_kat_cmd_key_id;
    wire [95:0]  l_kat_cmd_nonce;
    wire [15:0]  l_kat_cmd_aad_len, l_kat_cmd_data_len;
    wire [127:0] l_kat_cmd_exp_tag, l_kat_in_data, l_kat_out_data, l_kat_done_tag;
    wire         l_kat_in_valid, l_kat_in_ready, l_kat_in_is_aad, l_kat_in_last;
    wire [4:0]   l_kat_in_bytes;
    wire         l_kat_out_valid, l_kat_out_ready;
    wire         l_kat_done_valid, l_kat_done_auth_ok;
    wire         l_aes_blk_pulse, l_cc_blk_pulse, l_auth_fail_pulse;

    wire         c_kt_wr_en, c_kt_wr_valid, c_kt_wr_dir;
    wire [8:0]   c_kt_wr_addr, c_kt_rd_addr;
    wire [1:0]   c_kt_wr_alg, c_kt_rd_alg;
    wire [255:0] c_kt_wr_key, c_kt_rd_key;
    wire         c_kt_rd_en, c_kt_rd_valid, c_kt_rd_dir;
    wire         c_cmd_valid, c_cmd_ready, c_cmd_decrypt;
    wire [8:0]   c_cmd_key_id;
    wire [95:0]  c_cmd_nonce;
    wire [15:0]  c_cmd_aad_len, c_cmd_data_len;
    wire [127:0] c_cmd_exp_tag, c_in_data, c_out_data, c_done_tag;
    wire         c_in_valid, c_in_ready, c_in_is_aad, c_in_last;
    wire [4:0]   c_in_bytes, c_out_bytes;
    wire         c_out_valid, c_out_ready, c_out_last;
    wire         c_done_valid, c_done_auth_ok;
    wire         c_aes_blk_pulse, c_cc_blk_pulse, c_auth_fail_pulse;

    wire unused_ok = loopback_en & swap_mac_en & c_out_last & (|c_out_bytes);

    m2_ctrl_regs u_regs (
        .clk(line_clk), .rst(line_rst),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .gtp_link(1'b1), .rx_fifo_ovf_inc(1'b0), .tx_fifo_ovf_inc(1'b0),
        .rx_frames_inc(1'b0), .tx_frames_inc(1'b0), .crc_err_inc(1'b0), .ctrl_frames_inc(1'b0),
        .aes_block_inc(l_aes_blk_pulse), .chacha_block_inc(l_cc_blk_pulse),
        .auth_fail_inc(l_auth_fail_pulse),
        .kt_wr_en(l_kt_wr_en), .kt_wr_addr(l_kt_wr_addr), .kt_wr_valid(l_kt_wr_valid),
        .kt_wr_dir(l_kt_wr_dir), .kt_wr_alg(l_kt_wr_alg), .kt_wr_key(l_kt_wr_key),
        .kat_cmd_valid(l_kat_cmd_valid), .kat_cmd_ready(l_kat_cmd_ready),
        .kat_cmd_key_id(l_kat_cmd_key_id), .kat_cmd_decrypt(l_kat_cmd_decrypt),
        .kat_cmd_nonce(l_kat_cmd_nonce), .kat_cmd_aad_len(l_kat_cmd_aad_len),
        .kat_cmd_data_len(l_kat_cmd_data_len), .kat_cmd_exp_tag(l_kat_cmd_exp_tag),
        .kat_in_valid(l_kat_in_valid), .kat_in_ready(l_kat_in_ready),
        .kat_in_data(l_kat_in_data), .kat_in_bytes(l_kat_in_bytes),
        .kat_in_is_aad(l_kat_in_is_aad), .kat_in_last(l_kat_in_last),
        .kat_out_valid(l_kat_out_valid), .kat_out_ready(l_kat_out_ready),
        .kat_out_data(l_kat_out_data),
        .kat_done_valid(l_kat_done_valid), .kat_done_tag(l_kat_done_tag),
        .kat_done_auth_ok(l_kat_done_auth_ok)
    );

    m2_crypto_cdc u_cdc (
        .line_clk(line_clk), .line_rst(line_rst),
        .l_kt_wr_en(l_kt_wr_en), .l_kt_wr_addr(l_kt_wr_addr), .l_kt_wr_valid(l_kt_wr_valid),
        .l_kt_wr_dir(l_kt_wr_dir), .l_kt_wr_alg(l_kt_wr_alg), .l_kt_wr_key(l_kt_wr_key),
        .l_kat_cmd_valid(l_kat_cmd_valid), .l_kat_cmd_ready(l_kat_cmd_ready),
        .l_kat_cmd_key_id(l_kat_cmd_key_id), .l_kat_cmd_decrypt(l_kat_cmd_decrypt),
        .l_kat_cmd_nonce(l_kat_cmd_nonce), .l_kat_cmd_aad_len(l_kat_cmd_aad_len),
        .l_kat_cmd_data_len(l_kat_cmd_data_len), .l_kat_cmd_exp_tag(l_kat_cmd_exp_tag),
        .l_kat_in_valid(l_kat_in_valid), .l_kat_in_ready(l_kat_in_ready),
        .l_kat_in_data(l_kat_in_data), .l_kat_in_bytes(l_kat_in_bytes),
        .l_kat_in_is_aad(l_kat_in_is_aad), .l_kat_in_last(l_kat_in_last),
        .l_kat_out_valid(l_kat_out_valid), .l_kat_out_ready(l_kat_out_ready),
        .l_kat_out_data(l_kat_out_data),
        .l_kat_done_valid(l_kat_done_valid), .l_kat_done_tag(l_kat_done_tag),
        .l_kat_done_auth_ok(l_kat_done_auth_ok),
        .l_aes_blk_pulse(l_aes_blk_pulse), .l_cc_blk_pulse(l_cc_blk_pulse),
        .l_auth_fail_pulse(l_auth_fail_pulse),
        .crypto_clk(crypto_clk), .crypto_rst(crypto_rst),
        .c_kt_wr_en(c_kt_wr_en), .c_kt_wr_addr(c_kt_wr_addr), .c_kt_wr_valid(c_kt_wr_valid),
        .c_kt_wr_dir(c_kt_wr_dir), .c_kt_wr_alg(c_kt_wr_alg), .c_kt_wr_key(c_kt_wr_key),
        .c_cmd_valid(c_cmd_valid), .c_cmd_ready(c_cmd_ready),
        .c_cmd_key_id(c_cmd_key_id), .c_cmd_decrypt(c_cmd_decrypt),
        .c_cmd_nonce(c_cmd_nonce), .c_cmd_aad_len(c_cmd_aad_len),
        .c_cmd_data_len(c_cmd_data_len), .c_cmd_exp_tag(c_cmd_exp_tag),
        .c_in_valid(c_in_valid), .c_in_ready(c_in_ready),
        .c_in_data(c_in_data), .c_in_bytes(c_in_bytes),
        .c_in_is_aad(c_in_is_aad), .c_in_last(c_in_last),
        .c_out_valid(c_out_valid), .c_out_ready(c_out_ready),
        .c_out_data(c_out_data),
        .c_done_valid(c_done_valid), .c_done_tag(c_done_tag),
        .c_done_auth_ok(c_done_auth_ok),
        .c_aes_blk_pulse(c_aes_blk_pulse), .c_cc_blk_pulse(c_cc_blk_pulse),
        .c_auth_fail_pulse(c_auth_fail_pulse)
    );

    key_table u_kt (
        .clk(crypto_clk),
        .wr_en(c_kt_wr_en), .wr_addr(c_kt_wr_addr), .wr_valid(c_kt_wr_valid),
        .wr_dir(c_kt_wr_dir), .wr_alg(c_kt_wr_alg), .wr_key(c_kt_wr_key),
        .rd_en(c_kt_rd_en), .rd_addr(c_kt_rd_addr), .rd_valid(c_kt_rd_valid),
        .rd_dir(c_kt_rd_dir), .rd_alg(c_kt_rd_alg), .rd_key(c_kt_rd_key)
    );

    aead_engine u_eng (
        .clk(crypto_clk), .rst(crypto_rst),
        .kt_rd_en(c_kt_rd_en), .kt_rd_addr(c_kt_rd_addr), .kt_rd_valid(c_kt_rd_valid),
        .kt_rd_dir(c_kt_rd_dir), .kt_rd_alg(c_kt_rd_alg), .kt_rd_key(c_kt_rd_key),
        .cmd_valid(c_cmd_valid), .cmd_ready(c_cmd_ready),
        .cmd_key_id(c_cmd_key_id), .cmd_decrypt(c_cmd_decrypt),
        .cmd_nonce(c_cmd_nonce), .cmd_aad_len(c_cmd_aad_len),
        .cmd_data_len(c_cmd_data_len), .cmd_exp_tag(c_cmd_exp_tag),
        .in_valid(c_in_valid), .in_ready(c_in_ready),
        .in_data(c_in_data), .in_bytes(c_in_bytes),
        .in_is_aad(c_in_is_aad), .in_last(c_in_last),
        .out_valid(c_out_valid), .out_ready(c_out_ready),
        .out_data(c_out_data), .out_bytes(c_out_bytes), .out_last(c_out_last),
        .done_valid(c_done_valid), .done_tag(c_done_tag),
        .done_auth_ok(c_done_auth_ok),
        .aes_block_pulse(c_aes_blk_pulse),
        .chacha_block_pulse(c_cc_blk_pulse),
        .auth_fail_pulse(c_auth_fail_pulse)
    );

    integer errors = 0;

    task automatic reg_wr(input [15:0] a, input [31:0] v);
        begin
            @(negedge line_clk);
            reg_we = 1'b1; reg_addr = a; reg_wdata = v;
            @(posedge line_clk);
            @(negedge line_clk);
            reg_we = 1'b0;
        end
    endtask

    task automatic reg_rd(input [15:0] a, output [31:0] v);
        begin
            @(posedge line_clk);
            reg_we = 1'b0; reg_addr = a;
            @(posedge line_clk);
            @(posedge line_clk);
            v = reg_rdata;
        end
    endtask

    task automatic load_key(input [8:0] slot, input [1:0] alg, input [255:0] k);
        integer wi;
        begin
            for (wi = 0; wi < 8; wi = wi + 1)
                reg_wr(16'h0100 + wi[15:0]*16'd4, k[255 - wi*32 -: 32]);
            reg_wr(16'h0120, {1'b1, 18'd0, 1'b1, 1'b0, alg, slot});
            repeat (12) @(posedge line_clk); // allow toggle CDC to land in crypto_clk
        end
    endtask

    task automatic run_kat(
        input [8:0]   slot,
        input         dec,
        input [95:0]  nonce,
        input [4:0]   aad_len,
        input [127:0] aad,
        input [4:0]   data_len,
        input [127:0] din,
        input [127:0] exp_tag,
        output [127:0] dout,
        output [127:0] tag_out,
        output         auth_ok
    );
        /* verilator lint_off UNUSEDSIGNAL */
        reg [31:0] st;
        /* verilator lint_on UNUSEDSIGNAL */
        reg [31:0] tmp;
        integer wi, to;
        begin
            reg_wr(16'h0204, nonce[95:64]);
            reg_wr(16'h0208, nonce[63:32]);
            reg_wr(16'h020c, nonce[31:0]);
            for (wi = 0; wi < 4; wi = wi + 1) begin
                reg_wr(16'h0210 + wi[15:0]*16'd4, aad[127 - wi*32 -: 32]);
                reg_wr(16'h0220 + wi[15:0]*16'd4, din[127 - wi*32 -: 32]);
                reg_wr(16'h0230 + wi[15:0]*16'd4, exp_tag[127 - wi*32 -: 32]);
            end
            reg_wr(16'h0200, {1'b1, 19'd0, (data_len != 5'd0), (aad_len != 5'd0), dec, slot});
            st = 32'd0; to = 0;
            while (!st[1] && to < 2000) begin
                reg_rd(16'h0260, st);
                to = to + 1;
            end
            if (!st[1]) begin
                $display("FAIL: CDC mailbox timeout (slot=%0d dec=%0d)", slot, dec);
                errors = errors + 1;
            end
            auth_ok = st[2];
            for (wi = 0; wi < 4; wi = wi + 1) begin
                reg_rd(16'h0240 + wi[15:0]*16'd4, tmp);
                dout[127 - wi*32 -: 32] = tmp;
                reg_rd(16'h0250 + wi[15:0]*16'd4, tmp);
                tag_out[127 - wi*32 -: 32] = tmp;
            end
        end
    endtask

    reg [127:0] dout, tag_out;
    reg         ok;
    reg [31:0]  cnt_aes, cnt_cc, cnt_af;

    initial begin
        repeat (10) @(posedge line_clk);
        line_rst   = 1'b0;
        crypto_rst = 1'b0;
        repeat (10) @(posedge line_clk);

        // Load AES-128 key into slot 0 and ChaCha20 key into slot 511
        load_key(9'd0,   2'd0, {128'hfeffe9928665731c6d6a8f9467308308, 128'd0});
        load_key(9'd511, 2'd2, 256'h808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f);

        // 1. AES-128-GCM ENC via CDC
        run_kat(9'd0, 1'b0, 96'hcafebabefacedbaddecaf888, 5'd16,
                128'hfeedfacedeadbeeffeedfacedeadbeef, 5'd16,
                128'hd9313225f88406e5a55909c5aff5269a, 128'd0, dout, tag_out, ok);
        if (dout !== 128'h42831ec2217774244b7221b784d0d49c ||
            tag_out !== 128'h803a17709e281bcbd7e920f13cf41505 || !ok) begin
            $display("FAIL: CDC AES-128-GCM ENC dout=%h tag=%h ok=%b", dout, tag_out, ok);
            errors = errors + 1;
        end else $display("PASS: CDC AES-128-GCM ENC (slot 0)");

        // 2. AES-128-GCM bad-tag reject via CDC
        run_kat(9'd0, 1'b1, 96'hcafebabefacedbaddecaf888, 5'd16,
                128'hfeedfacedeadbeeffeedfacedeadbeef, 5'd16,
                128'h42831ec2217774244b7221b784d0d49c,
                128'h803a17709e281bcbd7e920f13cf41504, dout, tag_out, ok);
        if (ok) begin
            $display("FAIL: CDC AES-128-GCM bad-tag accepted!");
            errors = errors + 1;
        end else $display("PASS: CDC AES-128-GCM bad-tag rejected");

        // 3. ChaCha20-Poly1305 ENC via CDC
        run_kat(9'd511, 1'b0, 96'h070000004041424344454647, 5'd16,
                128'h50515253c0c1c2c3c4c5c6c700010203, 5'd16,
                128'h4c616469657320616e642047656e746c, 128'd0, dout, tag_out, ok);
        if (dout !== 128'hd31a8d34648e60db7b86afbc53ef7ec2 ||
            tag_out !== 128'h33b803540ffd53e09cd424017652294e || !ok) begin
            $display("FAIL: CDC ChaCha20-Poly1305 ENC dout=%h tag=%h ok=%b", dout, tag_out, ok);
            errors = errors + 1;
        end else $display("PASS: CDC ChaCha20-Poly1305 ENC (slot 511)");

        repeat (20) @(posedge line_clk);
        reg_rd(16'h0024, cnt_aes);
        reg_rd(16'h0028, cnt_cc);
        reg_rd(16'h002c, cnt_af);
        $display("CDC STAT: REG_AES_BLOCKS=%0d REG_CHACHA_BLOCKS=%0d REG_AUTH_FAIL=%0d", cnt_aes, cnt_cc, cnt_af);
        if (cnt_aes == 32'd0 || cnt_cc == 32'd0 || cnt_af != 32'd1) begin
            $display("FAIL: CDC stat counters mismatch");
            errors = errors + 1;
        end

        if (errors == 0)
            $display("ALL M2 DUAL-CLOCK CDC TESTS PASSED (0 errors)");
        else
            $fatal(1, "M2 CDC TESTS FAILED (%0d errors)", errors);
        $finish;
    end
endmodule

`default_nettype wire
