// SPDX-License-Identifier: MIT
// End-to-end Milestone 2 testbench:
// - Loads AES-128 (slot 0), AES-256 (slot 7), ChaCha20-Poly1305 (slot 511)
//   via m2_ctrl_regs (0x0100..0x0120).
// - Runs hardware KAT mailbox (0x0200..0x0260) on AES-128-GCM and ChaCha20-Poly1305.
// - Tests invalid slot rejection (slot 123) and checks stat counters & CRYPTO_CAP.
// - Also measures back-to-back streaming throughput @ 156.25 MHz for 1440B.
`timescale 1ns/1ps
`default_nettype none

module tb_m2_aead;
    reg clk = 1'b0;
    always #4 clk <= ~clk;
    reg rst = 1'b1;

    reg         reg_we    = 1'b0;
    reg  [15:0] reg_addr  = 16'd0;
    reg  [31:0] reg_wdata = 32'd0;
    wire [31:0] reg_rdata;
    wire        loopback_en, swap_mac_en;

    wire        kt_wr_en, kt_wr_valid, kt_wr_dir;
    wire [8:0]  kt_wr_addr, kt_rd_addr;
    wire [1:0]  kt_wr_alg, kt_rd_alg;
    wire [255:0] kt_wr_key, kt_rd_key;
    wire        kt_rd_en, kt_rd_valid, kt_rd_dir;

    wire        kat_cmd_valid, kat_cmd_ready, kat_cmd_decrypt;
    wire [8:0]  kat_cmd_key_id;
    wire [95:0] kat_cmd_nonce;
    wire [15:0] kat_cmd_aad_len, kat_cmd_data_len;
    wire [127:0] kat_cmd_exp_tag, kat_in_data, kat_out_data, kat_done_tag;
    wire        kat_in_valid, kat_in_ready, kat_in_is_aad, kat_in_last;
    wire [4:0]  kat_in_bytes, kat_out_bytes;
    wire        kat_out_valid, kat_out_ready, kat_out_last;
    wire        kat_done_valid, kat_done_auth_ok;
    wire        aes_blk_pulse, cc_blk_pulse, auth_fail_pulse;

    // Multiplex aead_engine between mailbox (normal) and streaming throughput test
    reg         use_ext = 1'b0;
    reg         ext_cmd_valid = 1'b0;
    reg [8:0]   ext_cmd_key_id = 9'd0;
    reg [95:0]  ext_cmd_nonce  = 96'd0;
    reg [15:0]  ext_cmd_aad_len = 16'd0, ext_cmd_data_len = 16'd0;
    reg         ext_in_valid = 1'b0;
    reg [127:0] ext_in_data = 128'd0;
    reg [4:0]   ext_in_bytes = 5'd16;
    reg         ext_in_is_aad = 1'b0, ext_in_last = 1'b0;

    wire        e_cmd_valid   = use_ext ? ext_cmd_valid   : kat_cmd_valid;
    wire [8:0]  e_cmd_key_id  = use_ext ? ext_cmd_key_id  : kat_cmd_key_id;
    wire        e_cmd_decrypt = use_ext ? 1'b0            : kat_cmd_decrypt;
    wire [95:0] e_cmd_nonce   = use_ext ? ext_cmd_nonce   : kat_cmd_nonce;
    wire [15:0] e_cmd_aad_len = use_ext ? ext_cmd_aad_len : kat_cmd_aad_len;
    wire [15:0] e_cmd_data_len= use_ext ? ext_cmd_data_len: kat_cmd_data_len;
    wire [127:0] e_cmd_exp_tag= use_ext ? 128'd0          : kat_cmd_exp_tag;
    wire        e_in_valid    = use_ext ? ext_in_valid    : kat_in_valid;
    wire [127:0] e_in_data    = use_ext ? ext_in_data     : kat_in_data;
    wire [4:0]  e_in_bytes    = use_ext ? ext_in_bytes    : kat_in_bytes;
    wire        e_in_is_aad   = use_ext ? ext_in_is_aad   : kat_in_is_aad;
    wire        e_in_last     = use_ext ? ext_in_last     : kat_in_last;
    wire        e_out_ready   = use_ext ? 1'b1            : kat_out_ready;

    m2_ctrl_regs u_regs (
        .clk(clk), .rst(rst),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .gtp_link(1'b1), .rx_fifo_ovf_inc(1'b0), .tx_fifo_ovf_inc(1'b0),
        .rx_frames_inc(1'b0), .tx_frames_inc(1'b0), .crc_err_inc(1'b0), .ctrl_frames_inc(1'b0),
        .aes_block_inc(aes_blk_pulse), .chacha_block_inc(cc_blk_pulse), .auth_fail_inc(auth_fail_pulse),
        .kt_wr_en(kt_wr_en), .kt_wr_addr(kt_wr_addr), .kt_wr_valid(kt_wr_valid),
        .kt_wr_dir(kt_wr_dir), .kt_wr_alg(kt_wr_alg), .kt_wr_key(kt_wr_key),
        .kat_cmd_valid(kat_cmd_valid), .kat_cmd_ready(kat_cmd_ready),
        .kat_cmd_key_id(kat_cmd_key_id), .kat_cmd_decrypt(kat_cmd_decrypt),
        .kat_cmd_nonce(kat_cmd_nonce), .kat_cmd_aad_len(kat_cmd_aad_len),
        .kat_cmd_data_len(kat_cmd_data_len), .kat_cmd_exp_tag(kat_cmd_exp_tag),
        .kat_in_valid(kat_in_valid), .kat_in_ready(kat_in_ready),
        .kat_in_data(kat_in_data), .kat_in_bytes(kat_in_bytes),
        .kat_in_is_aad(kat_in_is_aad), .kat_in_last(kat_in_last),
        .kat_out_valid(kat_out_valid), .kat_out_ready(kat_out_ready),
        .kat_out_data(kat_out_data),
        .kat_done_valid(kat_done_valid), .kat_done_tag(kat_done_tag),
        .kat_done_auth_ok(kat_done_auth_ok)
    );

    key_table u_kt (
        .clk(clk),
        .wr_en(kt_wr_en), .wr_addr(kt_wr_addr), .wr_valid(kt_wr_valid),
        .wr_dir(kt_wr_dir), .wr_alg(kt_wr_alg), .wr_key(kt_wr_key),
        .rd_en(kt_rd_en), .rd_addr(kt_rd_addr), .rd_valid(kt_rd_valid),
        .rd_dir(kt_rd_dir), .rd_alg(kt_rd_alg), .rd_key(kt_rd_key)
    );

    aead_engine u_eng (
        .clk(clk), .rst(rst),
        .kt_rd_en(kt_rd_en), .kt_rd_addr(kt_rd_addr), .kt_rd_valid(kt_rd_valid),
        .kt_rd_dir(kt_rd_dir), .kt_rd_alg(kt_rd_alg), .kt_rd_key(kt_rd_key),
        .cmd_valid(e_cmd_valid), .cmd_ready(kat_cmd_ready),
        .cmd_key_id(e_cmd_key_id), .cmd_decrypt(e_cmd_decrypt),
        .cmd_nonce(e_cmd_nonce), .cmd_aad_len(e_cmd_aad_len),
        .cmd_data_len(e_cmd_data_len), .cmd_exp_tag(e_cmd_exp_tag),
        .in_valid(e_in_valid), .in_ready(kat_in_ready),
        .in_data(e_in_data), .in_bytes(e_in_bytes),
        .in_is_aad(e_in_is_aad), .in_last(e_in_last),
        .out_valid(kat_out_valid), .out_ready(e_out_ready),
        .out_data(kat_out_data), .out_bytes(kat_out_bytes), .out_last(kat_out_last),
        .done_valid(kat_done_valid), .done_tag(kat_done_tag),
        .done_auth_ok(kat_done_auth_ok),
        .aes_block_pulse(aes_blk_pulse),
        .chacha_block_pulse(cc_blk_pulse),
        .auth_fail_pulse(auth_fail_pulse)
    );

    // Keep unused signals lint-clean
    wire unused_ok = loopback_en & swap_mac_en & kat_out_last & (|kat_out_bytes);


    integer errors = 0;

    task automatic reg_wr(input [15:0] a, input [31:0] v);
        begin
            @(negedge clk);
            reg_we = 1'b1; reg_addr = a; reg_wdata = v;
            @(negedge clk);
            reg_we = 1'b0;
        end
    endtask

    task automatic reg_rd(input [15:0] a, output [31:0] v);
        begin
            @(negedge clk);
            reg_we = 1'b0; reg_addr = a;
            @(posedge clk);
            #1;
            v = reg_rdata;
        end
    endtask

    task automatic load_key(input [8:0] slot, input [1:0] alg, input [255:0] key);
        integer i;
        begin
            for (i = 0; i < 8; i = i + 1)
                reg_wr(16'h0100 + {11'd0, i[2:0], 2'b00}, key[255 - 32*i -: 32]);
            reg_wr(16'h0120, {1'b1, 18'd0, 1'b1, 1'b0, alg, slot});
            @(posedge clk);
        end
    endtask

    task automatic wait_kat_done(output [31:0] st);
        integer t;
        begin
            t = 0;
            reg_rd(16'h0260, st);
            while (!st[1] && t < 5000) begin
                @(posedge clk);
                reg_rd(16'h0260, st);
                t = t + 1;
            end
        end
    endtask

    task automatic stream_1440(input [8:0] slot, input [255:0] label);
        integer b;
        time t0, t1;
        begin
            use_ext = 1'b1;
            while (!kat_cmd_ready) @(posedge clk);
            t0 = $time;
            @(negedge clk);
            ext_cmd_valid    = 1'b1;
            ext_cmd_key_id   = slot;
            ext_cmd_nonce    = 96'hcafebabe_facedbad_decaf888;
            ext_cmd_aad_len  = 16'd0;
            ext_cmd_data_len = 16'd1440;
            @(negedge clk);
            ext_cmd_valid    = 1'b0;

            b = 0;
            ext_in_is_aad = 1'b0;
            ext_in_bytes  = 5'd16;
            while (b < 90) begin
                ext_in_valid = 1'b1;
                ext_in_data  = {4{24'ha5a5a5, b[7:0]}};
                ext_in_last  = (b == 89);
                @(posedge clk);
                if (kat_in_ready)
                    b = b + 1;
            end
            @(negedge clk);
            ext_in_valid = 1'b0;
            while (!kat_done_valid) @(posedge clk);
            t1 = $time;
            use_ext = 1'b0;
            $display("PERF_B2B: %0s 1440B in %0d cycles (~%.2f Gbps @ 156.25 MHz)",
                     label, (t1 - t0) / 64'd8,
                     (1440.0 * 8.0 * 156.25) / (1000.0 * ((t1 - t0) / 64'd8)));
        end
    endtask

    reg [31:0] v, st;
    reg [127:0] got_ct, got_tag;

    // Exact mailbox vectors printed by scripts/gen_m2_kats.py:
    localparam [255:0] AES128_K  = 256'hfeffe9928665731c6d6a8f9467308308_00000000000000000000000000000000;
    localparam [95:0]  AES_N     = 96'hcafebabefacedbaddecaf888;
    localparam [127:0] AES_AAD   = 128'hfeedfacedeadbeeffeedfacedeadbeef;
    localparam [127:0] AES_PT    = 128'hd9313225f88406e5a55909c5aff5269a;
    localparam [127:0] AES_CT    = 128'h42831ec2217774244b7221b784d0d49c;
    localparam [127:0] AES_TAG   = 128'h803a17709e281bcbd7e920f13cf41505;

    localparam [255:0] CC_K      = 256'h808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f;
    localparam [95:0]  CC_N      = 96'h070000004041424344454647;
    localparam [127:0] CC_AAD    = 128'h50515253c0c1c2c3c4c5c6c700010203;
    localparam [127:0] CC_PT     = 128'h4c616469657320616e642047656e746c;
    localparam [127:0] CC_CT     = 128'hd31a8d34648e60db7b86afbc53ef7ec2;
    localparam [127:0] CC_TAG    = 128'h33b803540ffd53e09cd424017652294e;

    initial begin
        if (unused_ok) ;
        repeat (5) @(negedge clk);
        rst = 1'b0;
        repeat (3) @(negedge clk);

        reg_rd(16'h0000, v);
        if (v != 32'ha7e5_0002) begin $display("FAIL MAGIC=%08x", v); errors = errors + 1; end
        reg_rd(16'h0030, v);
        if (v != 32'h0002_0207) begin $display("FAIL CAP=%08x", v); errors = errors + 1; end
        $display("PASS: MAGIC=0xa7e50002, CRYPTO_CAP=0x00020207");

        // Load keys into slots 0 (AES-128), 7 (AES-256), 511 (ChaCha20-Poly1305)
        load_key(9'd0,   2'd0, AES128_K);
        load_key(9'd7,   2'd1, CC_K);
        load_key(9'd511, 2'd2, CC_K);

        // 1. Mailbox AES-128-GCM Encrypt (slot 0)
        reg_wr(16'h0204, AES_N[95:64]);  reg_wr(16'h0208, AES_N[63:32]);  reg_wr(16'h020c, AES_N[31:0]);
        reg_wr(16'h0210, AES_AAD[127:96]); reg_wr(16'h0214, AES_AAD[95:64]);
        reg_wr(16'h0218, AES_AAD[63:32]);  reg_wr(16'h021c, AES_AAD[31:0]);
        reg_wr(16'h0220, AES_PT[127:96]);  reg_wr(16'h0224, AES_PT[95:64]);
        reg_wr(16'h0228, AES_PT[63:32]);   reg_wr(16'h022c, AES_PT[31:0]);
        reg_wr(16'h0200, {1'b1, 19'd0, 1'b1, 1'b1, 1'b0, 9'd0});
        wait_kat_done(st);
        reg_rd(16'h0240, got_ct[127:96]); reg_rd(16'h0244, got_ct[95:64]);
        reg_rd(16'h0248, got_ct[63:32]);  reg_rd(16'h024c, got_ct[31:0]);
        reg_rd(16'h0250, got_tag[127:96]); reg_rd(16'h0254, got_tag[95:64]);
        reg_rd(16'h0258, got_tag[63:32]);  reg_rd(16'h025c, got_tag[31:0]);
        if (!st[1] || !st[2] || got_ct != AES_CT || got_tag != AES_TAG) begin
            $display("FAIL: MAILBOX AES128 ENC ct=%032x tag=%032x st=%08x", got_ct, got_tag, st);
            errors = errors + 1;
        end else $display("PASS: MAILBOX AES-128-GCM ENC (slot 0)");

        // 2. Mailbox AES-128-GCM Decrypt bad-tag rejection
        reg_wr(16'h0220, AES_CT[127:96]);  reg_wr(16'h0224, AES_CT[95:64]);
        reg_wr(16'h0228, AES_CT[63:32]);   reg_wr(16'h022c, AES_CT[31:0]);
        reg_wr(16'h0230, AES_TAG[127:96]); reg_wr(16'h0234, AES_TAG[95:64]);
        reg_wr(16'h0238, AES_TAG[63:32]);  reg_wr(16'h023c, AES_TAG[31:0] ^ 32'd1);
        reg_wr(16'h0200, {1'b1, 19'd0, 1'b1, 1'b1, 1'b1, 9'd0});
        wait_kat_done(st);
        if (!st[1] || st[2]) begin
            $display("FAIL: MAILBOX AES128 BAD TAG not rejected st=%08x", st);
            errors = errors + 1;
        end else $display("PASS: MAILBOX AES-128-GCM bad-tag rejected");

        // 3. Mailbox ChaCha20-Poly1305 Encrypt (slot 511)
        reg_wr(16'h0204, CC_N[95:64]);   reg_wr(16'h0208, CC_N[63:32]);   reg_wr(16'h020c, CC_N[31:0]);
        reg_wr(16'h0210, CC_AAD[127:96]); reg_wr(16'h0214, CC_AAD[95:64]);
        reg_wr(16'h0218, CC_AAD[63:32]);  reg_wr(16'h021c, CC_AAD[31:0]);
        reg_wr(16'h0220, CC_PT[127:96]);  reg_wr(16'h0224, CC_PT[95:64]);
        reg_wr(16'h0228, CC_PT[63:32]);   reg_wr(16'h022c, CC_PT[31:0]);
        reg_wr(16'h0200, {1'b1, 19'd0, 1'b1, 1'b1, 1'b0, 9'd511});
        wait_kat_done(st);
        reg_rd(16'h0240, got_ct[127:96]); reg_rd(16'h0244, got_ct[95:64]);
        reg_rd(16'h0248, got_ct[63:32]);  reg_rd(16'h024c, got_ct[31:0]);
        reg_rd(16'h0250, got_tag[127:96]); reg_rd(16'h0254, got_tag[95:64]);
        reg_rd(16'h0258, got_tag[63:32]);  reg_rd(16'h025c, got_tag[31:0]);
        if (!st[1] || !st[2] || got_ct != CC_CT || got_tag != CC_TAG) begin
            $display("FAIL: MAILBOX CHACHA ENC ct=%032x tag=%032x st=%08x", got_ct, got_tag, st);
            errors = errors + 1;
        end else $display("PASS: MAILBOX ChaCha20-Poly1305 ENC (slot 511)");

        // 4. Invalid slot rejection (slot 123 never programmed)
        reg_wr(16'h0200, {1'b1, 19'd0, 1'b1, 1'b1, 1'b0, 9'd123});
        wait_kat_done(st);
        if (!st[1] || st[2]) begin
            $display("FAIL: invalid slot 123 not rejected st=%08x", st);
            errors = errors + 1;
        end else $display("PASS: invalid key slot 123 rejected");

        // 5. Back-to-back streaming 1440B throughput (warm cache for AES)
        stream_1440(9'd0,   "AES-128-GCM_cold");
        stream_1440(9'd0,   "AES-128-GCM_warm");
        stream_1440(9'd7,   "AES-256-GCM_cold");
        stream_1440(9'd7,   "AES-256-GCM_warm");
        stream_1440(9'd511, "ChaCha20-Poly1305");

        // 6. Verify counters
        reg_rd(16'h0024, v);
        if (v == 0) begin $display("FAIL: REG_AES_BLOCKS == 0"); errors = errors + 1; end
        else $display("STAT: REG_AES_BLOCKS = %0d", v);
        reg_rd(16'h0028, v);
        if (v == 0) begin $display("FAIL: REG_CHACHA_BLOCKS == 0"); errors = errors + 1; end
        else $display("STAT: REG_CHACHA_BLOCKS = %0d", v);
        reg_rd(16'h002c, v);
        if (v != 32'd2) begin $display("FAIL: REG_AUTH_FAIL=%0d exp=2", v); errors = errors + 1; end
        else $display("STAT: REG_AUTH_FAIL = %0d", v);

        if (errors == 0) begin
            $display("ALL M2 AEAD + KEY_TABLE + MAILBOX TESTS PASSED (0 errors)");
            $finish;
        end else begin
            $display("M2 AEAD FAILED (%0d errors)", errors);
            $fatal(1, "M2 AEAD sim failed");
        end
    end
endmodule

`default_nettype wire
