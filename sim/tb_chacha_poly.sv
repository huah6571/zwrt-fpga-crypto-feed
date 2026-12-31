// SPDX-License-Identifier: MIT
// Self-checking RFC 8439 testbench:
// - §2.3.2 ChaCha20 block test
// - §2.5.2 Poly1305 MAC test
// - §2.8.2 AEAD + edge lengths (0..1440B), encrypt/decrypt/bad-tag
`timescale 1ns/1ps
`default_nettype none

module tb_chacha_poly;
    reg clk = 1'b0;
    always #4 clk <= ~clk;
    reg rst = 1'b1;

    `include "sim/kats/chacha_poly_kats.svh"

    function automatic [127:0] bswap128(input [127:0] v);
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1)
                bswap128[i*8 +: 8] = v[127 - 8*i -: 8];
        end
    endfunction
    function automatic [255:0] bswap256(input [255:0] v);
        integer i;
        begin
            for (i = 0; i < 32; i = i + 1)
                bswap256[i*8 +: 8] = v[255 - 8*i -: 8];
        end
    endfunction
    function automatic [95:0] bswap96(input [95:0] v);
        integer i;
        begin
            for (i = 0; i < 12; i = i + 1)
                bswap96[i*8 +: 8] = v[95 - 8*i -: 8];
        end
    endfunction
    function automatic [511:0] bswap512(input [511:0] v);
        integer i;
        begin
            for (i = 0; i < 64; i = i + 1)
                bswap512[i*8 +: 8] = v[511 - 8*i -: 8];
        end
    endfunction

    // Standalone §2.3.2 ChaCha20 block DUT
    reg         c_start = 1'b0;
    wire        c_busy, c_done, c_pulse;
    wire [511:0] c_out;
    chacha20_core #(.N_LANES(1)) u_cc_kat (
        .clk(clk), .rst(rst),
        .start(c_start),
        .key_le(bswap256(RFC232_KEY)),
        .nonce_le(bswap96(RFC232_NONCE)),
        .counter_in(32'd1),
        .busy(c_busy), .done(c_done), .block_out(c_out),
        .block_done_pulse(c_pulse)
    );

    // Standalone §2.5.2 Poly1305 DUT
    reg         p_init = 1'b0, p_valid = 1'b0, p_fin = 1'b0;
    wire        p_ready, p_tvalid, p_busy;
    reg [127:0] p_blk = 128'd0;
    reg [4:0]   p_nb  = 5'd0;
    wire [127:0] p_tag;
    poly1305_core u_poly_kat (
        .clk(clk), .rst(rst), .init(p_init),
        .key_le(bswap256(RFC252_KEY)),
        .blk_valid(p_valid), .blk_ready(p_ready),
        .blk_le(p_blk), .blk_bytes(p_nb),
        .finish(p_fin), .tag_valid(p_tvalid), .tag_le(p_tag), .busy(p_busy)
    );

    // Full ChaCha20-Poly1305 AEAD DUT
    reg         cmd_valid    = 1'b0;
    wire        cmd_ready;
    reg         cmd_decrypt  = 1'b0;
    reg [255:0] cmd_key      = 256'd0;
    reg [95:0]  cmd_nonce    = 96'd0;
    reg [15:0]  cmd_aad_len  = 16'd0;
    reg [15:0]  cmd_data_len = 16'd0;
    reg [127:0] cmd_exp_tag  = 128'd0;
    reg         in_valid     = 1'b0;
    wire        in_ready;
    reg [127:0] in_data      = 128'd0;
    reg [4:0]   in_bytes     = 5'd0;
    reg         in_is_aad    = 1'b0;
    reg         in_last      = 1'b0;
    wire        out_valid, out_last, done_valid, done_auth_ok, cc_pulse;
    wire [127:0] out_data, done_tag;
    wire [4:0]  out_bytes;

    chacha20_poly1305_core u_dut (
        .clk(clk), .rst(rst),
        .cmd_valid(cmd_valid), .cmd_ready(cmd_ready),
        .cmd_decrypt(cmd_decrypt), .cmd_key(cmd_key), .cmd_nonce(cmd_nonce),
        .cmd_aad_len(cmd_aad_len), .cmd_data_len(cmd_data_len), .cmd_exp_tag(cmd_exp_tag),
        .in_valid(in_valid), .in_ready(in_ready), .in_data(in_data),
        .in_bytes(in_bytes), .in_is_aad(in_is_aad), .in_last(in_last),
        .out_valid(out_valid), .out_ready(1'b1), .out_data(out_data),
        .out_bytes(out_bytes), .out_last(out_last),
        .done_valid(done_valid), .done_tag(done_tag), .done_auth_ok(done_auth_ok),
        .chacha_block_pulse(cc_pulse)
    );

    reg [255:0] t_name;
    reg [255:0] t_key;
    reg [95:0]  t_nonce;
    reg [15:0]  t_aad_len, t_data_len;
    reg [127:0] t_tag;

    reg [7:0] poly_msg [0:63];
    reg [7:0] aad_mem  [0:CHACHA_MAX_AAD-1];
    reg [7:0] pt_mem   [0:CHACHA_MAX_DATA-1];
    reg [7:0] ct_mem   [0:CHACHA_MAX_DATA-1];
    reg [7:0] got_mem  [0:CHACHA_MAX_DATA-1];
    integer   got_pos = 0;
    integer   errors  = 0;
    integer   cc_blks = 0;
    integer   ob;

    always @(posedge clk) begin
        if (cc_pulse || c_pulse)
            cc_blks <= cc_blks + 1;
        if (out_valid) begin
            if (out_last && (got_pos + $signed({27'd0, out_bytes})) != $signed({16'd0, t_data_len})) begin
                $display("FAIL: early/late out_last");
                errors <= errors + 1;
            end
            for (ob = 0; ob < 16; ob = ob + 1) begin
                if (ob[4:0] < out_bytes && (got_pos + ob) < CHACHA_MAX_DATA)
                    got_mem[got_pos + ob] <= out_data[127 - 8*ob -: 8];
            end
            got_pos <= got_pos + {27'd0, out_bytes};
        end
    end

    task automatic run_one(input reg decrypt, input reg bad_tag, input integer idx);
        integer off, nb, b, wait_c;
        time start_cyc, end_cyc;
        reg [127:0] blk;
        reg [7:0]   exp_b;
        reg         exp_ok;
        string      fname_a, fname_p, fname_c;
        begin
            load_chacha_case(idx);
            $sformat(fname_a, "sim/kats/chacha_%0d_aad.hex", idx);
            $sformat(fname_p, "sim/kats/chacha_%0d_pt.hex", idx);
            $sformat(fname_c, "sim/kats/chacha_%0d_ct.hex", idx);
            $readmemh(fname_a, aad_mem);
            $readmemh(fname_p, pt_mem);
            $readmemh(fname_c, ct_mem);

            got_pos = 0;
            wait_c  = 0;
            while (!cmd_ready && wait_c < 2000) begin
                @(posedge clk);
                wait_c = wait_c + 1;
            end
            start_cyc = $time;
            @(negedge clk);
            cmd_valid    = 1'b1;
            cmd_decrypt  = decrypt;
            cmd_key      = t_key;
            cmd_nonce    = t_nonce;
            cmd_aad_len  = t_aad_len;
            cmd_data_len = t_data_len;
            cmd_exp_tag  = bad_tag ? (t_tag ^ 128'd1) : t_tag;
            @(negedge clk);
            cmd_valid    = 1'b0;

            off = 0;
            while (off < $signed({16'd0, t_aad_len})) begin
                nb = (($signed({16'd0, t_aad_len}) - off) > 16) ? 16 : ($signed({16'd0, t_aad_len}) - off);
                blk = 128'd0;
                for (b = 0; b < nb; b = b + 1)
                    blk[127 - 8*b -: 8] = aad_mem[off + b];
                @(negedge clk);
                in_valid = 1'b1; in_data = blk; in_bytes = nb[4:0]; in_is_aad = 1'b1;
                in_last  = ((off + nb) >= $signed({16'd0, t_aad_len}));
                @(posedge clk);
                while (!in_ready) @(posedge clk);
                off = off + nb;
            end

            off = 0;
            while (off < $signed({16'd0, t_data_len})) begin
                nb = (($signed({16'd0, t_data_len}) - off) > 16) ? 16 : ($signed({16'd0, t_data_len}) - off);
                blk = 128'd0;
                for (b = 0; b < nb; b = b + 1)
                    blk[127 - 8*b -: 8] = decrypt ? ct_mem[off + b] : pt_mem[off + b];
                @(negedge clk);
                in_valid = 1'b1; in_data = blk; in_bytes = nb[4:0]; in_is_aad = 1'b0;
                in_last  = ((off + nb) >= $signed({16'd0, t_data_len}));
                @(posedge clk);
                while (!in_ready) @(posedge clk);
                off = off + nb;
            end
            @(negedge clk);
            in_valid = 1'b0;

            wait_c = 0;
            while (!done_valid && wait_c < 20000) begin
                @(posedge clk);
                wait_c = wait_c + 1;
            end
            end_cyc = $time;

            if (!done_valid) begin
                $display("FAIL: %0s dec=%0d bad=%0d timeout", t_name, decrypt, bad_tag);
                errors = errors + 1;
            end else begin
                exp_ok = (!decrypt || !bad_tag);
                if (done_tag != t_tag || done_auth_ok != exp_ok || got_pos != $signed({16'd0, t_data_len})) begin
                    $display("FAIL: %0s dec=%0d bad=%0d tag=%032x exp=%032x ok=%0d/%0d len=%0d/%0d",
                             t_name, decrypt, bad_tag, done_tag, t_tag, done_auth_ok, exp_ok,
                             got_pos, $signed({16'd0, t_data_len}));
                    errors = errors + 1;
                end else begin
                    for (b = 0; b < $signed({16'd0, t_data_len}); b = b + 1) begin
                        exp_b = decrypt ? pt_mem[b] : ct_mem[b];
                        if (got_mem[b] != exp_b) begin
                            $display("FAIL: %0s dec=%0d byte@%0d got=%02x exp=%02x",
                                     t_name, decrypt, b, got_mem[b], exp_b);
                            errors = errors + 1;
                            b = $signed({16'd0, t_data_len});
                        end
                    end
                    if (t_data_len == 1440 && !decrypt && !bad_tag)
                        $display("PERF: %0s 1440B in %0d cycles (~%.2f Gbps @ 156.25 MHz)",
                                 t_name, (end_cyc - start_cyc) / 64'd8,
                                 (1440.0 * 8.0 * 156.25) / (1000.0 * ((end_cyc - start_cyc) / 64'd8)));
                    else if (!bad_tag)
                        $display("PASS: %0s dec=%0d", t_name, decrypt);
                end
            end
        end
    endtask

    integer off, nb, b, tc;
    reg [127:0] pblk;
    initial begin
        repeat (5) @(negedge clk);
        rst = 1'b0;
        repeat (3) @(negedge clk);

        // 1. RFC 8439 §2.3.2 ChaCha20 block test
        @(negedge clk); c_start = 1'b1;
        @(negedge clk); c_start = 1'b0;
        while (!c_done) @(posedge clk);
        if (bswap512(c_out) != RFC232_BLK) begin
            $display("FAIL: RFC 8439 §2.3.2 mismatch! busy=%0d", c_busy);
            errors = errors + 1;
        end else begin
            $display("PASS: RFC 8439 §2.3.2 ChaCha20 block");
        end

        // 2. RFC 8439 §2.5.2 Poly1305 MAC test (34 bytes)
        $readmemh("sim/kats/poly_252_msg.hex", poly_msg);
        @(negedge clk); p_init = 1'b1;
        @(negedge clk); p_init = 1'b0;
        off = 0;
        while (off < 34) begin
            nb = ((34 - off) > 16) ? 16 : (34 - off);
            pblk = 128'd0;
            for (b = 0; b < nb; b = b + 1)
                pblk[b*8 +: 8] = poly_msg[off + b];
            @(negedge clk); p_valid = 1'b1; p_blk = pblk; p_nb = nb[4:0];
            @(posedge clk); while (!p_ready) @(posedge clk);
            off = off + nb;
        end
        @(negedge clk); p_valid = 1'b0;
        while (!p_ready || p_busy) @(posedge clk);
        @(negedge clk); p_fin = 1'b1;
        @(negedge clk); p_fin = 1'b0;
        while (!p_tvalid) @(posedge clk);
        if (bswap128(p_tag) != RFC252_TAG) begin
            $display("FAIL: RFC 8439 §2.5.2 got=%032x exp=%032x", bswap128(p_tag), RFC252_TAG);
            errors = errors + 1;
        end else begin
            $display("PASS: RFC 8439 §2.5.2 Poly1305 MAC -> %032x", bswap128(p_tag));
        end

        // 3. RFC 8439 §2.8.2 + edge lengths
        for (tc = 0; tc < CHACHA_NUM_TESTS; tc = tc + 1) begin
            run_one(1'b0, 1'b0, tc);
            run_one(1'b1, 1'b0, tc);
            run_one(1'b1, 1'b1, tc);
        end

        if (errors == 0) begin
            $display("ALL CHACHA20-POLY1305 TESTS PASSED (§2.3.2/§2.5.2 + %0d cases x 3, cc_blks=%0d, 0 errors)",
                     CHACHA_NUM_TESTS, cc_blks);
            $finish;
        end else begin
            $display("CHACHA20-POLY1305 FAILED (%0d errors)", errors);
            $fatal(1, "ChaCha20-Poly1305 sim failed");
        end
    end
endmodule

`default_nettype wire
