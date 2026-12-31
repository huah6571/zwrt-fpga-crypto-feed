// SPDX-License-Identifier: MIT
// Self-checking testbench for Milestone 1 (eth_mac_2500 + m1_frame_engine + ctrl_regs).
// Covers all 5 mandatory cases across both even and odd /S/ alignment.
`timescale 1ns/1ps
`default_nettype none

module tb_m1_loopback;
    localparam [31:0] CRC_RESIDUAL = 32'hdebb_20e3;
    localparam integer MAX_BYTES   = 2100;

    reg clk = 1'b0;
    always #4 clk <= ~clk;

    reg         rst     = 1'b1;
    reg         link_up = 1'b0;
    reg  [15:0] rx_d    = 16'h50bc;
    reg  [1:0]  rx_k    = 2'b01;
    reg         rx_err  = 1'b0;
    wire [15:0] tx_d;
    wire [1:0]  tx_k;

    wire [15:0] mac_rx_tdata, mac_tx_tdata;
    wire [1:0]  mac_rx_tkeep, mac_tx_tkeep;
    wire        mac_rx_tvalid, mac_rx_tlast, mac_rx_tuser_err;
    wire        mac_tx_tvalid, mac_tx_tready, mac_tx_tlast;

    wire        reg_we;
    wire [15:0] reg_addr;
    wire [31:0] reg_wdata, reg_rdata;
    wire        loopback_en, swap_mac_en;
    wire        rx_fifo_ovf_inc, tx_fifo_ovf_inc;
    wire        rx_frames_inc, tx_frames_inc, crc_err_inc, ctrl_frames_inc;

    eth_mac_2500 u_mac (
        .clk(clk), .rst(rst), .link_up(link_up),
        .rx_d(rx_d), .rx_k(rx_k), .rx_err(rx_err),
        .tx_d(tx_d), .tx_k(tx_k),
        .rx_tdata(mac_rx_tdata), .rx_tkeep(mac_rx_tkeep),
        .rx_tvalid(mac_rx_tvalid), .rx_tlast(mac_rx_tlast),
        .rx_tuser_err(mac_rx_tuser_err),
        .tx_tdata(mac_tx_tdata), .tx_tkeep(mac_tx_tkeep),
        .tx_tvalid(mac_tx_tvalid), .tx_tready(mac_tx_tready),
        .tx_tlast(mac_tx_tlast)
    );

    m1_frame_engine u_eng (
        .clk(clk), .rst(rst),
        .rx_tdata(mac_rx_tdata), .rx_tkeep(mac_rx_tkeep),
        .rx_tvalid(mac_rx_tvalid), .rx_tlast(mac_rx_tlast),
        .rx_tuser_err(mac_rx_tuser_err),
        .tx_tdata(mac_tx_tdata), .tx_tkeep(mac_tx_tkeep),
        .tx_tvalid(mac_tx_tvalid), .tx_tready(mac_tx_tready),
        .tx_tlast(mac_tx_tlast),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc), .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc), .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc), .ctrl_frames_inc(ctrl_frames_inc)
    );

    ctrl_regs u_regs (
        .clk(clk), .rst(rst),
        .reg_we(reg_we), .reg_addr(reg_addr), .reg_wdata(reg_wdata), .reg_rdata(reg_rdata),
        .loopback_en(loopback_en), .swap_mac_en(swap_mac_en),
        .gtp_link(link_up),
        .rx_fifo_ovf_inc(rx_fifo_ovf_inc), .tx_fifo_ovf_inc(tx_fifo_ovf_inc),
        .rx_frames_inc(rx_frames_inc), .tx_frames_inc(tx_frames_inc),
        .crc_err_inc(crc_err_inc), .ctrl_frames_inc(ctrl_frames_inc)
    );

    function automatic [31:0] crc_step8(input [31:0] crc, input [7:0] d);
        integer i;
        reg [31:0] c;
        begin
            c = crc ^ {24'd0, d};
            for (i = 0; i < 8; i = i + 1)
                c = c[0] ? ((c >> 1) ^ 32'hedb8_8320) : (c >> 1);
            crc_step8 = c;
        end
    endfunction

    // Background TX PCS frame monitor
    reg [7:0]  cap_buf [0:15][0:MAX_BYTES-1];
    integer    cap_len [0:15];
    integer    cap_wr = 0;
    integer    cap_rd = 0;
    integer    errors = 0;

    integer    mon_pos = 0;
    integer    mon_state = 0; // 0=idle, 1=preamble, 2=data
    integer    mon_ipg = 12;
    reg [31:0] mon_crc = 32'hffff_ffff;

    /* verilator lint_off BLKSEQ */
    task automatic mon_step(input [7:0] tb_b, input tb_k);
        begin
            case (mon_state)
                0: begin
                    if (tb_k && (tb_b == 8'hfb)) begin
                        if (mon_ipg < 12) begin
                            $display("FAIL: IPG violation (%0d bytes < 12)", mon_ipg);
                            errors = errors + 1;
                        end
                        mon_state = 1;
                        mon_pos   = 0;
                        mon_crc   = 32'hffff_ffff;
                    end else if (mon_ipg < 100) begin
                        mon_ipg = mon_ipg + 1;
                    end
                end
                1: begin
                    if (!tb_k && (tb_b == 8'hd5)) begin
                        mon_state = 2;
                        mon_pos   = 0;
                        mon_crc   = 32'hffff_ffff;
                    end else if (tb_k) begin
                        $display("FAIL: unexpected K in preamble 0x%02x", tb_b);
                        errors = errors + 1;
                        mon_state = 0;
                    end
                end
                2: begin
                    if (tb_k && (tb_b == 8'hfd)) begin
                        if (mon_pos < 64) begin
                            $display("FAIL: TX frame too short (%0dB incl FCS)", mon_pos);
                            errors = errors + 1;
                        end
                        cap_len[cap_wr & 15] = mon_pos - 4;
                        if (mon_crc != CRC_RESIDUAL) begin
                            $display("FAIL: TX bad CRC residual 0x%08x (len=%0d)", mon_crc, mon_pos - 4);
                            errors = errors + 1;
                        end
                        cap_wr    = cap_wr + 1;
                        mon_state = 0;
                        mon_ipg   = 0;
                    end else if (tb_k) begin
                        $display("FAIL: unexpected K in TX data 0x%02x", tb_b);
                        errors = errors + 1;
                        mon_state = 0;
                    end else begin
                        if (mon_pos < MAX_BYTES)
                            cap_buf[cap_wr & 15][mon_pos] = tb_b;
                        mon_crc = crc_step8(mon_crc, tb_b);
                        mon_pos = mon_pos + 1;
                    end
                end
                default: mon_state = 0;
            endcase
        end
    endtask

    always @(posedge clk) begin
        if (rst) begin
            mon_state = 0;
            mon_pos   = 0;
            mon_ipg   = 12;
        end else begin
            mon_step(tx_d[7:0], tx_k[0]);
            mon_step(tx_d[15:8], tx_k[1]);
        end
    end
    /* verilator lint_on BLKSEQ */

    // Stimulus helpers
    reg [7:0] send_buf [0:MAX_BYTES-1];
    reg [7:0] exp_buf  [0:MAX_BYTES-1];
    reg [7:0] wire_b   [0:MAX_BYTES+31];
    reg       wire_k   [0:MAX_BYTES+31];

    task automatic send_frame(input integer len, input reg odd_align, input reg corrupt_fcs, input integer ipg_bytes);
        integer i, wlen, idx;
        reg [31:0] crc, fcs;
        begin
            wlen = 0;
            if (odd_align) begin
                wire_b[wlen] = 8'h50; wire_k[wlen] = 1'b0; wlen = wlen + 1;
            end
            // /S/ + 6x 0x55 + 0xD5
            wire_b[wlen] = 8'hfb; wire_k[wlen] = 1'b1; wlen = wlen + 1;
            for (i = 0; i < 6; i = i + 1) begin
                wire_b[wlen] = 8'h55; wire_k[wlen] = 1'b0; wlen = wlen + 1;
            end
            wire_b[wlen] = 8'hd5; wire_k[wlen] = 1'b0; wlen = wlen + 1;

            crc = 32'hffff_ffff;
            for (i = 0; i < len; i = i + 1) begin
                wire_b[wlen] = send_buf[i]; wire_k[wlen] = 1'b0; wlen = wlen + 1;
                crc = crc_step8(crc, send_buf[i]);
            end
            fcs = corrupt_fcs ? (~crc ^ 32'h0000_00ff) : (~crc);
            wire_b[wlen] = fcs[7:0];   wire_k[wlen] = 1'b0; wlen = wlen + 1;
            wire_b[wlen] = fcs[15:8];  wire_k[wlen] = 1'b0; wlen = wlen + 1;
            wire_b[wlen] = fcs[23:16]; wire_k[wlen] = 1'b0; wlen = wlen + 1;
            wire_b[wlen] = fcs[31:24]; wire_k[wlen] = 1'b0; wlen = wlen + 1;

            wire_b[wlen] = 8'hfd; wire_k[wlen] = 1'b1; wlen = wlen + 1;
            wire_b[wlen] = 8'hf7; wire_k[wlen] = 1'b1; wlen = wlen + 1;
            if ((wlen & 1) == 1) begin
                wire_b[wlen] = 8'hf7; wire_k[wlen] = 1'b1; wlen = wlen + 1;
            end
            for (i = 0; i < ipg_bytes; i = i + 2) begin
                wire_b[wlen] = 8'hbc; wire_k[wlen] = 1'b1; wlen = wlen + 1;
                wire_b[wlen] = 8'h50; wire_k[wlen] = 1'b0; wlen = wlen + 1;
            end

            for (idx = 0; idx < wlen; idx = idx + 2) begin
                @(negedge clk);
                rx_d = {wire_b[idx+1], wire_b[idx]};
                rx_k = {wire_k[idx+1], wire_k[idx]};
            end
            @(negedge clk);
            rx_d = 16'h50bc;
            rx_k = 2'b01;
        end
    endtask

    task automatic build_ctrl_frame(input [7:0] op, input [15:0] addr, input [31:0] val);
        integer i;
        begin
            for (i = 0; i < 60; i = i + 1) send_buf[i] = 8'h00;
            // DstMAC 02:a7:e5:00:00:01
            send_buf[0] = 8'h02; send_buf[1] = 8'ha7; send_buf[2] = 8'he5;
            send_buf[3] = 8'h00; send_buf[4] = 8'h00; send_buf[5] = 8'h01;
            // SrcMAC 00:11:22:33:44:55
            send_buf[6] = 8'h00; send_buf[7] = 8'h11; send_buf[8] = 8'h22;
            send_buf[9] = 8'h33; send_buf[10] = 8'h44; send_buf[11] = 8'h55;
            // EtherType 0x88B6, Magic 0xF701
            send_buf[12] = 8'h88; send_buf[13] = 8'hb6;
            send_buf[14] = 8'hf7; send_buf[15] = 8'h01;
            send_buf[16] = op;    send_buf[17] = 8'h00;
            send_buf[18] = addr[15:8]; send_buf[19] = addr[7:0];
            send_buf[20] = val[31:24]; send_buf[21] = val[23:16];
            send_buf[22] = val[15:8];  send_buf[23] = val[7:0];
        end
    endtask

    task automatic wait_rx_frame(input integer timeout_cycles, output integer slot);
        integer t;
        begin
            t = 0;
            while ((cap_rd == cap_wr) && (t < timeout_cycles)) begin
                @(posedge clk);
                t = t + 1;
            end
            if (cap_rd == cap_wr) begin
                $display("FAIL: timeout waiting for TX frame");
                errors = errors + 1;
                slot = -1;
            end else begin
                slot = cap_rd & 15;
                cap_rd = cap_rd + 1;
            end
        end
    endtask

    task automatic ctrl_rw_check(
        input [7:0] op,
        input [15:0] addr,
        input [31:0] wval,
        input [31:0] exp_rval,
        input reg odd_align,
        input [255:0] label
    );
        integer slot;
        reg [31:0] got;
        begin
            build_ctrl_frame(op, addr, wval);
            send_frame(60, odd_align, 1'b0, 12);
            wait_rx_frame(2000, slot);
            if (slot >= 0) begin
                got = {cap_buf[slot][20], cap_buf[slot][21], cap_buf[slot][22], cap_buf[slot][23]};
                if (cap_len[slot] != 60 ||
                    cap_buf[slot][0] != 8'h00 || cap_buf[slot][5] != 8'h55 ||
                    cap_buf[slot][6] != 8'h02 || cap_buf[slot][11] != 8'h01 ||
                    cap_buf[slot][12] != 8'h88 || cap_buf[slot][13] != 8'hb6 ||
                    cap_buf[slot][14] != 8'hf7 || cap_buf[slot][15] != 8'h01 ||
                    cap_buf[slot][16] != (op | 8'h80) ||
                    {cap_buf[slot][18], cap_buf[slot][19]} != addr ||
                    got != exp_rval) begin
                    $display("FAIL: %0s len=%0d op=0x%02x addr=0x%04x got=0x%08x exp=0x%08x",
                             label, cap_len[slot], cap_buf[slot][16],
                             {cap_buf[slot][18], cap_buf[slot][19]}, got, exp_rval);
                    errors = errors + 1;
                end else begin
                    $display("PASS: %0s -> 0x%08x (odd=%0d)", label, got, odd_align);
                end
            end
        end
    endtask

    task automatic loopback_check(input integer len, input reg odd_align, input [7:0] seed_v);
        integer i, slot;
        integer mism;
        begin
            for (i = 0; i < len; i = i + 1) begin
                if (i < 6)       send_buf[i] = 8'h02 + i[7:0];
                else if (i < 12) send_buf[i] = 8'ha0 + i[7:0];
                else if (i == 12) send_buf[i] = 8'h88;
                else if (i == 13) send_buf[i] = 8'hb5;
                else send_buf[i] = seed_v ^ i[7:0] ^ 8'((i >> 3) & 32'hff);
            end
            for (i = 0; i < 6; i = i + 1) begin
                exp_buf[i]   = send_buf[6+i];
                exp_buf[6+i] = send_buf[i];
            end
            for (i = 12; i < len; i = i + 1)
                exp_buf[i] = send_buf[i];

            send_frame(len, odd_align, 1'b0, 12);
            wait_rx_frame(4000, slot);
            if (slot >= 0) begin
                mism = 0;
                if (cap_len[slot] != len) begin
                    $display("FAIL: loopback len=%0d odd=%0d got len=%0d", len, odd_align, cap_len[slot]);
                    errors = errors + 1;
                end else begin
                    for (i = 0; i < len; i = i + 1) begin
                        if (cap_buf[slot][i] != exp_buf[i]) begin
                            if (mism < 4)
                                $display("  mismatch @%0d: got 0x%02x exp 0x%02x", i, cap_buf[slot][i], exp_buf[i]);
                            mism = mism + 1;
                        end
                    end
                    if (mism != 0) begin
                        $display("FAIL: loopback len=%0d odd=%0d mismatches=%0d", len, odd_align, mism);
                        errors = errors + 1;
                    end else begin
                        $display("PASS: loopback %0dB (odd=%0d)", len, odd_align);
                    end
                end
            end
        end
    endtask

    integer b, i, slot, exp_rx, exp_tx, exp_ctrl, mism;
    reg [7:0] burst_exp [0:7][0:255];
    integer   burst_len [0:7];

    initial begin
        repeat (5) @(negedge clk);
        rst     = 1'b0;
        link_up = 1'b1;
        repeat (5) @(negedge clk);

        // Case 1: 0x88B6 Read 0x0000 (even & odd /S/)
        ctrl_rw_check(8'h01, 16'h0000, 32'h0, 32'ha7e5_0001, 1'b0, "T1_magic_even");
        ctrl_rw_check(8'h01, 16'h0000, 32'h0, 32'ha7e5_0001, 1'b1, "T1_magic_odd");

        // Case 2: 0x88B6 Write/Read 0x0020
        ctrl_rw_check(8'h02, 16'h0020, 32'hcafe_babe, 32'hcafe_babe, 1'b0, "T2_scratch_wr");
        ctrl_rw_check(8'h01, 16'h0020, 32'h0,         32'hcafe_babe, 1'b1, "T2_scratch_rd");

        // Case 3: Loopback 60B, 61B, 512B, 1514B, 1966B (mixing even & odd /S/)
        loopback_check(60,   1'b0, 8'h11);
        loopback_check(61,   1'b1, 8'h22);
        loopback_check(61,   1'b0, 8'h23);
        loopback_check(512,  1'b1, 8'h33);
        loopback_check(1514, 1'b0, 8'h44);
        loopback_check(1966, 1'b1, 8'h55);

        // Case 4: Bad-FCS frame dropped + REG_CRC_ERR == 1
        for (i = 0; i < 64; i = i + 1) send_buf[i] = i[7:0];
        send_buf[12] = 8'h88; send_buf[13] = 8'hb5;
        send_frame(64, 1'b0, 1'b1, 12);
        repeat (200) @(posedge clk);
        if (cap_rd != cap_wr) begin
            $display("FAIL: T4 bad-FCS frame was not dropped!");
            errors = errors + 1;
            cap_rd = cap_wr;
        end else begin
            $display("PASS: T4 bad-FCS frame dropped");
        end
        ctrl_rw_check(8'h01, 16'h0018, 32'h0, 32'd1, 1'b0, "T4_crc_err_eq_1");

        // Case 5: Burst of 8 back-to-back frames separated by 12B IPG
        for (b = 0; b < 8; b = b + 1) begin
            burst_len[b] = 128 + b * 16 + (b & 1); // mix even & odd lengths
            for (i = 0; i < burst_len[b]; i = i + 1) begin
                if (i < 6)       send_buf[i] = 8'h02 + b[7:0];
                else if (i < 12) send_buf[i] = 8'hc0 + b[7:0];
                else if (i == 12) send_buf[i] = 8'h88;
                else if (i == 13) send_buf[i] = 8'hb5;
                else send_buf[i] = (b[7:0] * 8'h13) ^ i[7:0];
            end
            for (i = 0; i < 6; i = i + 1) begin
                burst_exp[b][i]   = send_buf[6+i];
                burst_exp[b][6+i] = send_buf[i];
            end
            for (i = 12; i < burst_len[b]; i = i + 1)
                burst_exp[b][i] = send_buf[i];
            send_frame(burst_len[b], b[0], 1'b0, 12);
        end
        for (b = 0; b < 8; b = b + 1) begin
            wait_rx_frame(4000, slot);
            if (slot >= 0) begin
                mism = 0;
                if (cap_len[slot] != burst_len[b]) begin
                    $display("FAIL: T5 burst[%0d] len got=%0d exp=%0d", b, cap_len[slot], burst_len[b]);
                    errors = errors + 1;
                end else begin
                    for (i = 0; i < burst_len[b]; i = i + 1)
                        if (cap_buf[slot][i] != burst_exp[b][i])
                            mism = mism + 1;
                    if (mism != 0) begin
                        $display("FAIL: T5 burst[%0d] mismatches=%0d", b, mism);
                        errors = errors + 1;
                    end
                end
            end
        end
        $display("PASS: T5 burst of 8 back-to-back frames verified");

        // Verify counters:
        // Prior frames: 5 ctrl (T1x2, T2x2, T4rd) + 6 loopback (T3) + 8 burst (T5) = 19 good RX, 19 TX, 5 ctrl, 1 crc_err
        exp_rx   = 19;
        exp_tx   = 19;
        exp_ctrl = 5;
        // Each read executes after incrementing its own RX/CTRL count
        ctrl_rw_check(8'h01, 16'h0010, 32'h0, (exp_rx+1),     1'b0, "T5_cnt_rx");
        ctrl_rw_check(8'h01, 16'h0014, 32'h0, (exp_tx+1),     1'b0, "T5_cnt_tx");
        ctrl_rw_check(8'h01, 16'h001c, 32'h0, (exp_ctrl+3),   1'b0, "T5_cnt_ctrl");

        if (errors == 0) begin
            $display("ALL M1 SIMULATION TESTS PASSED (0 errors)");
            $finish;
        end else begin
            $display("M1 SIMULATION FAILED (%0d errors)", errors);
            $fatal(1, "M1 sim failed");
        end
    end
endmodule

`default_nettype wire
