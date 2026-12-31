// SPDX-License-Identifier: MIT
// Parameterized dual-clock (2^ORDER)-slot x 2048B (256 x 64-bit) BRAM rings bridging:
//   line_clk   (156.25 MHz, m4_frame_engine)
//   crypto_clk (100.00 MHz, mode_b_engine / mode_a_engine)
// ORDER=2 -> 4 slots (8 KiB); ORDER=3 -> 8 slots (16 KiB).
// Uses (ORDER+1)-bit Gray-code pointer CDC with 2-FF synchronizers.
`timescale 1ns/1ps
`default_nettype none

module mode_b_cdc_ring #(
    parameter integer ORDER = 2
) (
    // Line clock domain (156.25 MHz)
    input  wire        line_clk,
    input  wire        line_rst,
    // RX ring write (line_clk -> crypto_clk)
    input  wire        l_rx_we,
    input  wire [7:0]  l_rx_waddr,
    input  wire [63:0] l_rx_wdata,
    input  wire        l_rx_commit,
    input  wire [11:0] l_rx_commit_len,
    output wire        l_rx_full,
    // TX ring read (crypto_clk -> line_clk)
    output wire        l_tx_avail,
    output wire [11:0] l_tx_rd_len,
    input  wire        l_tx_re,
    input  wire [7:0]  l_tx_raddr,
    output reg  [63:0] l_tx_rdata = 64'd0,
    input  wire        l_tx_pop,
    // Stats pulses synced to line_clk
    output reg         l_mb_ops_inc  = 1'b0,
    output reg         l_mb_drop_inc = 1'b0,

    // Crypto clock domain (100.00 MHz)
    input  wire        crypto_clk,
    input  wire        crypto_rst,
    // RX ring read
    output wire        c_rx_avail,
    output wire [11:0] c_rx_rd_len,
    input  wire        c_rx_re,
    input  wire [7:0]  c_rx_raddr,
    output reg  [63:0] c_rx_rdata = 64'd0,
    input  wire        c_rx_pop,
    // TX ring write
    input  wire        c_tx_we,
    input  wire [7:0]  c_tx_waddr,
    input  wire [63:0] c_tx_wdata,
    input  wire        c_tx_commit,
    input  wire [11:0] c_tx_commit_len,
    output wire        c_tx_full,
    // Crypto-side stat pulses
    input  wire        c_mb_ops_inc,
    input  wire        c_mb_drop_inc
);
    localparam integer DEPTH     = (1 << ORDER);
    localparam integer MEM_WORDS = DEPTH * 256;

    // Separate local reset pipes (distinct depths prevent Yosys opt_merge)
    reg [2:0] lrst_p = 3'b111;
    reg [3:0] crst_p = 4'b1111;
    always @(posedge line_clk)   lrst_p <= {lrst_p[1:0], line_rst};
    always @(posedge crypto_clk) crst_p <= {crst_p[2:0], crypto_rst};
    wire lrst = lrst_p[2];
    wire crst = crst_p[3];

    function automatic [ORDER:0] bin2gray(input [ORDER:0] b);
        bin2gray = b ^ {1'b0, b[ORDER:1]};
    endfunction
    function automatic [ORDER:0] gray2bin(input [ORDER:0] g);
        integer k;
        begin
            gray2bin[ORDER] = g[ORDER];
            for (k = ORDER - 1; k >= 0; k = k - 1)
                gray2bin[k] = gray2bin[k + 1] ^ g[k];
        end
    endfunction

    // DEPTH x 256 x 64-bit BRAMs (reset-free ports for clean RAMB36E1 inference)
    (* ram_style = "block" *) reg [63:0] rx_mem [0:MEM_WORDS-1];
    (* ram_style = "block" *) reg [63:0] tx_mem [0:MEM_WORDS-1];
    reg [11:0] rx_len [0:DEPTH-1];
    reg [11:0] tx_len [0:DEPTH-1];

    integer si;
    initial begin
        for (si = 0; si < DEPTH; si = si + 1) begin
            rx_len[si] = 12'd0;
            tx_len[si] = 12'd0;
        end
    end

    reg [ORDER:0] rx_wr_b = {(ORDER+1){1'b0}}, rx_wr_g = {(ORDER+1){1'b0}};
    reg [ORDER:0] rx_rd_b = {(ORDER+1){1'b0}}, rx_rd_g = {(ORDER+1){1'b0}};
    reg [ORDER:0] tx_wr_b = {(ORDER+1){1'b0}}, tx_wr_g = {(ORDER+1){1'b0}};
    reg [ORDER:0] tx_rd_b = {(ORDER+1){1'b0}}, tx_rd_g = {(ORDER+1){1'b0}};

    // 2-FF pointer synchronizers
    reg [ORDER:0] rx_rd_g_l1 = {(ORDER+1){1'b0}}, rx_rd_g_l2 = {(ORDER+1){1'b0}};
    reg [ORDER:0] tx_wr_g_l1 = {(ORDER+1){1'b0}}, tx_wr_g_l2 = {(ORDER+1){1'b0}};
    reg [ORDER:0] rx_wr_g_c1 = {(ORDER+1){1'b0}}, rx_wr_g_c2 = {(ORDER+1){1'b0}};
    reg [ORDER:0] tx_rd_g_c1 = {(ORDER+1){1'b0}}, tx_rd_g_c2 = {(ORDER+1){1'b0}};

    // Toggle-pulse CDC for crypto_clk -> line_clk stats
    reg ops_tog_c = 1'b0, drop_tog_c = 1'b0;
    reg [2:0] ops_s_l = 3'd0, drop_s_l = 3'd0;

    wire [ORDER:0] rx_rd_b_l = gray2bin(rx_rd_g_l2);
    wire [ORDER:0] tx_wr_b_l = gray2bin(tx_wr_g_l2);
    wire [ORDER:0] rx_wr_b_c = gray2bin(rx_wr_g_c2);
    wire [ORDER:0] tx_rd_b_c = gray2bin(tx_rd_g_c2);

    assign l_rx_full   = (rx_wr_b[ORDER] != rx_rd_b_l[ORDER]) &&
                         (rx_wr_b[ORDER-1:0] == rx_rd_b_l[ORDER-1:0]);
    assign l_tx_avail  = (tx_wr_b_l != tx_rd_b);
    assign l_tx_rd_len = tx_len[tx_rd_b[ORDER-1:0]];

    assign c_rx_avail  = (rx_wr_b_c != rx_rd_b);
    assign c_rx_rd_len = rx_len[rx_rd_b[ORDER-1:0]];
    assign c_tx_full   = (tx_wr_b[ORDER] != tx_rd_b_c[ORDER]) &&
                         (tx_wr_b[ORDER-1:0] == tx_rd_b_c[ORDER-1:0]);

    // Reset-free BRAM write/read ports
    always @(posedge line_clk) begin
        if (l_rx_we)
            rx_mem[{rx_wr_b[ORDER-1:0], l_rx_waddr}] <= l_rx_wdata;
        if (l_rx_commit)
            rx_len[rx_wr_b[ORDER-1:0]] <= l_rx_commit_len;
        if (l_tx_re)
            l_tx_rdata <= tx_mem[{tx_rd_b[ORDER-1:0], l_tx_raddr}];
    end

    always @(posedge crypto_clk) begin
        if (c_rx_re)
            c_rx_rdata <= rx_mem[{rx_rd_b[ORDER-1:0], c_rx_raddr}];
        if (c_tx_we)
            tx_mem[{tx_wr_b[ORDER-1:0], c_tx_waddr}] <= c_tx_wdata;
        if (c_tx_commit)
            tx_len[tx_wr_b[ORDER-1:0]] <= c_tx_commit_len;
    end

    wire [ORDER:0] ptr_one     = {{ORDER{1'b0}}, 1'b1};
    wire [ORDER:0] rx_wr_b_nxt = rx_wr_b + ptr_one;
    wire [ORDER:0] tx_rd_b_nxt = tx_rd_b + ptr_one;
    wire [ORDER:0] rx_rd_b_nxt = rx_rd_b + ptr_one;
    wire [ORDER:0] tx_wr_b_nxt = tx_wr_b + ptr_one;

    always @(posedge line_clk) begin
        if (lrst) begin
            rx_wr_b       <= {(ORDER+1){1'b0}};
            rx_wr_g       <= {(ORDER+1){1'b0}};
            tx_rd_b       <= {(ORDER+1){1'b0}};
            tx_rd_g       <= {(ORDER+1){1'b0}};
            rx_rd_g_l1    <= {(ORDER+1){1'b0}};
            rx_rd_g_l2    <= {(ORDER+1){1'b0}};
            tx_wr_g_l1    <= {(ORDER+1){1'b0}};
            tx_wr_g_l2    <= {(ORDER+1){1'b0}};
            ops_s_l       <= 3'd0;
            drop_s_l      <= 3'd0;
            l_mb_ops_inc  <= 1'b0;
            l_mb_drop_inc <= 1'b0;
        end else begin
            rx_rd_g_l1 <= rx_rd_g;
            rx_rd_g_l2 <= rx_rd_g_l1;
            tx_wr_g_l1 <= tx_wr_g;
            tx_wr_g_l2 <= tx_wr_g_l1;

            ops_s_l       <= {ops_s_l[1:0], ops_tog_c};
            drop_s_l      <= {drop_s_l[1:0], drop_tog_c};
            l_mb_ops_inc  <= ops_s_l[2]  ^ ops_s_l[1];
            l_mb_drop_inc <= drop_s_l[2] ^ drop_s_l[1];

            if (l_rx_commit) begin
                rx_wr_b <= rx_wr_b_nxt;
                rx_wr_g <= bin2gray(rx_wr_b_nxt);
            end
            if (l_tx_pop) begin
                tx_rd_b <= tx_rd_b_nxt;
                tx_rd_g <= bin2gray(tx_rd_b_nxt);
            end
        end
    end

    always @(posedge crypto_clk) begin
        if (crst) begin
            rx_rd_b    <= {(ORDER+1){1'b0}};
            rx_rd_g    <= {(ORDER+1){1'b0}};
            tx_wr_b    <= {(ORDER+1){1'b0}};
            tx_wr_g    <= {(ORDER+1){1'b0}};
            rx_wr_g_c1 <= {(ORDER+1){1'b0}};
            rx_wr_g_c2 <= {(ORDER+1){1'b0}};
            tx_rd_g_c1 <= {(ORDER+1){1'b0}};
            tx_rd_g_c2 <= {(ORDER+1){1'b0}};
            ops_tog_c  <= 1'b0;
            drop_tog_c <= 1'b0;
        end else begin
            rx_wr_g_c1 <= rx_wr_g;
            rx_wr_g_c2 <= rx_wr_g_c1;
            tx_rd_g_c1 <= tx_rd_g;
            tx_rd_g_c2 <= tx_rd_g_c1;

            if (c_mb_ops_inc)  ops_tog_c  <= ~ops_tog_c;
            if (c_mb_drop_inc) drop_tog_c <= ~drop_tog_c;

            if (c_rx_pop) begin
                rx_rd_b <= rx_rd_b_nxt;
                rx_rd_g <= bin2gray(rx_rd_b_nxt);
            end
            if (c_tx_commit) begin
                tx_wr_b <= tx_wr_b_nxt;
                tx_wr_g <= bin2gray(tx_wr_b_nxt);
            end
        end
    end
endmodule

`default_nettype wire
