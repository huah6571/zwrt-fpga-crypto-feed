// SPDX-License-Identifier: MIT
// In-place 16-slot (ORDER=4, 32 KiB RX + 32 KiB TX) dual-clock BRAM CDC ring
// with random-access out-of-order RX slot selection & single-bit-Gray retirement:
//   line_clk   (156.25 MHz, m4_frame_engine)
//   crypto_clk (125.00 MHz, mode_b_engine)
`timescale 1ns/1ps
`default_nettype none

module mode_b_reorder_ring #(
    parameter integer ORDER = 4
) (
    // Line clock domain (156.25 MHz)
    input  wire                 line_clk,
    input  wire                 line_rst,
    input  wire                 l_rx_we,
    input  wire [7:0]           l_rx_waddr,
    input  wire [63:0]          l_rx_wdata,
    input  wire                 l_rx_commit,
    input  wire [11:0]          l_rx_commit_len,
    output wire                 l_rx_full,
    output wire                 l_tx_avail,
    output wire [11:0]          l_tx_rd_len,
    input  wire                 l_tx_re,
    input  wire [7:0]           l_tx_raddr,
    output reg  [63:0]          l_tx_rdata = 64'd0,
    input  wire                 l_tx_pop,
    output reg                  l_mb_ops_inc  = 1'b0,
    output reg                  l_mb_drop_inc = 1'b0,

    // Crypto clock domain (125.00 MHz)
    input  wire                 crypto_clk,
    input  wire                 crypto_rst,
    output reg  [(1<<ORDER)-1:0]   c_rx_valid_mask = {(1<<ORDER){1'b0}},
    output wire [8*(1<<ORDER)-1:0] c_rx_tag_flat,
    output wire [ORDER-1:0]        c_rx_head_idx,
    input  wire [ORDER-1:0]        c_rx_sel,
    output wire [11:0]             c_rx_rd_len,
    input  wire                 c_rx_re,
    input  wire [7:0]           c_rx_raddr,
    output reg  [63:0]          c_rx_rdata = 64'd0,
    input  wire                 c_rx_pop,
    input  wire                 c_tx_we,
    input  wire [7:0]           c_tx_waddr,
    input  wire [63:0]          c_tx_wdata,
    input  wire                 c_tx_commit,
    input  wire [11:0]          c_tx_commit_len,
    output wire                 c_tx_full,
    input  wire                 c_mb_ops_inc,
    input  wire                 c_mb_drop_inc
);
    localparam integer DEPTH     = (1 << ORDER);
    localparam integer MEM_WORDS = DEPTH * 256;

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

    (* ram_style = "block" *) reg [63:0] rx_mem [0:MEM_WORDS-1];
    (* ram_style = "block" *) reg [63:0] tx_mem [0:MEM_WORDS-1];
    reg [11:0] rx_len [0:DEPTH-1];
    reg [7:0]  rx_tag [0:DEPTH-1];
    reg [11:0] tx_len [0:DEPTH-1];
    reg [7:0]  rx_tag_cur = 8'd0;
    reg [DEPTH-1:0] rx_done_mask = {DEPTH{1'b0}};

    integer si;
    initial begin
        for (si = 0; si < DEPTH; si = si + 1) begin
            rx_len[si] = 12'd0;
            rx_tag[si] = 8'd0;
            tx_len[si] = 12'd0;
        end
    end

    reg [ORDER:0] rx_wr_b = {(ORDER+1){1'b0}}, rx_wr_g = {(ORDER+1){1'b0}};
    reg [ORDER:0] rx_rd_b = {(ORDER+1){1'b0}}, rx_rd_g = {(ORDER+1){1'b0}};
    reg [ORDER:0] tx_wr_b = {(ORDER+1){1'b0}}, tx_wr_g = {(ORDER+1){1'b0}};
    reg [ORDER:0] tx_rd_b = {(ORDER+1){1'b0}}, tx_rd_g = {(ORDER+1){1'b0}};

    (* ASYNC_REG = "TRUE" *) reg [ORDER:0] rx_rd_g_l1 = {(ORDER+1){1'b0}}, rx_rd_g_l2 = {(ORDER+1){1'b0}};
    (* ASYNC_REG = "TRUE" *) reg [ORDER:0] tx_wr_g_l1 = {(ORDER+1){1'b0}}, tx_wr_g_l2 = {(ORDER+1){1'b0}};
    (* ASYNC_REG = "TRUE" *) reg [ORDER:0] rx_wr_g_c1 = {(ORDER+1){1'b0}}, rx_wr_g_c2 = {(ORDER+1){1'b0}};
    (* ASYNC_REG = "TRUE" *) reg [ORDER:0] tx_rd_g_c1 = {(ORDER+1){1'b0}}, tx_rd_g_c2 = {(ORDER+1){1'b0}};

    reg ops_tog_c = 1'b0, drop_tog_c = 1'b0;
    (* ASYNC_REG = "TRUE" *) reg [2:0] ops_s_l = 3'd0, drop_s_l = 3'd0;

    wire [ORDER:0] rx_rd_b_l = gray2bin(rx_rd_g_l2);
    wire [ORDER:0] tx_wr_b_l = gray2bin(tx_wr_g_l2);
    wire [ORDER:0] rx_wr_b_c = gray2bin(rx_wr_g_c2);
    wire [ORDER:0] tx_rd_b_c = gray2bin(tx_rd_g_c2);
    wire [ORDER:0] rx_occ    = rx_wr_b_c - rx_rd_b;

    assign l_rx_full     = (rx_wr_b[ORDER] != rx_rd_b_l[ORDER]) &&
                           (rx_wr_b[ORDER-1:0] == rx_rd_b_l[ORDER-1:0]);
    assign l_tx_avail    = (tx_wr_b_l != tx_rd_b);
    assign l_tx_rd_len   = tx_len[tx_rd_b[ORDER-1:0]];
    assign c_rx_head_idx = rx_rd_b[ORDER-1:0];
    assign c_rx_rd_len   = rx_len[c_rx_sel];
    assign c_tx_full     = (tx_wr_b[ORDER] != tx_rd_b_c[ORDER]) &&
                           (tx_wr_b[ORDER-1:0] == tx_rd_b_c[ORDER-1:0]);

    genvar gs;
    generate
        for (gs = 0; gs < DEPTH; gs = gs + 1) begin : gen_slot_view
            wire [ORDER-1:0] s_idx = gs[ORDER-1:0];
            wire [ORDER-1:0] rel_s = s_idx - rx_rd_b[ORDER-1:0];
            wire slot_v_w = ({1'b0, rel_s} < rx_occ) && !rx_done_mask[gs] &&
                            !(c_rx_pop && (c_rx_sel == s_idx));
            always @(posedge crypto_clk) begin
                if (crst) c_rx_valid_mask[gs] <= 1'b0;
                else      c_rx_valid_mask[gs] <= slot_v_w;
            end
            assign c_rx_tag_flat[gs*8 +: 8]    = rx_tag[gs];
        end
    endgenerate

    wire [7:0] rx_tag_commit =
        (l_rx_we && (l_rx_waddr == 8'd2)) ? l_rx_wdata[39:32] :
        (l_rx_we && (l_rx_waddr == 8'd0)) ? 8'd0              : rx_tag_cur;

    // Reset-free BRAM write/read ports for clean RAMB36E1 inference
    always @(posedge line_clk) begin
        if (l_rx_we) begin
            rx_mem[{rx_wr_b[ORDER-1:0], l_rx_waddr}] <= l_rx_wdata;
            if (l_rx_waddr == 8'd0)      rx_tag_cur <= 8'd0;
            else if (l_rx_waddr == 8'd2) rx_tag_cur <= l_rx_wdata[39:32];
        end
        if (l_rx_commit) begin
            rx_len[rx_wr_b[ORDER-1:0]] <= l_rx_commit_len;
            rx_tag[rx_wr_b[ORDER-1:0]] <= rx_tag_commit;
        end
        if (l_tx_re)
            l_tx_rdata <= tx_mem[{tx_rd_b[ORDER-1:0], l_tx_raddr}];
    end

    always @(posedge crypto_clk) begin
        if (c_rx_re)
            c_rx_rdata <= rx_mem[{c_rx_sel, c_rx_raddr}];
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

    wire head_retire = (rx_occ != {(ORDER+1){1'b0}}) &&
                       (rx_done_mask[rx_rd_b[ORDER-1:0]] ||
                        (c_rx_pop && (c_rx_sel == rx_rd_b[ORDER-1:0])));

    always @(posedge line_clk) begin
        if (lrst) begin
            rx_wr_b <= {(ORDER+1){1'b0}}; rx_wr_g <= {(ORDER+1){1'b0}};
            tx_rd_b <= {(ORDER+1){1'b0}}; tx_rd_g <= {(ORDER+1){1'b0}};
            rx_rd_g_l1 <= {(ORDER+1){1'b0}}; rx_rd_g_l2 <= {(ORDER+1){1'b0}};
            tx_wr_g_l1 <= {(ORDER+1){1'b0}}; tx_wr_g_l2 <= {(ORDER+1){1'b0}};
            ops_s_l <= 3'd0; drop_s_l <= 3'd0;
            l_mb_ops_inc <= 1'b0; l_mb_drop_inc <= 1'b0;
        end else begin
            rx_rd_g_l1 <= rx_rd_g; rx_rd_g_l2 <= rx_rd_g_l1;
            tx_wr_g_l1 <= tx_wr_g; tx_wr_g_l2 <= tx_wr_g_l1;
            ops_s_l <= {ops_s_l[1:0], ops_tog_c};
            drop_s_l <= {drop_s_l[1:0], drop_tog_c};
            l_mb_ops_inc  <= ops_s_l[2]  ^ ops_s_l[1];
            l_mb_drop_inc <= drop_s_l[2] ^ drop_s_l[1];
            if (l_rx_commit) begin rx_wr_b <= rx_wr_b_nxt; rx_wr_g <= bin2gray(rx_wr_b_nxt); end
            if (l_tx_pop)    begin tx_rd_b <= tx_rd_b_nxt; tx_rd_g <= bin2gray(tx_rd_b_nxt); end
        end
    end

    always @(posedge crypto_clk) begin
        if (crst) begin
            rx_rd_b <= {(ORDER+1){1'b0}}; rx_rd_g <= {(ORDER+1){1'b0}};
            tx_wr_b <= {(ORDER+1){1'b0}}; tx_wr_g <= {(ORDER+1){1'b0}};
            rx_wr_g_c1 <= {(ORDER+1){1'b0}}; rx_wr_g_c2 <= {(ORDER+1){1'b0}};
            tx_rd_g_c1 <= {(ORDER+1){1'b0}}; tx_rd_g_c2 <= {(ORDER+1){1'b0}};
            rx_done_mask <= {DEPTH{1'b0}};
            ops_tog_c <= 1'b0; drop_tog_c <= 1'b0;
        end else begin
            rx_wr_g_c1 <= rx_wr_g; rx_wr_g_c2 <= rx_wr_g_c1;
            tx_rd_g_c1 <= tx_rd_g; tx_rd_g_c2 <= tx_rd_g_c1;
            if (c_mb_ops_inc)  ops_tog_c  <= ~ops_tog_c;
            if (c_mb_drop_inc) drop_tog_c <= ~drop_tog_c;
            if (c_rx_pop && (c_rx_sel != rx_rd_b[ORDER-1:0]))
                rx_done_mask[c_rx_sel] <= 1'b1;
            if (head_retire) begin
                rx_done_mask[rx_rd_b[ORDER-1:0]] <= 1'b0;
                rx_rd_b <= rx_rd_b_nxt;
                rx_rd_g <= bin2gray(rx_rd_b_nxt);
            end
            if (c_tx_commit) begin tx_wr_b <= tx_wr_b_nxt; tx_wr_g <= bin2gray(tx_wr_b_nxt); end
        end
    end
endmodule

`default_nettype wire
