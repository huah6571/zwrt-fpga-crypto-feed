// SPDX-License-Identifier: MIT
// 16-bit Clause 36 2500BASE-X MAC @ 156.25 MHz (low octet first).
// - RX: aligns both even and odd /S/ (0xFB), strips preamble/SFD and 4B FCS,
//       checks IEEE 802.3 CRC-32 residual (0xDEBB20E3), length 60..2044B,
//       symbol errors, and odd/even /T/ (0xFD) termination.
// - TX: prepends /S/ + 6x0x55 + 0xD5, pads to >= 60B, appends 4B FCS for both
//       even and odd tkeep, emits /T/ + /R/ + >= 12B /I/ IPG.
`timescale 1ns/1ps
`default_nettype none

module eth_mac_2500 (
    input  wire        clk,
    input  wire        rst,
    input  wire        link_up,
    // PCS side (16-bit, low octet first)
    input  wire [15:0] rx_d,
    input  wire [1:0]  rx_k,
    input  wire        rx_err,
    output reg  [15:0] tx_d = 16'h50bc,
    output reg  [1:0]  tx_k = 2'b01,
    // RX AXI-Stream (store-and-forward, no backpressure)
    output reg  [15:0] rx_tdata     = 16'd0,
    output reg  [1:0]  rx_tkeep     = 2'b00,
    output reg         rx_tvalid    = 1'b0,
    output reg         rx_tlast     = 1'b0,
    output reg         rx_tuser_err = 1'b0,
    // TX AXI-Stream
    input  wire [15:0] tx_tdata,
    input  wire [1:0]  tx_tkeep,
    input  wire        tx_tvalid,
    output wire        tx_tready,
    input  wire        tx_tlast
);
    localparam [31:0] CRC_INIT     = 32'hffff_ffff;
    localparam [31:0] CRC_RESIDUAL = 32'hdebb_20e3;
    localparam [12:0] MIN_FRAME_B  = 13'd60;
    localparam [12:0] MAX_FRAME_B  = 13'd2044;

    // -------------------------------------------------------------------------
    // RX Byte Realigner + Preamble/SFD + 3-word FCS-stripper
    // -------------------------------------------------------------------------
    localparam [1:0] RX_IDLE     = 2'd0,
                     RX_PREAMBLE = 2'd1,
                     RX_DATA     = 2'd2,
                     RX_TAIL_ODD = 2'd3;

    reg [1:0]  rx_state   = RX_IDLE;
    reg        odd_align  = 1'b0;
    reg [7:0]  prev_byte  = 8'd0;
    reg        prev_k     = 1'b0;
    reg        prev_err   = 1'b0;
    reg        pre_first  = 1'b0;

    reg [15:0] p0 = 16'd0, p1 = 16'd0, p2 = 16'd0;
    reg [1:0]  p_cnt = 2'd0;
    reg [31:0] rx_crc       = CRC_INIT;
    reg [12:0] rx_byte_cnt  = 13'd0;
    reg        rx_frame_err = 1'b0;
    reg [7:0]  tail_byte    = 8'd0;
    reg        tail_err     = 1'b0;

    wire [15:0] al_d   = odd_align ? {rx_d[7:0], prev_byte} : rx_d;
    wire [1:0]  al_k   = odd_align ? {rx_k[0], prev_k}      : rx_k;
    wire        al_err = odd_align ? (rx_err | prev_err)    : rx_err;

    wire [31:0] rx_crc8, rx_crc16;
    crc32_eth16 u_rx_crc (
        .crc_in(rx_crc),
        .data_in(al_d),
        .crc_out8(rx_crc8),
        .crc_out16(rx_crc16)
    );

    reg rx_even_len_ok_r = 1'b0;
    reg rx_odd_len_ok_r  = 1'b0;

    always @(posedge clk) begin
        if (rst) begin
            rx_state     <= RX_IDLE;
            odd_align    <= 1'b0;
            prev_byte    <= 8'd0;
            prev_k       <= 1'b0;
            prev_err     <= 1'b0;
            pre_first    <= 1'b0;
            p0           <= 16'd0;
            p1           <= 16'd0;
            p2           <= 16'd0;
            p_cnt        <= 2'd0;
            rx_crc       <= CRC_INIT;
            rx_byte_cnt  <= 13'd0;
            rx_even_len_ok_r <= 1'b0;
            rx_odd_len_ok_r  <= 1'b0;
            rx_frame_err <= 1'b0;
            tail_byte    <= 8'd0;
            tail_err     <= 1'b0;
            rx_tdata     <= 16'd0;
            rx_tkeep     <= 2'b00;
            rx_tvalid    <= 1'b0;
            rx_tlast     <= 1'b0;
            rx_tuser_err <= 1'b0;
        end else begin
            // Defaults
            rx_tvalid    <= 1'b0;
            rx_tlast     <= 1'b0;
            rx_tuser_err <= 1'b0;

            prev_byte <= rx_d[15:8];
            prev_k    <= rx_k[1];
            prev_err  <= rx_err;

            case (rx_state)
                RX_IDLE: begin
                    p_cnt        <= 2'd0;
                    rx_crc       <= CRC_INIT;
                    rx_byte_cnt  <= 13'd0;
            rx_even_len_ok_r <= 1'b0;
            rx_odd_len_ok_r  <= 1'b0;
                    rx_frame_err <= 1'b0;
                    if (rx_k[0] && (rx_d[7:0] == 8'hfb)) begin
                        odd_align <= 1'b0;
                        pre_first <= 1'b0;
                        rx_state  <= RX_PREAMBLE;
                        if (rx_err || rx_k[1] || (rx_d[15:8] != 8'h55))
                            rx_frame_err <= 1'b1;
                    end else if (rx_k[1] && (rx_d[15:8] == 8'hfb)) begin
                        odd_align <= 1'b1;
                        pre_first <= 1'b1;
                        prev_err  <= 1'b0;
                        rx_state  <= RX_PREAMBLE;
                    end
                end

                RX_PREAMBLE: begin
                    pre_first <= 1'b0;
                    if (al_err)
                        rx_frame_err <= 1'b1;
                    if (pre_first && (al_k == 2'b01) && (al_d[7:0] == 8'hfb)) begin
                        if (al_d[15:8] != 8'h55)
                            rx_frame_err <= 1'b1;
                    end else if ((al_k == 2'b00) && (al_d == 16'h5555)) begin
                        // stay in preamble
                    end else if ((al_k == 2'b00) && (al_d == 16'hd555)) begin
                        rx_state    <= RX_DATA;
                        p_cnt       <= 2'd0;
                        rx_crc      <= CRC_INIT;
                        rx_byte_cnt <= 13'd0;
                            rx_even_len_ok_r <= 1'b0;
                            rx_odd_len_ok_r  <= 1'b0;
                    end else if (al_k != 2'b00) begin
                        // Aborted before SFD
                        rx_state <= RX_IDLE;
                    end else begin
                        // Invalid preamble byte
                        rx_frame_err <= 1'b1;
                        if (al_d[15:8] == 8'hd5) begin
                            rx_state    <= RX_DATA;
                            p_cnt       <= 2'd0;
                            rx_crc      <= CRC_INIT;
                            rx_byte_cnt <= 13'd0;
                            rx_even_len_ok_r <= 1'b0;
                            rx_odd_len_ok_r  <= 1'b0;
                        end
                    end
                end

                RX_DATA: begin
                    if (al_k[0] && (al_d[7:0] == 8'hfd)) begin
                        // Even termination (/T/ on lane 0)
                        rx_state <= RX_IDLE;
                        if (p_cnt == 2'd3) begin
                            rx_tdata     <= p2;
                            rx_tkeep     <= 2'b11;
                            rx_tvalid    <= 1'b1;
                            rx_tlast     <= 1'b1;
                            rx_tuser_err <= rx_frame_err || al_err ||
                                            (rx_crc != CRC_RESIDUAL) ||
                                            !rx_even_len_ok_r;
                        end else begin
                            rx_tdata     <= 16'd0;
                            rx_tkeep     <= 2'b00;
                            rx_tvalid    <= 1'b1;
                            rx_tlast     <= 1'b1;
                            rx_tuser_err <= 1'b1;
                        end
                    end else if (!al_k[0] && al_k[1] && (al_d[15:8] == 8'hfd)) begin
                        // Odd termination (/T/ on lane 1, lane 0 is final FCS byte)
                        if (p_cnt == 2'd3) begin
                            rx_tdata     <= p2;
                            rx_tkeep     <= 2'b11;
                            rx_tvalid    <= 1'b1;
                            rx_tlast     <= 1'b0;
                            rx_tuser_err <= 1'b0;
                            tail_byte    <= p1[7:0];
                            tail_err     <= rx_frame_err || al_err ||
                                            (rx_crc8 != CRC_RESIDUAL) ||
                                            !rx_odd_len_ok_r;
                            rx_state     <= RX_TAIL_ODD;
                        end else begin
                            rx_tdata     <= 16'd0;
                            rx_tkeep     <= 2'b00;
                            rx_tvalid    <= 1'b1;
                            rx_tlast     <= 1'b1;
                            rx_tuser_err <= 1'b1;
                            rx_state     <= RX_IDLE;
                        end
                    end else begin
                        if (al_err || (al_k != 2'b00))
                            rx_frame_err <= 1'b1;
                        rx_crc <= rx_crc16;
                        if (rx_byte_cnt < 13'd4096)
                            rx_byte_cnt <= rx_byte_cnt + 13'd2;
                        rx_even_len_ok_r <= (rx_byte_cnt >= (MIN_FRAME_B + 13'd2)) &&
                                            (rx_byte_cnt <= (MAX_FRAME_B + 13'd2));
                        rx_odd_len_ok_r  <= (rx_byte_cnt >= (MIN_FRAME_B + 13'd1)) &&
                                            (rx_byte_cnt <= (MAX_FRAME_B + 13'd1));
                        if (p_cnt == 2'd3) begin
                            rx_tdata     <= p2;
                            rx_tkeep     <= 2'b11;
                            rx_tvalid    <= 1'b1;
                            rx_tlast     <= 1'b0;
                            rx_tuser_err <= 1'b0;
                        end else begin
                            p_cnt <= p_cnt + 2'd1;
                        end
                        p2 <= p1;
                        p1 <= p0;
                        p0 <= al_d;
                    end
                end

                RX_TAIL_ODD: begin
                    rx_tdata     <= {8'h00, tail_byte};
                    rx_tkeep     <= 2'b01;
                    rx_tvalid    <= 1'b1;
                    rx_tlast     <= 1'b1;
                    rx_tuser_err <= tail_err;
                    rx_state     <= RX_IDLE;
                end

                default: rx_state <= RX_IDLE;
            endcase
        end
    end

    // -------------------------------------------------------------------------
    // TX Path: Preamble/SFD + Auto-pad (60B) + CRC-32 + /T/ /R/ + IPG (>= 12B)
    // -------------------------------------------------------------------------
    localparam [3:0] TX_IDLE   = 4'd0,
                     TX_PRE0   = 4'd1,
                     TX_PRE1   = 4'd2,
                     TX_PRE2   = 4'd3,
                     TX_PRE3   = 4'd4,
                     TX_DATA   = 4'd5,
                     TX_PAD    = 4'd6,
                     TX_FCS_E0 = 4'd7,
                     TX_FCS_E1 = 4'd8,
                     TX_FCS_E2 = 4'd9,
                     TX_FCS_O1 = 4'd10,
                     TX_FCS_O2 = 4'd11,
                     TX_FCS_O3 = 4'd12,
                     TX_IPG    = 4'd13;

    reg [3:0]  tx_state = TX_IDLE;
    reg [31:0] tx_crc   = CRC_INIT;
    reg [23:0] fcs_reg  = 24'd0;
    reg [4:0]  tx_wcnt  = 5'd0; // saturates at 30 words (60 bytes)
    reg [3:0]  ipg_cnt  = 4'd0;
    // 1-cycle TX input register: drives u_tx_crc directly from local FFs (0 LUT muxes)
    reg [15:0] s_data   = 16'd0;
    reg [1:0]  s_keep   = 2'b00;
    reg        s_last   = 1'b0;
    reg        s_valid  = 1'b0;

    wire [31:0] tx_crc8, tx_crc16;
    crc32_eth16 u_tx_crc (
        .crc_in(tx_crc),
        .data_in(s_data),
        .crc_out8(tx_crc8),
        .crc_out16(tx_crc16)
    );

    wire [31:0] fcs_even = ~tx_crc;
    wire [31:0] fcs_odd  = ~tx_crc8;

    assign tx_tready = (tx_state == TX_PRE3) || ((tx_state == TX_DATA) && !s_last);

    always @(posedge clk) begin
        if (rst) begin
            tx_state <= TX_IDLE;
            tx_d     <= 16'h50bc;
            tx_k     <= 2'b01;
            tx_crc   <= CRC_INIT;
            fcs_reg  <= 24'd0;
            tx_wcnt  <= 5'd0;
            ipg_cnt  <= 4'd0;
            s_data   <= 16'd0;
            s_keep   <= 2'b00;
            s_last   <= 1'b0;
            s_valid  <= 1'b0;
        end else begin
            case (tx_state)
                TX_IDLE: begin
                    tx_d <= 16'h50bc;
                    tx_k <= 2'b01;
                    if (link_up && tx_tvalid) begin
                        tx_state <= TX_PRE0;
                        tx_crc   <= CRC_INIT;
                        tx_wcnt  <= 5'd0;
                    end
                end
                TX_PRE0: begin
                    tx_d     <= 16'h55fb;
                    tx_k     <= 2'b01;
                    tx_state <= TX_PRE1;
                end
                TX_PRE1: begin
                    tx_d     <= 16'h5555;
                    tx_k     <= 2'b00;
                    tx_state <= TX_PRE2;
                end
                TX_PRE2: begin
                    tx_d     <= 16'h5555;
                    tx_k     <= 2'b00;
                    tx_state <= TX_PRE3;
                end
                TX_PRE3: begin
                    tx_d     <= 16'hd555;
                    tx_k     <= 2'b00;
                    s_data   <= (tx_tlast && (tx_tkeep == 2'b01)) ? {8'h00, tx_tdata[7:0]} : tx_tdata;
                    s_keep   <= tx_tkeep;
                    s_last   <= tx_tlast;
                    s_valid  <= tx_tvalid;
                    tx_state <= TX_DATA;
                end
                TX_DATA: begin
                    if (s_valid) begin
                        if (!s_last) begin
                            tx_d    <= s_data;
                            tx_k    <= 2'b00;
                            tx_crc  <= tx_crc16;
                            if (tx_wcnt != 5'd30) tx_wcnt <= tx_wcnt + 5'd1;
                            s_data  <= (tx_tlast && (tx_tkeep == 2'b01)) ? {8'h00, tx_tdata[7:0]} : tx_tdata;
                            s_keep  <= tx_tkeep;
                            s_last  <= tx_tlast;
                            s_valid <= tx_tvalid;
                        end else if (s_keep == 2'b01) begin
                            s_valid <= 1'b0;
                            s_last  <= 1'b0;
                            s_data  <= 16'h0000;
                            if (tx_wcnt != 5'd30) begin
                                tx_d     <= {8'h00, s_data[7:0]};
                                tx_k     <= 2'b00;
                                tx_crc   <= tx_crc16;
                                tx_wcnt  <= tx_wcnt + 5'd1;
                                tx_state <= (tx_wcnt < 5'd29) ? TX_PAD : TX_FCS_E0;
                            end else begin
                                tx_d     <= {fcs_odd[7:0], s_data[7:0]};
                                tx_k     <= 2'b00;
                                fcs_reg  <= fcs_odd[31:8];
                                tx_state <= TX_FCS_O1;
                            end
                        end else begin
                            s_valid  <= 1'b0;
                            s_last   <= 1'b0;
                            s_data   <= 16'h0000;
                            tx_d     <= s_data;
                            tx_k     <= 2'b00;
                            tx_crc   <= tx_crc16;
                            if (tx_wcnt != 5'd30) tx_wcnt <= tx_wcnt + 5'd1;
                            tx_state <= (tx_wcnt < 5'd29) ? TX_PAD : TX_FCS_E0;
                        end
                    end else begin
                        s_valid  <= 1'b0;
                        s_last   <= 1'b0;
                        tx_d     <= 16'hf7fd;
                        tx_k     <= 2'b11;
                        ipg_cnt  <= 4'd6;
                        tx_state <= TX_IPG;
                    end
                end
                TX_PAD: begin
                    tx_d    <= 16'h0000;
                    tx_k    <= 2'b00;
                    tx_crc  <= tx_crc16;
                    tx_wcnt <= tx_wcnt + 5'd1;
                    if (tx_wcnt >= 5'd29)
                        tx_state <= TX_FCS_E0;
                end
                TX_FCS_E0: begin
                    tx_d     <= fcs_even[15:0];
                    tx_k     <= 2'b00;
                    fcs_reg  <= fcs_even[31:8];
                    tx_state <= TX_FCS_E1;
                end
                TX_FCS_E1: begin
                    tx_d     <= fcs_reg[23:8];
                    tx_k     <= 2'b00;
                    tx_state <= TX_FCS_E2;
                end
                TX_FCS_E2: begin
                    tx_d     <= 16'hf7fd; // { /R/, /T/ }
                    tx_k     <= 2'b11;
                    ipg_cnt  <= 4'd5;
                    tx_state <= TX_IPG;
                end
                TX_FCS_O1: begin
                    tx_d     <= fcs_reg[15:0];
                    tx_k     <= 2'b00;
                    tx_state <= TX_FCS_O2;
                end
                TX_FCS_O2: begin
                    tx_d     <= {8'hfd, fcs_reg[23:16]}; // { /T/, fcs[31:24] }
                    tx_k     <= 2'b10;
                    tx_state <= TX_FCS_O3;
                end
                TX_FCS_O3: begin
                    tx_d     <= 16'hf7f7; // { /R/, /R/ }
                    tx_k     <= 2'b11;
                    ipg_cnt  <= 4'd5;
                    tx_state <= TX_IPG;
                end
                TX_IPG: begin
                    tx_d <= 16'h50bc;
                    tx_k <= 2'b01;
                    if (ipg_cnt == 4'd0)
                        tx_state <= TX_IDLE;
                    else
                        ipg_cnt <= ipg_cnt - 4'd1;
                end
                default: tx_state <= TX_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
