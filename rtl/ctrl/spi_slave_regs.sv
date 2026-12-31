// SPDX-License-Identifier: MIT
// Stock G7615 spi0.0 Control-Plane Slave Bridge (Mode 0, MSB-first, 15-bit addr + 32-bit BE data):
//   Read : TX 3B [0|addr[14:8], addr[7:0], dummy_0x00] -> RX 4B [rdata[31:0] BE]
//   Write: TX 7B [1|addr[14:8], addr[7:0], wdata[31:0] BE, trail_0x00]
// Oversampled cleanly in system clk (e.g. 156.25 MHz line_clk for <= 25 MHz SPI SCK).
`timescale 1ns/1ps
`default_nettype none

module spi_slave_regs (
    input  wire        clk,
    input  wire        rst,
    input  wire        spi_cs_n,
    input  wire        spi_sck,
    input  wire        spi_mosi,
    output reg         spi_miso  = 1'b0,
    output reg         reg_we    = 1'b0,
    output reg  [15:0] reg_addr  = 16'd0,
    output reg  [31:0] reg_wdata = 32'd0,
    input  wire [31:0] reg_rdata
);
    reg [2:0] cs_s = 3'b111, sck_s = 3'b000;
    reg [1:0] mosi_s = 2'b00;
    wire cs_act   = !cs_s[2];
    wire sck_rise = cs_act && !sck_s[2] &&  sck_s[1];
    wire sck_fall = cs_act &&  sck_s[2] && !sck_s[1];

    reg [6:0]  bit_cnt = 7'd0;
    reg        is_wr   = 1'b0;
    reg [47:0] sh_in   = 48'd0;
    reg [31:0] sh_out  = 32'd0;
    reg [2:0]  rd_wait = 3'b000;
    wire       unused_spi = sh_in[47];

    always @(posedge clk) begin
        if (rst) begin
            cs_s <= 3'b111; sck_s <= 3'b000; mosi_s <= 2'b00;
            bit_cnt <= 7'd0; is_wr <= 1'b0; spi_miso <= 1'b0;
            reg_we <= 1'b0; reg_addr <= 16'd0; reg_wdata <= 32'd0;
            rd_wait <= 3'b000; sh_in <= 48'd0; sh_out <= 32'd0;
        end else begin
            cs_s <= {cs_s[1:0], spi_cs_n};
            sck_s <= {sck_s[1:0], spi_sck};
            mosi_s <= {mosi_s[0], spi_mosi};
            reg_we <= 1'b0;
            rd_wait <= {rd_wait[1:0], 1'b0};
            if (rd_wait[2]) sh_out <= reg_rdata;

            if (!cs_act) begin
                bit_cnt <= 7'd0; spi_miso <= 1'b0;
            end else begin
                if (sck_rise) begin
                    sh_in   <= {sh_in[46:0], mosi_s[1]};
                    bit_cnt <= bit_cnt + 7'd1;
                    if (bit_cnt == 7'd0) is_wr <= mosi_s[1];
                    if ((bit_cnt == 7'd15) && !is_wr) begin
                        reg_addr <= {1'b0, sh_in[13:0], mosi_s[1]};
                        rd_wait  <= 3'b001;
                    end
                    if ((bit_cnt == 7'd47) && is_wr) begin
                        reg_we    <= 1'b1;
                        reg_addr  <= {1'b0, sh_in[45:31]};
                        reg_wdata <= {sh_in[30:0], mosi_s[1]};
                    end
                end
                if (sck_fall && !is_wr && (bit_cnt >= 7'd24) && (bit_cnt <= 7'd55)) begin
                    spi_miso <= sh_out[31];
                    sh_out   <= {sh_out[30:0], 1'b0};
                end
            end
        end
    end
endmodule

`default_nettype wire
