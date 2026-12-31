// SPDX-License-Identifier: MIT
// Unified 512-slot Key BRAM (shared by Mode A, Mode B, SPI0 & 0x88B6 mgmt).
// Entry layout (260 bits):
//   [259]     valid
//   [258]     dir (0=enc/dual, 1=dec)
//   [257:256] alg (0=AES-128-GCM, 1=AES-256-GCM, 2=ChaCha20-Poly1305)
//   [255:0]   key (BE network byte order; AES-128 uses [255:128])
`timescale 1ns/1ps
`default_nettype none

module key_table (
    input  wire         clk,
    // Write port (control plane)
    input  wire         wr_en,
    input  wire [8:0]   wr_addr,
    input  wire         wr_valid,
    input  wire         wr_dir,
    input  wire [1:0]   wr_alg,
    input  wire [255:0] wr_key,
    // Read port (1-cycle synchronous latency)
    input  wire         rd_en,
    input  wire [8:0]   rd_addr,
    output wire         rd_valid,
    output wire         rd_dir,
    output wire [1:0]   rd_alg,
    output wire [255:0] rd_key
);
    (* ram_style = "block" *) reg [259:0] mem [0:511];
    reg [259:0] rd_q = 260'd0;

    integer i;
    initial begin
        for (i = 0; i < 512; i = i + 1)
            mem[i] = 260'd0;
    end

    always @(posedge clk) begin
        if (wr_en)
            mem[wr_addr] <= {wr_valid, wr_dir, wr_alg, wr_key};
        if (rd_en)
            rd_q <= mem[rd_addr];
    end

    assign rd_valid = rd_q[259];
    assign rd_dir   = rd_q[258];
    assign rd_alg   = rd_q[257:256];
    assign rd_key   = rd_q[255:0];
endmodule

`default_nettype wire
