// SPDX-License-Identifier: MIT
`timescale 1ns/1ps
module tb_sanity;
    logic clk = 1'b0;
    logic rst_n = 1'b0;
    logic en = 1'b0;
    logic [31:0] count;

    always #4 clk <= ~clk;

    sanity_counter #(.WIDTH(32)) dut (
        .clk(clk),
        .rst_n(rst_n),
        .en(en),
        .count(count)
    );

    initial begin
        repeat (3) @(negedge clk);
        rst_n = 1'b1;
        en = 1'b1;
        repeat (10) @(posedge clk);
        #1;
        if (count !== 32'd10) begin
            $display("FAIL: expected 10, got %0d", count);
            $fatal(1);
        end
        $display("PASS: sanity_counter reached %0d", count);
        $finish;
    end
endmodule
