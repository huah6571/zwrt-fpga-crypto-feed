// SPDX-License-Identifier: MIT
// AMD UG482 Fig 2-20 GTP reset sequencer with DRP 0x11 bit-11 workaround.
// Runs on free-running 125 MHz init_clk. Locks in FAULT on timeout or late restore.
`timescale 1ns/1ps
`default_nettype none

module gtp_startup #(
    parameter integer HOLD       = 2048,
    parameter integer LIMIT_BITS = 21
) (
    input  wire        clk,
    input  wire        pma,
    input  wire        locked,
    input  wire        drprdy,
    input  wire [15:0] drpdo,
    output wire [15:0] drpdi,
    output wire        drpen,
    output wire        drpwe,
    output reg         pll_reset = 1'b0,
    output reg         txrst     = 1'b1,
    output reg         rxrst     = 1'b1,
    output reg         ready     = 1'b0,
    output reg         running   = 1'b0
);
    localparam [3:0] WAIT    = 4'd0,
                     PLL     = 4'd1,
                     LOCK    = 4'd2,
                     TX      = 4'd3,
                     READ    = 4'd4,
                     RDWAIT  = 4'd5,
                     WRITE   = 4'd6,
                     WRWAIT  = 4'd7,
                     FALL    = 4'd8,
                     RESTORE = 4'd9,
                     ACK     = 4'd10,
                     RUN     = 4'd11,
                     FAULT   = 4'd12;

    reg [3:0] state = WAIT;
    (* ASYNC_REG = "TRUE" *) reg [2:0] ls = 3'd0;
    (* ASYNC_REG = "TRUE" *) reg [2:0] ps = 3'd0;
    reg [LIMIT_BITS-1:0] counter = {LIMIT_BITS{1'b0}};
    reg [5:0]  restore_timer = 6'd0;
    reg [15:0] saved         = 16'd0;
    reg        pma_seen      = 1'b0;

    assign drpdi = (state == WRITE || state == WRWAIT) ? (saved & 16'hf7ff) : saved;
    assign drpen = (state == READ) || (state == WRITE) || (state == RESTORE);
    assign drpwe = (state == WRITE) || (state == RESTORE);

    always @(posedge clk) begin
        ls <= {ls[1:0], locked};
        ps <= {ps[1:0], pma};
        counter <= counter + 1'b1;

        case (state)
            WAIT: begin
                if (counter == HOLD - 1) begin
                    state     <= PLL;
                    counter   <= {LIMIT_BITS{1'b0}};
                    pll_reset <= 1'b1;
                    pma_seen  <= 1'b0;
                end
            end
            PLL: begin
                if (counter == HOLD - 1) begin
                    state     <= LOCK;
                    counter   <= {LIMIT_BITS{1'b0}};
                    pll_reset <= 1'b0;
                end
            end
            LOCK: begin
                if (ls[2]) begin
                    state   <= TX;
                    counter <= {LIMIT_BITS{1'b0}};
                    txrst   <= 1'b0;
                    ready   <= 1'b1;
                end
            end
            TX: begin
                if (counter == HOLD - 1) begin
                    state   <= READ;
                    counter <= {LIMIT_BITS{1'b0}};
                end
            end
            READ: begin
                state <= RDWAIT;
            end
            RDWAIT: begin
                if (drprdy) begin
                    saved <= drpdo;
                    state <= WRITE;
                end
            end
            WRITE: begin
                state <= WRWAIT;
            end
            WRWAIT: begin
                if (drprdy) begin
                    state    <= FALL;
                    pma_seen <= ps[2];
                    rxrst    <= 1'b0;
                end
            end
            FALL: begin
                if (ps[2])
                    pma_seen <= 1'b1;
                if (pma_seen && !ps[2]) begin
                    state         <= RESTORE;
                    restore_timer <= 6'd0;
                end
            end
            RESTORE: begin
                state <= ACK;
            end
            ACK: begin
                restore_timer <= restore_timer + 6'd1;
                if (ps[2] || (&restore_timer)) begin
                    state <= FAULT;
                end else if (drprdy) begin
                    state   <= RUN;
                    running <= 1'b1;
                end
            end
            RUN: begin
                counter <= {LIMIT_BITS{1'b0}};
                if (!ls[2]) begin
                    state   <= WAIT;
                    running <= 1'b0;
                    txrst   <= 1'b1;
                    rxrst   <= 1'b1;
                    ready   <= 1'b0;
                end
            end
            default: begin
                txrst     <= 1'b1;
                rxrst     <= 1'b1;
                ready     <= 1'b0;
                running   <= 1'b0;
                pll_reset <= 1'b0;
                if (counter == HOLD - 1) begin
                    state   <= WAIT;
                    counter <= {LIMIT_BITS{1'b0}};
                end else begin
                    state <= FAULT;
                end
            end
        endcase

        if (((&counter) && state >= LOCK && state < RUN) ||
            (!ls[2] && state >= TX && state < RUN)) begin
            state   <= FAULT;
            running <= 1'b0;
            ready   <= 1'b0;
            txrst   <= 1'b1;
            rxrst   <= 1'b1;
        end
    end
endmodule

`default_nettype wire
