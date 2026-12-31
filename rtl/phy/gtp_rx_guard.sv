// SPDX-License-Identifier: MIT
// RX elastic buffer recovery and link qualification for forced 2500BASE-X.
// Qualifies 16 consecutive clean Clause 36 /I1/ or /I2/ idles across a
// post-acquisition RXBUFRESET pulse before asserting link.
`timescale 1ns/1ps
`default_nettype none

module gtp_rx_guard #(
    parameter integer LOG_WAIT = 17
) (
    input  wire        clk,
    input  wire        rst,
    input  wire        ready,
    input  wire        aligned,
    input  wire        realign,
    input  wire        rx_fault,
    input  wire        tx_fault,
    input  wire        code_error,
    input  wire [15:0] data,
    input  wire [1:0]  k,
    output wire        align,
    output wire        link,
    output reg         clear = 1'b0
);
    localparam [2:0] SEEK    = 3'd0,
                     ACQUIRE = 3'd1,
                     PULSE   = 3'd2,
                     SETTLE  = 3'd3,
                     CHECK   = 3'd4,
                     LIVE    = 3'd5;

    reg [2:0] state = SEEK;
    reg [LOG_WAIT:0] age = {{LOG_WAIT{1'b0}}, 1'b1};
    wire [LOG_WAIT:0] next_age;

    assign next_age[0] = !age[0];
    genvar b;
    generate
        for (b = 1; b <= LOG_WAIT; b = b + 1) begin : gen_advance_age
            assign next_age[b] = age[b] ^ (&age[b-1:0]);
        end
    endgenerate

    reg [15:0] idles     = 16'd0;
    reg [6:0]  errors    = 7'd0;
    reg        qualified = 1'b0;
    reg        online    = 1'b0;

    wire lost  = !aligned || realign || rx_fault;
    wire clean = !lost && !code_error && (k == 2'b01) &&
                 ((data == 16'h50bc) || (data == 16'hc5bc));
    wire train = (&idles) && !lost && !code_error;

    assign align = !online;
    assign link  = online && ready && !rst;

    always @(posedge clk) begin
        if (rst) begin
            state     <= SEEK;
            age       <= {{LOG_WAIT{1'b0}}, 1'b1};
            idles     <= 16'd0;
            errors    <= 7'd0;
            clear     <= 1'b0;
            online    <= 1'b0;
            qualified <= 1'b0;
        end else begin
            age    <= next_age;
            idles  <= {idles[14:0], clean && ready && !tx_fault};
            errors <= {errors[5:0], code_error};

            case (state)
                SEEK: begin
                    if (!ready || tx_fault) begin
                        age   <= {{LOG_WAIT{1'b0}}, 1'b1};
                        idles <= 16'd0;
                    end else if (train) begin
                        state <= ACQUIRE;
                        age   <= {{LOG_WAIT{1'b0}}, 1'b1};
                    end else if (age[LOG_WAIT]) begin
                        state     <= PULSE;
                        age       <= {{LOG_WAIT{1'b0}}, 1'b1};
                        clear     <= 1'b1;
                        qualified <= 1'b0;
                    end
                end
                ACQUIRE: begin
                    if (!ready || tx_fault || lost || (code_error && (&errors))) begin
                        state <= SEEK;
                        age   <= {{LOG_WAIT{1'b0}}, 1'b1};
                        idles <= 16'd0;
                    end else if (age[LOG_WAIT]) begin
                        state     <= PULSE;
                        age       <= {{LOG_WAIT{1'b0}}, 1'b1};
                        clear     <= 1'b1;
                        qualified <= 1'b1;
                    end
                end
                PULSE: begin
                    if (age[4]) begin
                        clear <= 1'b0;
                        state <= SETTLE;
                        age   <= {{LOG_WAIT{1'b0}}, 1'b1};
                    end
                end
                SETTLE: begin
                    if (age[6]) begin
                        state  <= qualified ? CHECK : SEEK;
                        age    <= {{LOG_WAIT{1'b0}}, 1'b1};
                        idles  <= 16'd0;
                        errors <= 7'd0;
                    end
                end
                CHECK: begin
                    if (age[LOG_WAIT]) begin
                        state <= SEEK;
                        age   <= {{LOG_WAIT{1'b0}}, 1'b1};
                        idles <= 16'd0;
                    end else if (!ready || tx_fault) begin
                        idles <= 16'd0;
                    end else if (train) begin
                        online <= 1'b1;
                        state  <= LIVE;
                        age    <= {{LOG_WAIT{1'b0}}, 1'b1};
                        errors <= 7'd0;
                    end
                end
                LIVE: begin
                    if (idles[0])
                        age <= {{LOG_WAIT{1'b0}}, 1'b1};
                    if (!ready || tx_fault || lost || (code_error && (&errors)) ||
                        (age[LOG_WAIT] && !idles[0])) begin
                        online <= 1'b0;
                        state  <= SEEK;
                        age    <= {{LOG_WAIT{1'b0}}, 1'b1};
                        idles  <= 16'd0;
                    end
                end
                default: begin
                    state     <= SEEK;
                    online    <= 1'b0;
                    clear     <= 1'b0;
                    qualified <= 1'b0;
                    idles     <= 16'd0;
                    age       <= {{LOG_WAIT{1'b0}}, 1'b1};
                    errors    <= 7'd0;
                end
            endcase
        end
    end
endmodule

`default_nettype wire
