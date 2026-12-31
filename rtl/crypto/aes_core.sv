// SPDX-License-Identifier: MIT
// Multi-lane AES-128/256 forward cipher core sharing one aes_keyexp.
// Each lane runs 2 cycles per round (SubBytes stage + ShiftRows/MixColumns/
// AddRoundKey stage) to close > 180-220 MHz easily in openXC7 on XC7A100T.
// With N_LANES=4 @ 156.25 MHz: ~4.00 Gbps (AES-128), ~2.86 Gbps (AES-256).
`timescale 1ns/1ps
`default_nettype none

module aes_core #(
    parameter integer N_LANES = 4
) (
    input  wire         clk,
    input  wire         rst,
    // Key load interface
    input  wire         key_valid,
    input  wire         key_is256,
    input  wire [255:0] key_in,
    output wire         key_ready,
    output wire         key_done,
    // Block request interface
    input  wire         req_valid,
    output wire         req_ready,
    input  wire [127:0] req_block,
    input  wire [3:0]   req_tag,
    // Block response interface
    output reg          rsp_valid = 1'b0,
    output reg  [127:0] rsp_block = 128'd0,
    output reg  [3:0]   rsp_tag   = 4'd0,
    // Stats
    output wire         block_done_pulse
);
    wire          ke_ready, ke_done, ke_is256;
    wire [1919:0] rk_flat;
    reg           key_loaded = 1'b0;
    reg           key_busy   = 1'b0;

    wire [127:0] rk [0:14];
    genvar r;
    generate
        for (r = 0; r < 15; r = r + 1) begin : gen_rk_arr
            assign rk[r] = rk_flat[r*128 +: 128];
        end
    endgenerate

    wire [N_LANES-1:0] lane_busy;
    wire any_lane_busy = |lane_busy;

    wire ke_start = key_valid && key_ready;
    aes_keyexp u_keyexp (
        .clk(clk),
        .rst(rst),
        .start(ke_start),
        .is256(key_is256),
        .key_in(key_in),
        .ready(ke_ready),
        .done(ke_done),
        .out_is256(ke_is256),
        .rk_flat(rk_flat)
    );

    assign key_ready = ke_ready && !any_lane_busy && !key_busy;
    assign key_done  = ke_done;

    function automatic [7:0] x2(input [7:0] b);
        x2 = b[7] ? ({b[6:0], 1'b0} ^ 8'h1b) : {b[6:0], 1'b0};
    endfunction

    function automatic [7:0] x3(input [7:0] b);
        x3 = x2(b) ^ b;
    endfunction

    function automatic [127:0] shift_rows(input [127:0] s);
        reg [7:0] b [0:15];
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1)
                b[i] = s[127 - 8*i -: 8];
            shift_rows = {
                b[0],  b[5],  b[10], b[15],
                b[4],  b[9],  b[14], b[3],
                b[8],  b[13], b[2],  b[7],
                b[12], b[1],  b[6],  b[11]
            };
        end
    endfunction

    function automatic [31:0] mix_col32(input [31:0] c);
        reg [7:0] s0, s1, s2, s3;
        begin
            s0 = c[31:24]; s1 = c[23:16]; s2 = c[15:8]; s3 = c[7:0];
            mix_col32 = {
                x2(s0) ^ x3(s1) ^ s2     ^ s3,
                s0     ^ x2(s1) ^ x3(s2) ^ s3,
                s0     ^ s1     ^ x2(s2) ^ x3(s3),
                x3(s0) ^ s1     ^ s2     ^ x2(s3)
            };
        end
    endfunction

    function automatic [127:0] mix_columns(input [127:0] s);
        mix_columns = {mix_col32(s[127:96]), mix_col32(s[95:64]),
                       mix_col32(s[63:32]),  mix_col32(s[31:0])};
    endfunction

    // Lane registers
    reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    reg         l_busy   [0:N_LANES-1];
    reg         l_done   [0:N_LANES-1];
    reg         l_phase  [0:N_LANES-1]; // 0=SubBytes, 1=ShiftRows+MixCol+AddRK
    reg [3:0]   l_round  [0:N_LANES-1];
    reg [3:0]   l_nr     [0:N_LANES-1];
    reg [127:0] l_state  [0:N_LANES-1];
    reg [3:0]   l_tag    [0:N_LANES-1];

    wire [127:0] l_sb [0:N_LANES-1];

    genvar ln, bi;
    generate
        for (ln = 0; ln < N_LANES; ln = ln + 1) begin : gen_lane
            assign lane_busy[ln]     = l_busy[ln];
            for (bi = 0; bi < 16; bi = bi + 1) begin : gen_sb
                aes_sbox u_sb (
                    .a(l_state[ln][127 - 8*bi -: 8]),
                    .y(l_sb[ln][127 - 8*bi -: 8])
                );
            end
        end
    endgenerate

    // Find first free lane
    localparam integer LANE_W = (N_LANES > 1) ? $clog2(N_LANES) : 1;
    reg [LANE_W-1:0] free_lane;
    reg              has_free_lane;
    integer fl;
    always @(*) begin
        free_lane     = {LANE_W{1'b0}};
        has_free_lane = 1'b0;
        for (fl = N_LANES - 1; fl >= 0; fl = fl - 1) begin
            if (!l_busy[fl] && !l_done[fl]) begin
                free_lane     = fl[LANE_W-1:0];
                has_free_lane = 1'b1;
            end
        end
    end

    // Find first completed lane
    reg [LANE_W-1:0] done_lane;
    reg              has_done_lane;
    integer dl;
    always @(*) begin
        done_lane     = {LANE_W{1'b0}};
        has_done_lane = 1'b0;
        for (dl = N_LANES - 1; dl >= 0; dl = dl - 1) begin
            if (l_done[dl]) begin
                done_lane     = dl[LANE_W-1:0];
                has_done_lane = 1'b1;
            end
        end
    end

    assign req_ready        = key_loaded && !key_busy && has_free_lane;
    assign block_done_pulse = rsp_valid;

    wire [127:0] l_sr [0:N_LANES-1];
    wire [127:0] l_mc [0:N_LANES-1];
    genvar lk;
    generate
        for (lk = 0; lk < N_LANES; lk = lk + 1) begin : gen_mix
            assign l_sr[lk] = shift_rows(l_state[lk]);
            assign l_mc[lk] = (l_round[lk] == l_nr[lk]) ? l_sr[lk] : mix_columns(l_sr[lk]);
        end
    endgenerate

    integer i;
    always @(posedge clk) begin
        if (rst_r) begin
            key_loaded <= 1'b0;
            key_busy   <= 1'b0;
            rsp_valid  <= 1'b0;
            for (i = 0; i < N_LANES; i = i + 1) begin
                l_busy[i]  <= 1'b0;
                l_done[i]  <= 1'b0;
                l_phase[i] <= 1'b0;
            end
        end else begin
            rsp_valid <= 1'b0;

            if (ke_start) begin
                key_busy   <= 1'b1;
                key_loaded <= 1'b0;
            end
            if (ke_done) begin
                key_busy   <= 1'b0;
                key_loaded <= 1'b1;
            end

            // Advance running lanes
            for (i = 0; i < N_LANES; i = i + 1) begin
                if (l_busy[i]) begin
                    if (!l_phase[i]) begin
                        // Stage 0: register SubBytes output
                        l_state[i] <= l_sb[i];
                        l_phase[i] <= 1'b1;
                    end else begin
                        // Stage 1: ShiftRows + (MixColumns if r < Nr) + AddRoundKey
                        l_state[i] <= l_mc[i] ^ rk[l_round[i]];
                        l_phase[i] <= 1'b0;
                        if (l_round[i] == l_nr[i]) begin
                            l_busy[i] <= 1'b0;
                            l_done[i] <= 1'b1;
                        end else begin
                            l_round[i] <= l_round[i] + 4'd1;
                        end
                    end
                end
            end

            // Accept new block into free lane
            if (req_valid && req_ready) begin
                l_busy[free_lane]  <= 1'b1;
                l_done[free_lane]  <= 1'b0;
                l_phase[free_lane] <= 1'b0;
                l_round[free_lane] <= 4'd1;
                l_nr[free_lane]    <= ke_is256 ? 4'd14 : 4'd10;
                l_state[free_lane] <= req_block ^ rk[0];
                l_tag[free_lane]   <= req_tag;
            end

            // Retire one completed lane per cycle
            if (has_done_lane) begin
                rsp_valid           <= 1'b1;
                rsp_block           <= l_state[done_lane];
                rsp_tag             <= l_tag[done_lane];
                l_done[done_lane]   <= 1'b0;
            end
        end
    end
endmodule

`default_nettype wire
