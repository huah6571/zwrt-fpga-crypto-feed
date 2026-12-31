// SPDX-License-Identifier: MIT
// Milestone 1 store-and-forward frame engine:
// - Dual-port BRAM (8192 x 18b) holds up to 8 max-MTU (1966B) frames.
// - Drops bad-CRC frames and increments crc_err.
// - Handles EtherType 0x88B6 + magic 0xF701 (len >= 24B, op=0x01 read / 0x02 write)
//   against ctrl_regs and sends a 60B reply with swapped MACs and op|=0x80.
// - Loops back all other valid frames when loopback_en is set, swapping MACs
//   when swap_mac_en is set.
`timescale 1ns/1ps
`default_nettype none

module m1_frame_engine (
    input  wire        clk,
    input  wire        rst,
    // RX AXI-Stream from MAC
    input  wire [15:0] rx_tdata,
    input  wire [1:0]  rx_tkeep,
    input  wire        rx_tvalid,
    input  wire        rx_tlast,
    input  wire        rx_tuser_err,
    // TX AXI-Stream to MAC
    output reg  [15:0] tx_tdata  = 16'd0,
    output reg  [1:0]  tx_tkeep  = 2'b00,
    output reg         tx_tvalid = 1'b0,
    input  wire        tx_tready,
    output reg         tx_tlast  = 1'b0,
    // Control register bus
    output reg         reg_we    = 1'b0,
    output reg  [15:0] reg_addr  = 16'd0,
    output reg  [31:0] reg_wdata = 32'd0,
    input  wire [31:0] reg_rdata,
    input  wire        loopback_en,
    input  wire        swap_mac_en,
    // Status / stats pulses
    output reg         rx_fifo_ovf_inc = 1'b0,
    output reg         tx_fifo_ovf_inc = 1'b0,
    output reg         rx_frames_inc   = 1'b0,
    output reg         tx_frames_inc   = 1'b0,
    output reg         crc_err_inc     = 1'b0,
    output reg         ctrl_frames_inc = 1'b0
);
    localparam integer MEM_AW     = 13;
    localparam integer MEM_DEPTH  = (1 << MEM_AW); // 8192 words = 16 KB
    localparam integer DESC_AW    = 4;
    localparam integer DESC_DEPTH = (1 << DESC_AW); // 16 descriptors

    // Dual-port packet BRAM: {tkeep[1:0], tdata[15:0]}
    (* ram_style = "block" *) reg [17:0] pkt_mem [0:MEM_DEPTH-1];
    reg [17:0] mem_rdata   = 18'd0;
    reg [17:0] mem_rdata_q = 18'd0;

    // RX pointers & capture state
    reg [MEM_AW:0] wr_ptr         = {(MEM_AW+1){1'b0}};
    reg [MEM_AW:0] wr_frame_start = {(MEM_AW+1){1'b0}};
    reg [MEM_AW:0] rd_ptr         = {(MEM_AW+1){1'b0}};
    reg [12:0]     rx_word_idx    = 13'd0;
    reg            rx_ge11_r      = 1'b0;
    reg            rx_drop_cur    = 1'b0;

    reg [47:0] rx_dst_mac   = 48'd0;
    reg [47:0] rx_src_mac   = 48'd0;
    reg        rx_eth_ctrl_r = 1'b0;
    reg        rx_magic_ok_r = 1'b0;
    reg        rx_op_ok_r    = 1'b0;
    reg [7:0]  rx_ctrl_op   = 8'd0;
    reg [15:0] rx_ctrl_addr = 16'd0;
    reg [31:0] rx_ctrl_val  = 32'd0;

    // 1-cycle deferred control reply commit (ensures post-write reg_rdata)
    reg [3:0]  ctrl_commit_pend = 4'b0000;
    reg [31:0] reg_rdata_r      = 32'd0;
    reg [47:0] ctrl_c_dst_mac   = 48'd0;
    reg [47:0] ctrl_c_src_mac   = 48'd0;
    reg [7:0]  ctrl_c_op        = 8'd0;
    reg [15:0] ctrl_c_addr      = 16'd0;

    // Descriptor queue (split arrays for clean inference)
    reg [MEM_AW-1:0] d_start    [0:DESC_DEPTH-1];
    reg [12:0]       d_words    [0:DESC_DEPTH-1];
    reg              d_is_ctrl  [0:DESC_DEPTH-1];
    reg              d_swap_mac [0:DESC_DEPTH-1];
    reg [47:0]       d_dst_mac  [0:DESC_DEPTH-1];
    reg [47:0]       d_src_mac  [0:DESC_DEPTH-1];
    reg [7:0]        d_ctrl_op  [0:DESC_DEPTH-1];
    reg [15:0]       d_ctrl_adr [0:DESC_DEPTH-1];
    reg [31:0]       d_ctrl_val [0:DESC_DEPTH-1];

    reg [DESC_AW-1:0] desc_wr    = {DESC_AW{1'b0}};
    reg [DESC_AW-1:0] desc_rd    = {DESC_AW{1'b0}};
    reg [DESC_AW:0]   desc_count = {(DESC_AW+1){1'b0}};

    localparam [MEM_AW:0] MEM_FULL_THRESH = (1 << MEM_AW) - 4;
    wire [MEM_AW:0] mem_used  = wr_ptr - rd_ptr;
    reg             mem_full_r = 1'b0;
    wire            mem_full  = mem_full_r;

    reg [1:0] rst_pipe = 2'b11;
    wire      rst_r    = rst_pipe[1];
    always @(posedge clk) rst_pipe <= {rst_pipe[0], rst};

    always @(posedge clk) begin
        if (rst_r) mem_full_r <= 1'b0;
        else       mem_full_r <= (mem_used >= MEM_FULL_THRESH);
    end
    wire            desc_full = desc_count[DESC_AW];

    wire rx_is_ctrl = rx_eth_ctrl_r && rx_magic_ok_r && rx_op_ok_r && rx_ge11_r;

    // BRAM write port
    wire rx_write_ok = rx_tvalid && !rx_tuser_err && !rx_drop_cur && !mem_full &&
                       (rx_tkeep != 2'b00);
    always @(posedge clk) begin
        if (rx_write_ok)
            pkt_mem[wr_ptr[MEM_AW-1:0]] <= {rx_tkeep, rx_tdata};
    end

    // TX FSM state
    localparam [1:0] TX_IDLE    = 2'd0,
                     TX_CTRL    = 2'd1,
                     TX_LB_MAC  = 2'd2,
                     TX_LB_DATA = 2'd3;

    reg [1:0]        tx_state   = TX_IDLE;
    reg [MEM_AW-1:0] tx_rptr    = {MEM_AW{1'b0}};
    reg [12:0]       tx_words    = 13'd0;
    reg [12:0]       tx_last_idx = 13'd0;
    reg [12:0]       tx_idx     = 13'd0;
    reg              tx_swap    = 1'b1;
    reg [47:0]       tx_dst_mac = 48'd0;
    reg [47:0]       tx_src_mac = 48'd0;
    reg [7:0]        tx_c_op    = 8'd0;
    reg [15:0]       tx_c_adr   = 16'd0;
    reg [31:0]       tx_c_val   = 32'd0;

    // 2-stage registered BRAM read pipeline driven directly by pure FF tx_rptr
    // (zero combinational adders or muxes on BRAM ADDR).
    wire tx_rd_en = ((tx_state == TX_LB_MAC) && (tx_idx < 13'd4)) ||
                    ((tx_state == TX_LB_MAC) && (tx_idx == 13'd5) && tx_tready) ||
                    ((tx_state == TX_LB_DATA) && tx_tready);

    always @(posedge clk) begin
        if (tx_rd_en)
            mem_rdata <= pkt_mem[tx_rptr];
        if (((tx_state == TX_LB_MAC) && (tx_idx == 13'd5) && tx_tready) ||
            ((tx_state == TX_LB_DATA) && tx_tready))
            mem_rdata_q <= mem_rdata;
    end

    // TX output mux
    wire [47:0] out_dst = tx_swap ? tx_src_mac : tx_dst_mac;
    wire [47:0] out_src = tx_swap ? tx_dst_mac : tx_src_mac;

    always @(*) begin
        tx_tdata  = 16'd0;
        tx_tkeep  = 2'b11;
        tx_tvalid = 1'b0;
        tx_tlast  = 1'b0;

        case (tx_state)
            TX_CTRL: begin
                tx_tvalid = 1'b1;
                tx_tkeep  = 2'b11;
                tx_tlast  = (tx_idx == 13'd29);
                case (tx_idx)
                    13'd0:   tx_tdata = {tx_dst_mac[39:32], tx_dst_mac[47:40]};
                    13'd1:   tx_tdata = {tx_dst_mac[23:16], tx_dst_mac[31:24]};
                    13'd2:   tx_tdata = {tx_dst_mac[7:0],   tx_dst_mac[15:8]};
                    13'd3:   tx_tdata = {tx_src_mac[39:32], tx_src_mac[47:40]};
                    13'd4:   tx_tdata = {tx_src_mac[23:16], tx_src_mac[31:24]};
                    13'd5:   tx_tdata = {tx_src_mac[7:0],   tx_src_mac[15:8]};
                    13'd6:   tx_tdata = 16'hb688; // EtherType 0x88B6
                    13'd7:   tx_tdata = 16'h01f7; // Magic 0xF701
                    13'd8:   tx_tdata = {8'h00, tx_c_op}; // flags=0, op|0x80
                    13'd9:   tx_tdata = {tx_c_adr[7:0], tx_c_adr[15:8]};
                    13'd10:  tx_tdata = {tx_c_val[23:16], tx_c_val[31:24]};
                    13'd11:  tx_tdata = {tx_c_val[7:0],   tx_c_val[15:8]};
                    default: tx_tdata = 16'h0000;
                endcase
            end
            TX_LB_MAC: begin
                tx_tvalid = 1'b1;
                tx_tkeep  = 2'b11;
                tx_tlast  = 1'b0;
                case (tx_idx)
                    13'd0:   tx_tdata = {out_dst[39:32], out_dst[47:40]};
                    13'd1:   tx_tdata = {out_dst[23:16], out_dst[31:24]};
                    13'd2:   tx_tdata = {out_dst[7:0],   out_dst[15:8]};
                    13'd3:   tx_tdata = {out_src[39:32], out_src[47:40]};
                    13'd4:   tx_tdata = {out_src[23:16], out_src[31:24]};
                    13'd5:   tx_tdata = {out_src[7:0],   out_src[15:8]};
                    default: tx_tdata = 16'd0;
                endcase
            end
            TX_LB_DATA: begin
                tx_tvalid = 1'b1;
                tx_tdata  = mem_rdata_q[15:0];
                tx_tkeep  = mem_rdata_q[17:16];
                tx_tlast  = (tx_idx == tx_last_idx);
            end
            default: begin
                tx_tvalid = 1'b0;
            end
        endcase
    end

    wire rx_push_ctrl = ctrl_commit_pend[3] && !desc_full;
    wire rx_push_lb   = rx_tvalid && rx_tlast && !rx_tuser_err && (rx_tkeep != 2'b00) &&
                        !rx_is_ctrl && loopback_en && !rx_drop_cur && !mem_full &&
                        !desc_full && (ctrl_commit_pend == 4'b0000);
    wire push_desc    = rx_push_ctrl || rx_push_lb;
    wire pop_ctrl     = (tx_state == TX_CTRL) && tx_tready && (tx_idx == 13'd29);
    wire pop_lb       = (tx_state == TX_LB_DATA) && tx_tready && (tx_idx == tx_last_idx);
    wire pop_desc     = pop_ctrl || pop_lb;

    // Descriptor RAM writes (reset-free so rst never gates distributed-RAM .WE)
    always @(posedge clk) begin
        if (rx_push_ctrl) begin
            d_start[desc_wr]    <= {MEM_AW{1'b0}};
            d_words[desc_wr]    <= 13'd30;
            d_is_ctrl[desc_wr]  <= 1'b1;
            d_swap_mac[desc_wr] <= 1'b1;
            d_dst_mac[desc_wr]  <= ctrl_c_src_mac;
            d_src_mac[desc_wr]  <= ctrl_c_dst_mac;
            d_ctrl_op[desc_wr]  <= ctrl_c_op | 8'h80;
            d_ctrl_adr[desc_wr] <= ctrl_c_addr;
            d_ctrl_val[desc_wr] <= reg_rdata_r;
        end else if (rx_push_lb) begin
            d_start[desc_wr]    <= wr_frame_start[MEM_AW-1:0];
            d_words[desc_wr]    <= rx_word_idx + 13'd1;
            d_is_ctrl[desc_wr]  <= 1'b0;
            d_swap_mac[desc_wr] <= swap_mac_en;
            d_dst_mac[desc_wr]  <= rx_dst_mac;
            d_src_mac[desc_wr]  <= rx_src_mac;
        end
    end

    always @(posedge clk) begin
        if (rst_r) begin
            wr_ptr           <= {(MEM_AW+1){1'b0}};
            wr_frame_start   <= {(MEM_AW+1){1'b0}};
            rd_ptr           <= {(MEM_AW+1){1'b0}};
            rx_word_idx      <= 13'd0;
            rx_ge11_r        <= 1'b0;
            rx_drop_cur      <= 1'b0;
            rx_dst_mac       <= 48'd0;
            rx_src_mac       <= 48'd0;
            rx_eth_ctrl_r    <= 1'b0;
            rx_magic_ok_r    <= 1'b0;
            rx_op_ok_r       <= 1'b0;
            rx_ctrl_op       <= 8'd0;
            rx_ctrl_addr     <= 16'd0;
            rx_ctrl_val      <= 32'd0;
            ctrl_commit_pend <= 4'b0000;
            ctrl_c_dst_mac   <= 48'd0;
            ctrl_c_src_mac   <= 48'd0;
            ctrl_c_op        <= 8'd0;
            ctrl_c_addr      <= 16'd0;
            desc_wr          <= {DESC_AW{1'b0}};
            desc_rd          <= {DESC_AW{1'b0}};
            desc_count       <= {(DESC_AW+1){1'b0}};
            tx_state         <= TX_IDLE;
            tx_rptr          <= {MEM_AW{1'b0}};
            tx_words         <= 13'd0;
            tx_last_idx      <= 13'd0;
            tx_idx           <= 13'd0;
            tx_swap          <= 1'b1;
            tx_dst_mac       <= 48'd0;
            tx_src_mac       <= 48'd0;
            tx_c_op          <= 8'd0;
            tx_c_adr         <= 16'd0;
            tx_c_val         <= 32'd0;
            reg_we           <= 1'b0;
            reg_addr         <= 16'd0;
            reg_wdata        <= 32'd0;
            rx_fifo_ovf_inc  <= 1'b0;
            tx_fifo_ovf_inc  <= 1'b0;
            rx_frames_inc    <= 1'b0;
            tx_frames_inc    <= 1'b0;
            crc_err_inc      <= 1'b0;
            ctrl_frames_inc  <= 1'b0;
        end else begin
            reg_we          <= 1'b0;
            rx_fifo_ovf_inc <= 1'b0;
            tx_fifo_ovf_inc <= 1'b0;
            rx_frames_inc   <= 1'b0;
            tx_frames_inc   <= 1'b0;
            crc_err_inc     <= 1'b0;
            ctrl_frames_inc <= 1'b0;

            // Deferred control reply push (1 cycle after reg_we so reg_rdata is updated)
            reg_rdata_r      <= reg_rdata;
            ctrl_commit_pend <= {ctrl_commit_pend[2:0], 1'b0};
            if (ctrl_commit_pend[3]) begin
                if (!desc_full) begin
                    desc_wr <= desc_wr + {{(DESC_AW-1){1'b0}}, 1'b1};
                end else begin
                    tx_fifo_ovf_inc <= 1'b1;
                end
            end

            // RX capture
            if (rx_tvalid) begin
                if (!rx_drop_cur && !mem_full && (rx_tkeep != 2'b00)) begin
                    wr_ptr <= wr_ptr + {{MEM_AW{1'b0}}, 1'b1};
                end else if (!rx_tuser_err && (rx_tkeep != 2'b00)) begin
                    rx_drop_cur     <= 1'b1;
                    rx_fifo_ovf_inc <= 1'b1;
                end

                case (rx_word_idx)
                    13'd0:   rx_dst_mac[47:32] <= {rx_tdata[7:0], rx_tdata[15:8]};
                    13'd1:   rx_dst_mac[31:16] <= {rx_tdata[7:0], rx_tdata[15:8]};
                    13'd2:   rx_dst_mac[15:0]  <= {rx_tdata[7:0], rx_tdata[15:8]};
                    13'd3:   rx_src_mac[47:32] <= {rx_tdata[7:0], rx_tdata[15:8]};
                    13'd4:   rx_src_mac[31:16] <= {rx_tdata[7:0], rx_tdata[15:8]};
                    13'd5:   rx_src_mac[15:0]  <= {rx_tdata[7:0], rx_tdata[15:8]};
                    13'd6:   rx_eth_ctrl_r     <= ({rx_tdata[7:0], rx_tdata[15:8]} == 16'h88b6);
                    13'd7:   rx_magic_ok_r     <= ({rx_tdata[7:0], rx_tdata[15:8]} == 16'hf701);
                    13'd8:   begin
                                 rx_ctrl_op <= rx_tdata[7:0];
                                 rx_op_ok_r <= (rx_tdata[7:0] == 8'h01) || (rx_tdata[7:0] == 8'h02);
                             end
                    13'd9:   rx_ctrl_addr      <= {rx_tdata[7:0], rx_tdata[15:8]};
                    13'd10:  rx_ctrl_val[31:16]<= {rx_tdata[7:0], rx_tdata[15:8]};
                    13'd11:  rx_ctrl_val[15:0] <= {rx_tdata[7:0], rx_tdata[15:8]};
                    default: ;
                endcase

                if (rx_tlast) begin
                    rx_word_idx   <= 13'd0;
                    rx_ge11_r     <= 1'b0;
                    rx_eth_ctrl_r <= 1'b0;
                    rx_magic_ok_r <= 1'b0;
                    rx_op_ok_r    <= 1'b0;
                    rx_drop_cur <= 1'b0;
                    if (rx_tuser_err || (rx_tkeep == 2'b00)) begin
                        crc_err_inc <= 1'b1;
                        wr_ptr      <= wr_frame_start;
                    end else if (rx_is_ctrl) begin
                        rx_frames_inc    <= 1'b1;
                        ctrl_frames_inc  <= 1'b1;
                        wr_ptr           <= wr_frame_start;
                        reg_addr         <= rx_ctrl_addr;
                        reg_wdata        <= rx_ctrl_val;
                        reg_we           <= (rx_ctrl_op == 8'h02);
                        ctrl_commit_pend[0] <= 1'b1;
                        ctrl_c_dst_mac   <= rx_dst_mac;
                        ctrl_c_src_mac   <= rx_src_mac;
                        ctrl_c_op        <= rx_ctrl_op;
                        ctrl_c_addr      <= rx_ctrl_addr;
                    end else begin
                        rx_frames_inc <= 1'b1;
                        if (loopback_en && !rx_drop_cur && !mem_full && !desc_full && (ctrl_commit_pend == 4'b0000)) begin
                            desc_wr             <= desc_wr + {{(DESC_AW-1){1'b0}}, 1'b1};
                                    wr_frame_start      <= wr_ptr + {{MEM_AW{1'b0}}, 1'b1};
                        end else begin
                            wr_ptr <= wr_frame_start;
                            if (loopback_en && (desc_full || mem_full || (ctrl_commit_pend != 4'b0000)))
                                rx_fifo_ovf_inc <= 1'b1;
                        end
                    end
                end else begin
                    rx_word_idx <= rx_word_idx + 13'd1;
                    if (rx_word_idx == 13'd10) rx_ge11_r <= 1'b1;
                end
            end

            // TX state machine
            case (tx_state)
                TX_IDLE: begin
                    if (desc_count != 0) begin
                        tx_rptr     <= d_start[desc_rd] + 13'd6;
                        tx_words    <= d_words[desc_rd];
                        tx_last_idx <= d_is_ctrl[desc_rd] ? 13'd29 : (d_words[desc_rd] - 13'd1);
                        tx_swap    <= d_swap_mac[desc_rd];
                        tx_dst_mac <= d_dst_mac[desc_rd];
                        tx_src_mac <= d_src_mac[desc_rd];
                        tx_c_op    <= d_ctrl_op[desc_rd];
                        tx_c_adr   <= d_ctrl_adr[desc_rd];
                        tx_c_val   <= d_ctrl_val[desc_rd];
                        tx_idx     <= 13'd0;
                        tx_state   <= d_is_ctrl[desc_rd] ? TX_CTRL : TX_LB_MAC;
                    end
                end
                TX_CTRL: begin
                    if (tx_tready) begin
                        if (tx_idx == 13'd29) begin
                            tx_state      <= TX_IDLE;
                            tx_idx        <= 13'd0;
                            desc_rd       <= desc_rd + {{(DESC_AW-1){1'b0}}, 1'b1};
                            tx_frames_inc <= 1'b1;
                        end else begin
                            tx_idx <= tx_idx + 13'd1;
                        end
                    end
                end
                TX_LB_MAC: begin
                    if (tx_tready) begin
                        if (tx_idx == 13'd4)
                            tx_rptr <= tx_rptr + 13'd1;
                        if (tx_idx == 13'd5) begin
                            tx_rptr  <= tx_rptr + 13'd1;
                            tx_idx   <= 13'd6;
                            tx_state <= TX_LB_DATA;
                        end else begin
                            tx_idx <= tx_idx + 13'd1;
                        end
                    end
                end
                TX_LB_DATA: begin
                    if (tx_tready) begin
                        tx_rptr <= tx_rptr + 13'd1;
                        if (tx_idx == tx_last_idx) begin
                            tx_state      <= TX_IDLE;
                            tx_idx        <= 13'd0;
                            rd_ptr        <= rd_ptr + {1'b0, tx_words};
                            desc_rd       <= desc_rd + {{(DESC_AW-1){1'b0}}, 1'b1};
                            tx_frames_inc <= 1'b1;
                        end else begin
                            tx_idx <= tx_idx + 13'd1;
                        end
                    end
                end
                default: tx_state <= TX_IDLE;
            endcase

            case ({push_desc, pop_desc})
                2'b10:   desc_count <= desc_count + {{DESC_AW{1'b0}}, 1'b1};
                2'b01:   desc_count <= desc_count - {{DESC_AW{1'b0}}, 1'b1};
                default: ;
            endcase
        end
    end
endmodule

`default_nettype wire
