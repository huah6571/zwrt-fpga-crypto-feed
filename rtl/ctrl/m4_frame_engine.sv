// SPDX-License-Identifier: MIT
// Milestone 3 store-and-forward frame engine (line_clk = 156.25 MHz):
//   - EtherType 0x88B6 + magic 0xF701 -> m3_ctrl_regs (highest TX priority)
//   - EtherType 0x88B5 + magic 0xF701 (when mode_b_en=1) -> Mode B 64-bit CDC ring
//   - All other valid frames (when loopback_en=1) -> M1 swap-MAC loopback
// Keeps reset-free BRAM/descriptor RAM writes and registered header decodes
// for clean 156.25 MHz timing closure on XC7A100T-1.
`timescale 1ns/1ps
`default_nettype none

module m4_frame_engine (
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
    input  wire        mode_b_en,
    input  wire        mode_a_en,
    input  wire        qos_ma_prio,
    // Fast 1-cycle VLAN query to peer_cfg_cdc
    output reg  [11:0] query_vid     = 12'd0,
    input  wire        query_vid_hit,
    // Mode B CDC ring (line_clk side)
    output reg         mb_rx_we         = 1'b0,
    output reg  [7:0]  mb_rx_waddr      = 8'd0,
    output reg  [63:0] mb_rx_wdata      = 64'd0,
    output reg         mb_rx_commit     = 1'b0,
    output reg  [11:0] mb_rx_commit_len = 12'd0,
    input  wire        mb_rx_full,
    input  wire        mb_tx_avail,
    input  wire [11:0] mb_tx_rd_len,
    output reg         mb_tx_re         = 1'b0,
    output reg  [7:0]  mb_tx_raddr      = 8'd0,
    input  wire [63:0] mb_tx_rdata,
    output reg         mb_tx_pop        = 1'b0,
    // Mode A CDC ring (line_clk side)
    output reg         ma_rx_we         = 1'b0,
    output reg  [7:0]  ma_rx_waddr      = 8'd0,
    output reg  [63:0] ma_rx_wdata      = 64'd0,
    output reg         ma_rx_commit     = 1'b0,
    output reg  [11:0] ma_rx_commit_len = 12'd0,
    input  wire        ma_rx_full,
    input  wire        ma_tx_avail,
    input  wire [11:0] ma_tx_rd_len,
    output reg         ma_tx_re         = 1'b0,
    output reg  [7:0]  ma_tx_raddr      = 8'd0,
    input  wire [63:0] ma_tx_rdata,
    output reg         ma_tx_pop        = 1'b0,
    // Status / stats pulses
    output reg         rx_fifo_ovf_inc  = 1'b0,
    output reg         tx_fifo_ovf_inc  = 1'b0,
    output reg         rx_frames_inc    = 1'b0,
    output reg         tx_frames_inc    = 1'b0,
    output reg         crc_err_inc      = 1'b0,
    output reg         ctrl_frames_inc  = 1'b0,
    output reg         mb_rx_frames_inc = 1'b0,
    output reg         mb_tx_frames_inc = 1'b0,
    output reg         mb_drop_l_inc    = 1'b0,
    output reg         ma_drop_l_inc    = 1'b0
);
    localparam integer MEM_AW     = 13;
    // 1-cycle feed-forward RX input register + replicated pre-decoded beat enables
    reg [15:0] rx_tdata_r     = 16'd0;
    reg [15:0] rx_tdata_m_r   = 16'd0;
    reg [1:0]  rx_tkeep_r     = 2'b00;
    reg        rx_tvalid_r    = 1'b0;
    reg        rx_tlast_r     = 1'b0;
    reg        rx_tuser_err_r = 1'b0;
    (* keep = "true" *) reg rx_ok_bram = 1'b0;
    (* keep = "true" *) reg rx_ok_mb   = 1'b0;
    (* keep = "true" *) reg rx_ok_ma   = 1'b0;
    (* keep = "true" *) reg rx_ok_fsm  = 1'b0;
    (* keep = "true" *) reg rx_last_ok = 1'b0;
    wire rx_ok_pre = rx_tvalid && !rx_tuser_err && (rx_tkeep != 2'b00);
    always @(posedge clk) begin
        rx_tdata_r     <= rx_tdata;
        rx_tdata_m_r   <= rx_tkeep[1] ? rx_tdata : {8'd0, rx_tdata[7:0]};
        rx_tkeep_r     <= rx_tkeep;
        rx_tlast_r     <= rx_tlast;
        rx_tuser_err_r <= rx_tuser_err;
    end
    always @(posedge clk) begin
        if (rst_r) begin
            rx_tvalid_r <= 1'b0;
            rx_ok_bram  <= 1'b0;
            rx_ok_mb    <= 1'b0;
            rx_ok_ma    <= 1'b0;
            rx_ok_fsm   <= 1'b0;
            rx_last_ok  <= 1'b0;
        end else begin
            rx_tvalid_r <= rx_tvalid;
            rx_ok_bram  <= rx_ok_pre;
            rx_ok_mb    <= rx_ok_pre;
            rx_ok_ma    <= rx_ok_pre;
            rx_ok_fsm   <= rx_ok_pre;
            rx_last_ok  <= rx_ok_pre && rx_tlast;
        end
    end


    localparam integer MEM_DEPTH  = (1 << MEM_AW);
    localparam integer DESC_AW    = 4;
    localparam integer DESC_DEPTH = (1 << DESC_AW);

    (* ram_style = "block" *) reg [17:0] pkt_mem [0:MEM_DEPTH-1];
    reg [17:0] mem_rdata   = 18'd0;
    reg [17:0] mem_rdata_q = 18'd0;

    // Distinct-depth local reset pipe (keep prevents Yosys opt_merge with u_cdc)
    (* keep = "true" *) reg [3:0] rst_pipe = 4'b1111;
    wire      rst_r    = rst_pipe[3];
    always @(posedge clk) rst_pipe <= {rst_pipe[2:0], rst};

    // RX pointers & capture state
    reg [MEM_AW:0] wr_ptr         = {(MEM_AW+1){1'b0}};
    reg [MEM_AW:0] wr_frame_start = {(MEM_AW+1){1'b0}};
    reg [MEM_AW:0] rd_ptr         = {(MEM_AW+1){1'b0}};
    reg [12:0]     rx_word_idx    = 13'd0;
    reg            rx_is_ctrl_r   = 1'b0;
    reg            rx_is_mb_r     = 1'b0;
    reg            rx_is_ma_r     = 1'b0;
    reg            rx_drop_cur    = 1'b0;

    reg [47:0] rx_dst_mac    = 48'd0;
    reg [47:0] rx_src_mac    = 48'd0;
    reg        rx_eth_ctrl_r = 1'b0;
    reg        rx_eth_mb_r   = 1'b0;
    reg        rx_eth_vlan_r = 1'b0;
    reg        rx_vlan_hit_r = 1'b0;
    reg        rx_inner_ip_r = 1'b0;
    reg        rx_magic_ok_r = 1'b0;
    reg        rx_op_ok_r    = 1'b0;
    reg [7:0]  rx_ctrl_op    = 8'd0;
    reg [15:0] rx_ctrl_addr  = 16'd0;
    reg [31:0] rx_ctrl_val   = 32'd0;

    // Mode B & Mode A 16->64 packers (physically decoupled reset-free data regs)
    reg [15:0] mb_p0 = 16'd0, mb_p1 = 16'd0, mb_p2 = 16'd0;
    reg        mb_commit_pend = 1'b0;
    reg        mb_drop_slot   = 1'b0;
    reg [15:0] ma_p0 = 16'd0, ma_p1 = 16'd0, ma_p2 = 16'd0;
    reg        ma_commit_pend = 1'b0;
    reg        ma_drop_slot   = 1'b0;

    // Deferred control reply commit (4-bit pipe for 2-stage reg_rdata)
    reg [5:0]  ctrl_commit_pend = 6'b000000;
    reg [31:0] reg_rdata_r      = 32'd0;
    reg [47:0] ctrl_c_dst_mac   = 48'd0;
    reg [47:0] ctrl_c_src_mac   = 48'd0;
    reg [7:0]  ctrl_c_op        = 8'd0;
    reg [15:0] ctrl_c_addr      = 16'd0;

    // Descriptor queue (split arrays)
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
    wire [MEM_AW:0] mem_used = wr_ptr - rd_ptr;
    reg             mem_full_r = 1'b0;
    wire            mem_full   = mem_full_r;
    always @(posedge clk) begin
        if (rst_r) mem_full_r <= 1'b0;
        else       mem_full_r <= (mem_used >= MEM_FULL_THRESH);
    end
    wire desc_full = desc_count[DESC_AW];

    wire rx_is_ctrl   = rx_is_ctrl_r;
    wire rx_is_mode_b = rx_is_mb_r;
    wire rx_is_mode_a = rx_is_ma_r;

    // Reset-free loopback BRAM write port
    wire rx_write_ok = rx_ok_bram && !rx_drop_cur && !mem_full;
    always @(posedge clk) begin
        if (rx_write_ok)
            pkt_mem[wr_ptr[MEM_AW-1:0]] <= {rx_tkeep_r, rx_tdata_r};
    end

    // Reset-free Mode B & Mode A packer data capture
    always @(posedge clk) begin
        if (rx_ok_mb) begin
            case (rx_word_idx[1:0])
                2'd0: mb_p0 <= rx_tdata_r;
                2'd1: mb_p1 <= rx_tdata_r;
                2'd2: mb_p2 <= rx_tdata_r;
                default: ;
            endcase
        end
        if (rx_ok_ma) begin
            case (rx_word_idx[1:0])
                2'd0: ma_p0 <= rx_tdata_r;
                2'd1: ma_p1 <= rx_tdata_r;
                2'd2: ma_p2 <= rx_tdata_r;
                default: ;
            endcase
        end
    end

    // TX FSM state
    localparam [2:0] TX_IDLE    = 3'd0,
                     TX_CTRL    = 3'd1,
                     TX_LB_MAC  = 3'd2,
                     TX_LB_DATA = 3'd3,
                     TX_MB_PRE1 = 3'd4,
                     TX_MB_PRE2 = 3'd5,
                     TX_MB_DATA = 3'd6;

    reg [2:0]        tx_state    = TX_IDLE;
    reg [MEM_AW-1:0] tx_rptr     = {MEM_AW{1'b0}};
    reg [12:0]       tx_words    = 13'd0;
    reg [12:0]       tx_rem_r    = 13'd0;
    reg [3:0]        tx_idx      = 4'd0;
    reg              tx_swap     = 1'b1;
    reg [47:0]       tx_dst_mac  = 48'd0;
    reg [47:0]       tx_src_mac  = 48'd0;
    reg [7:0]        tx_c_op     = 8'd0;
    reg [15:0]       tx_c_adr    = 16'd0;
    reg [31:0]       tx_c_val    = 32'd0;

    // Mode B / Mode A shared TX unpacker regs
    reg [11:0] mb_tx_rem   = 12'd0;
    reg        mb_tx_odd_r = 1'b0;
    reg        tx_last_r   = 1'b0;
    reg [1:0]  mb_tx_beat  = 2'd0;
    reg [63:0] mb_tx_cur   = 64'd0;
    reg        ring_sel_ma = 1'b0;
    reg        tx_rr_ma    = 1'b1;

    reg [15:0] fe_tdata, tsk_data = 16'd0;
    reg [1:0]  fe_tkeep, tsk_keep = 2'd0;
    reg        fe_tvalid, fe_tlast, tsk_valid = 1'b0, tsk_last = 1'b0;
    wire       fe_tready = !tsk_valid;
    wire       tx_push_s = fe_tvalid && fe_tready;
    wire       tx_pop_s  = tx_tvalid && tx_tready;

    always @(posedge clk) begin
        if (tsk_valid && tx_pop_s) begin
            tx_tdata <= tsk_data; tx_tkeep <= tsk_keep; tx_tlast <= tsk_last;
        end else if (tx_push_s && (!tx_tvalid || tx_pop_s)) begin
            tx_tdata <= fe_tdata; tx_tkeep <= fe_tkeep; tx_tlast <= fe_tlast;
        end
        if (tx_push_s && tx_tvalid && !tx_pop_s) begin
            tsk_data <= fe_tdata; tsk_keep <= fe_tkeep; tsk_last <= fe_tlast;
        end
        if (rst_r) begin
            tx_tvalid <= 1'b0; tsk_valid <= 1'b0;
        end else if (tsk_valid && tx_pop_s) begin
            tsk_valid <= 1'b0;
        end else if (!tsk_valid) begin
            if (!tx_tvalid && tx_push_s)                  tx_tvalid <= 1'b1;
            else if (tx_tvalid && tx_pop_s && !tx_push_s) tx_tvalid <= 1'b0;
            else if (tx_tvalid && !tx_pop_s && tx_push_s) tsk_valid <= 1'b1;
        end
    end

    wire tx_rd_en = ((tx_state == TX_LB_MAC) && (tx_idx < 4'd4)) ||
                    ((tx_state == TX_LB_MAC) && (tx_idx == 4'd5) && fe_tready) ||
                    ((tx_state == TX_LB_DATA) && fe_tready);

    always @(posedge clk) begin
        if (tx_rd_en)
            mem_rdata <= pkt_mem[tx_rptr];
        if (((tx_state == TX_LB_MAC) && (tx_idx == 4'd5) && fe_tready) ||
            ((tx_state == TX_LB_DATA) && fe_tready))
            mem_rdata_q <= mem_rdata;
    end

    wire [47:0] out_dst = tx_swap ? tx_src_mac : tx_dst_mac;
    wire [47:0] out_src = tx_swap ? tx_dst_mac : tx_src_mac;

    always @(*) begin
        fe_tdata  = 16'd0;
        fe_tkeep  = 2'b11;
        fe_tvalid = 1'b0;
        fe_tlast  = 1'b0;
        case (tx_state)
            TX_CTRL: begin
                fe_tvalid = 1'b1;
                fe_tkeep  = 2'b11;
                fe_tlast  = tx_last_r;
                case (tx_idx)
                    4'd0:   fe_tdata = {tx_dst_mac[39:32], tx_dst_mac[47:40]};
                    4'd1:   fe_tdata = {tx_dst_mac[23:16], tx_dst_mac[31:24]};
                    4'd2:   fe_tdata = {tx_dst_mac[7:0],   tx_dst_mac[15:8]};
                    4'd3:   fe_tdata = {tx_src_mac[39:32], tx_src_mac[47:40]};
                    4'd4:   fe_tdata = {tx_src_mac[23:16], tx_src_mac[31:24]};
                    4'd5:   fe_tdata = {tx_src_mac[7:0],   tx_src_mac[15:8]};
                    4'd6:   fe_tdata = 16'hb688;
                    4'd7:   fe_tdata = 16'h01f7;
                    4'd8:   fe_tdata = {8'h00, tx_c_op};
                    4'd9:   fe_tdata = {tx_c_adr[7:0], tx_c_adr[15:8]};
                    4'd10:  fe_tdata = {tx_c_val[23:16], tx_c_val[31:24]};
                    4'd11:  fe_tdata = {tx_c_val[7:0],   tx_c_val[15:8]};
                    default: fe_tdata = 16'h0000;
                endcase
            end
            TX_LB_MAC: begin
                fe_tvalid = 1'b1;
                fe_tkeep  = 2'b11;
                fe_tlast  = 1'b0;
                case (tx_idx)
                    4'd0:   fe_tdata = {out_dst[39:32], out_dst[47:40]};
                    4'd1:   fe_tdata = {out_dst[23:16], out_dst[31:24]};
                    4'd2:   fe_tdata = {out_dst[7:0],   out_dst[15:8]};
                    4'd3:   fe_tdata = {out_src[39:32], out_src[47:40]};
                    4'd4:   fe_tdata = {out_src[23:16], out_src[31:24]};
                    4'd5:   fe_tdata = {out_src[7:0],   out_src[15:8]};
                    default: fe_tdata = 16'd0;
                endcase
            end
            TX_LB_DATA: begin
                fe_tvalid = 1'b1;
                fe_tdata  = mem_rdata_q[15:0];
                fe_tkeep  = mem_rdata_q[17:16];
                fe_tlast  = tx_last_r;
            end
            TX_MB_DATA: begin
                fe_tvalid = 1'b1;
                fe_tdata  = mb_tx_cur[15:0];
                fe_tkeep  = (tx_last_r && mb_tx_odd_r) ? 2'b01 : 2'b11;
                fe_tlast  = tx_last_r;
            end
            default: fe_tvalid = 1'b0;
        endcase
    end

    wire rx_push_ctrl = ctrl_commit_pend[5] && !desc_full;
    wire rx_push_lb   = rx_last_ok &&
                        !rx_is_ctrl && !rx_is_mode_b && !rx_is_mode_a && loopback_en &&
                        !rx_drop_cur && !mem_full && !desc_full &&
                        (ctrl_commit_pend == 6'b000000);
    wire push_desc    = rx_push_ctrl || rx_push_lb;
    wire pop_ctrl     = (tx_state == TX_CTRL) && fe_tready && tx_last_r;
    wire pop_lb       = (tx_state == TX_LB_DATA) && fe_tready && tx_last_r;
    wire pop_desc     = pop_ctrl || pop_lb;

    // Reset-free descriptor RAM writes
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

    // Reset-free Mode B & Mode A RX ring 64-bit speculative writes
    reg mb_full_q = 1'b0, ma_full_q = 1'b0;
    always @(posedge clk) begin
        if (rst_r) begin
            mb_full_q <= 1'b0;
            ma_full_q <= 1'b0;
        end else begin
            mb_full_q <= mb_rx_full || mb_commit_pend || mb_rx_commit;
            ma_full_q <= ma_rx_full || ma_commit_pend || ma_rx_commit;
        end
    end
    wire [15:0] rx_tdata_m = rx_tdata_m_r;
    wire mb_spec_we = rx_ok_mb &&
                      !mb_full_q && !mb_drop_slot && (rx_word_idx[12:10] == 3'd0) &&
                      ((rx_word_idx[1:0] == 2'd3) || rx_tlast_r);
    wire ma_spec_we = rx_ok_ma &&
                      !ma_full_q && !ma_drop_slot && (rx_word_idx[12:10] == 3'd0) &&
                      ((rx_word_idx[1:0] == 2'd3) || rx_tlast_r);

    always @(posedge clk) begin
        mb_rx_we <= mb_spec_we;
        if (mb_spec_we) begin
            mb_rx_waddr <= rx_word_idx[9:2];
            case (rx_word_idx[1:0])
                2'd0: mb_rx_wdata <= {48'd0, rx_tdata_m};
                2'd1: mb_rx_wdata <= {32'd0, rx_tdata_m, mb_p0};
                2'd2: mb_rx_wdata <= {16'd0, rx_tdata_m, mb_p1, mb_p0};
                2'd3: mb_rx_wdata <= {rx_tdata_m, mb_p2, mb_p1, mb_p0};
            endcase
        end
        ma_rx_we <= ma_spec_we;
        if (ma_spec_we) begin
            ma_rx_waddr <= rx_word_idx[9:2];
            case (rx_word_idx[1:0])
                2'd0: ma_rx_wdata <= {48'd0, rx_tdata_m};
                2'd1: ma_rx_wdata <= {32'd0, rx_tdata_m, ma_p0};
                2'd2: ma_rx_wdata <= {16'd0, rx_tdata_m, ma_p1, ma_p0};
                2'd3: ma_rx_wdata <= {rx_tdata_m, ma_p2, ma_p1, ma_p0};
            endcase
        end
    end

    reg        ma_avail_q = 1'b0, mb_avail_q = 1'b0;
    reg [11:0] ma_len_q   = 12'd0, mb_len_q  = 12'd0;
    always @(posedge clk) begin
        ma_len_q <= ma_tx_rd_len;
        mb_len_q <= mb_tx_rd_len;
        if (rst_r) begin
            ma_avail_q <= 1'b0;
            mb_avail_q <= 1'b0;
        end else begin
            ma_avail_q <= ma_tx_avail && !ma_tx_pop;
            mb_avail_q <= mb_tx_avail && !mb_tx_pop;
        end
    end

    wire can_tx_ma   = ma_avail_q && !ma_tx_pop;
    wire can_tx_mb   = mb_avail_q && !mb_tx_pop;
    wire pick_tx_ma  = can_tx_ma && (!can_tx_mb || qos_ma_prio || tx_rr_ma);
    wire [11:0] sel_tx_len = pick_tx_ma ? ma_len_q : mb_len_q;
    wire [63:0] cur_ring_rdata = ring_sel_ma ? ma_tx_rdata : mb_tx_rdata;

    always @(posedge clk) begin
        if (rst_r) begin
            wr_ptr           <= {(MEM_AW+1){1'b0}};
            wr_frame_start   <= {(MEM_AW+1){1'b0}};
            rd_ptr           <= {(MEM_AW+1){1'b0}};
            rx_word_idx      <= 13'd0;
            rx_is_ctrl_r     <= 1'b0;
            rx_is_mb_r       <= 1'b0;
            rx_is_ma_r       <= 1'b0;
            rx_drop_cur      <= 1'b0;
            rx_dst_mac       <= 48'd0;
            rx_src_mac       <= 48'd0;
            rx_eth_ctrl_r    <= 1'b0;
            rx_eth_mb_r      <= 1'b0;
            rx_eth_vlan_r    <= 1'b0;
            rx_vlan_hit_r    <= 1'b0;
            rx_inner_ip_r    <= 1'b0;
            rx_magic_ok_r    <= 1'b0;
            rx_op_ok_r       <= 1'b0;
            rx_ctrl_op       <= 8'd0;
            rx_ctrl_addr     <= 16'd0;
            rx_ctrl_val      <= 32'd0;
            query_vid        <= 12'd0;
            mb_commit_pend   <= 1'b0;
            mb_drop_slot     <= 1'b0;
            mb_rx_commit     <= 1'b0;
            mb_rx_commit_len <= 12'd0;
            mb_tx_re         <= 1'b0;
            mb_tx_raddr      <= 8'd0;
            mb_tx_pop        <= 1'b0;
            ma_commit_pend   <= 1'b0;
            ma_drop_slot     <= 1'b0;
            ma_rx_commit     <= 1'b0;
            ma_rx_commit_len <= 12'd0;
            ma_tx_re         <= 1'b0;
            ma_tx_raddr      <= 8'd0;
            ma_tx_pop        <= 1'b0;
            ring_sel_ma      <= 1'b0;
            tx_rr_ma         <= 1'b1;
            mb_tx_rem        <= 12'd0;
            mb_tx_odd_r      <= 1'b0;
            tx_last_r        <= 1'b0;
            mb_tx_beat       <= 2'd0;
            mb_tx_cur        <= 64'd0;
            ctrl_commit_pend <= 6'b000000;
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
            tx_rem_r         <= 13'd0;
            tx_idx           <= 4'd0;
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
            mb_rx_frames_inc <= 1'b0;
            mb_tx_frames_inc <= 1'b0;
            mb_drop_l_inc    <= 1'b0;
            ma_drop_l_inc    <= 1'b0;
        end else begin
            reg_we           <= 1'b0;
            mb_rx_commit     <= 1'b0;
            mb_commit_pend   <= 1'b0;
            mb_tx_re         <= 1'b0;
            mb_tx_pop        <= 1'b0;
            ma_rx_commit     <= 1'b0;
            ma_commit_pend   <= 1'b0;
            ma_tx_re         <= 1'b0;
            ma_tx_pop        <= 1'b0;
            rx_fifo_ovf_inc  <= 1'b0;
            tx_fifo_ovf_inc  <= 1'b0;
            rx_frames_inc    <= 1'b0;
            tx_frames_inc    <= 1'b0;
            crc_err_inc      <= 1'b0;
            ctrl_frames_inc  <= 1'b0;
            mb_rx_frames_inc <= 1'b0;
            mb_tx_frames_inc <= 1'b0;
            mb_drop_l_inc    <= 1'b0;
            ma_drop_l_inc    <= 1'b0;

            if (mb_commit_pend)
                mb_rx_commit <= 1'b1;
            if (ma_commit_pend)
                ma_rx_commit <= 1'b1;

            reg_rdata_r      <= reg_rdata;
            ctrl_commit_pend <= {ctrl_commit_pend[4:0], 1'b0};
            if (ctrl_commit_pend[5]) begin
                if (!desc_full)
                    desc_wr <= desc_wr + {{(DESC_AW-1){1'b0}}, 1'b1};
                else
                    tx_fifo_ovf_inc <= 1'b1;
            end

            // RX capture
            if (rx_tvalid_r) begin
                if (!rx_drop_cur && !mem_full && (rx_tkeep_r != 2'b00)) begin
                    wr_ptr <= wr_ptr + {{MEM_AW{1'b0}}, 1'b1};
                end else if (rx_ok_fsm) begin
                    rx_drop_cur     <= 1'b1;
                    rx_fifo_ovf_inc <= 1'b1;
                end
                if (rx_word_idx == 13'd0) begin
                    if (mb_full_q) mb_drop_slot <= 1'b1;
                    if (ma_full_q) ma_drop_slot <= 1'b1;
                end

                case (rx_word_idx)
                    13'd0:   begin
                        rx_dst_mac[47:32] <= {rx_tdata_r[7:0], rx_tdata_r[15:8]};
                        rx_eth_ctrl_r <= 1'b0;
                        rx_eth_mb_r   <= 1'b0;
                        rx_eth_vlan_r <= 1'b0;
                        rx_vlan_hit_r <= 1'b0;
                        rx_inner_ip_r <= 1'b0;
                        rx_magic_ok_r <= 1'b0;
                        rx_op_ok_r    <= 1'b0;
                        rx_is_ctrl_r  <= 1'b0;
                        rx_is_mb_r    <= 1'b0;
                        rx_is_ma_r    <= 1'b0;
                    end
                    13'd1:   rx_dst_mac[31:16] <= {rx_tdata_r[7:0], rx_tdata_r[15:8]};
                    13'd2:   rx_dst_mac[15:0]  <= {rx_tdata_r[7:0], rx_tdata_r[15:8]};
                    13'd3:   rx_src_mac[47:32] <= {rx_tdata_r[7:0], rx_tdata_r[15:8]};
                    13'd4:   rx_src_mac[31:16] <= {rx_tdata_r[7:0], rx_tdata_r[15:8]};
                    13'd5:   rx_src_mac[15:0]  <= {rx_tdata_r[7:0], rx_tdata_r[15:8]};
                    13'd6:   begin
                        rx_eth_ctrl_r <= (rx_tdata_r == 16'hb688);
                        rx_eth_mb_r   <= (rx_tdata_r == 16'hb588);
                        rx_eth_vlan_r <= (rx_tdata_r == 16'h0081);
                    end
                    13'd7:   begin
                        rx_magic_ok_r <= (rx_tdata_r == 16'h01f7);
                        query_vid     <= {rx_tdata_r[3:0], rx_tdata_r[15:8]};
                    end
                    13'd8:   begin
                        rx_ctrl_op    <= rx_tdata_r[7:0];
                        rx_op_ok_r    <= (rx_tdata_r[7:0] == 8'h01) || (rx_tdata_r[7:0] == 8'h02);
                        rx_vlan_hit_r <= query_vid_hit;
                        rx_inner_ip_r <= (rx_tdata_r == 16'h0008) || (rx_tdata_r == 16'hdd86);
                    end
                    13'd9:   rx_ctrl_addr      <= {rx_tdata_r[7:0], rx_tdata_r[15:8]};
                    13'd10:  rx_ctrl_val[31:16]<= {rx_tdata_r[7:0], rx_tdata_r[15:8]};
                    13'd11:  rx_ctrl_val[15:0] <= {rx_tdata_r[7:0], rx_tdata_r[15:8]};
                    default: ;
                endcase

                if (rx_tlast_r) begin
                    rx_word_idx  <= 13'd0;
                    rx_is_ctrl_r <= 1'b0;
                    rx_is_mb_r   <= 1'b0;
                    rx_is_ma_r   <= 1'b0;
                    mb_rx_commit_len <= rx_tkeep_r[1] ? ({rx_word_idx[10:0], 1'b0} + 12'd2) : ({rx_word_idx[10:0], 1'b0} + 12'd1);
                    ma_rx_commit_len <= rx_tkeep_r[1] ? ({rx_word_idx[10:0], 1'b0} + 12'd2) : ({rx_word_idx[10:0], 1'b0} + 12'd1);
                    rx_drop_cur  <= 1'b0;
                    mb_drop_slot <= 1'b0;
                    ma_drop_slot <= 1'b0;
                    if (!rx_ok_fsm) begin
                        wr_ptr <= wr_frame_start;
                        if (rx_tuser_err_r) crc_err_inc <= 1'b1;
                    end else if (rx_is_ctrl) begin
                        wr_ptr           <= wr_frame_start;
                        rx_frames_inc    <= 1'b1;
                        ctrl_frames_inc  <= 1'b1;
                        reg_we           <= (rx_ctrl_op == 8'h02);
                        reg_addr         <= rx_ctrl_addr;
                        reg_wdata        <= (rx_word_idx == 13'd11) ?
                                            {rx_ctrl_val[31:16], rx_tdata_r[7:0], rx_tdata_r[15:8]} :
                                            rx_ctrl_val;
                        ctrl_c_dst_mac   <= rx_dst_mac;
                        ctrl_c_src_mac   <= rx_src_mac;
                        ctrl_c_op        <= rx_ctrl_op;
                        ctrl_c_addr      <= rx_ctrl_addr;
                        ctrl_commit_pend <= 6'b000001;
                    end else if (rx_is_mode_b) begin
                        wr_ptr        <= wr_frame_start;
                        rx_frames_inc <= 1'b1;
                        if (!mb_full_q && !mb_drop_slot && (rx_word_idx[12:10] == 3'd0)) begin
                            mb_commit_pend   <= 1'b1;
                            mb_rx_frames_inc <= 1'b1;
                        end else begin
                            mb_drop_l_inc <= 1'b1;
                        end
                    end else if (rx_is_mode_a) begin
                        wr_ptr        <= wr_frame_start;
                        rx_frames_inc <= 1'b1;
                        if (!ma_full_q && !ma_drop_slot && (rx_word_idx[12:10] == 3'd0)) begin
                            ma_commit_pend <= 1'b1;
                        end else begin
                            ma_drop_l_inc  <= 1'b1;
                        end
                    end else begin
                        rx_frames_inc <= 1'b1;
                        if (loopback_en && !rx_drop_cur && !mem_full &&
                            !desc_full && (ctrl_commit_pend == 6'b000000)) begin
                            desc_wr        <= desc_wr + {{(DESC_AW-1){1'b0}}, 1'b1};
                            wr_frame_start <= wr_ptr + {{MEM_AW{1'b0}}, 1'b1};
                        end else begin
                            wr_ptr <= wr_frame_start;
                            if (loopback_en && (desc_full || mem_full || (ctrl_commit_pend != 6'b000000)))
                                rx_fifo_ovf_inc <= 1'b1;
                        end
                    end
                end else begin
                    rx_word_idx <= rx_word_idx + 13'd1;
                    if (rx_word_idx == 13'd10) begin
                        rx_is_ctrl_r <= rx_eth_ctrl_r && rx_magic_ok_r && rx_op_ok_r;
                        rx_is_mb_r   <= mode_b_en && rx_eth_mb_r && rx_magic_ok_r;
                        rx_is_ma_r   <= mode_a_en && rx_eth_vlan_r && rx_vlan_hit_r && rx_inner_ip_r;
                    end
                end
            end

            // TX arbiter & FSM (Priority: 0x88B6 ctrl > Mode A / Mode B QoS > M1 loopback)
            case (tx_state)
                TX_IDLE: begin
                    if (desc_count != 0 && d_is_ctrl[desc_rd]) begin
                        tx_rptr     <= d_start[desc_rd] + 13'd6;
                        tx_words    <= d_words[desc_rd];
                        tx_rem_r    <= 13'd29;
                        tx_swap     <= 1'b1;
                        tx_dst_mac  <= d_dst_mac[desc_rd];
                        tx_src_mac  <= d_src_mac[desc_rd];
                        tx_c_op     <= d_ctrl_op[desc_rd];
                        tx_c_adr    <= d_ctrl_adr[desc_rd];
                        tx_c_val    <= d_ctrl_val[desc_rd];
                        tx_idx      <= 4'd0;
                        tx_last_r   <= 1'b0;
                        tx_state    <= TX_CTRL;
                    end else if (can_tx_ma || can_tx_mb) begin
                        ring_sel_ma <= pick_tx_ma;
                        tx_rr_ma    <= !pick_tx_ma;
                        mb_tx_rem   <= sel_tx_len;
                        mb_tx_beat  <= 2'd0;
                        ma_tx_raddr <= 8'd0;
                        mb_tx_raddr <= 8'd0;
                        ma_tx_re    <= can_tx_ma;
                        mb_tx_re    <= can_tx_mb;
                        tx_state    <= TX_MB_PRE1;
                    end else if (desc_count != 0) begin
                        tx_rptr     <= d_start[desc_rd] + 13'd6;
                        tx_words    <= d_words[desc_rd];
                        tx_rem_r    <= d_words[desc_rd] - 13'd7;
                        tx_swap     <= d_swap_mac[desc_rd];
                        tx_dst_mac  <= d_dst_mac[desc_rd];
                        tx_src_mac  <= d_src_mac[desc_rd];
                        tx_idx      <= 4'd0;
                        tx_last_r   <= 1'b0;
                        tx_state    <= TX_LB_MAC;
                    end
                end
                TX_CTRL: begin
                    if (fe_tready) begin
                        if (tx_last_r) begin
                            tx_state      <= TX_IDLE;
                            tx_idx        <= 4'd0;
                            tx_last_r     <= 1'b0;
                            desc_rd       <= desc_rd + {{(DESC_AW-1){1'b0}}, 1'b1};
                            tx_frames_inc <= 1'b1;
                        end else begin
                            tx_rem_r  <= tx_rem_r - 13'd1;
                            tx_last_r <= (tx_rem_r == 13'd1);
                            if (tx_idx < 4'd12) tx_idx <= tx_idx + 4'd1;
                        end
                    end
                end
                TX_LB_MAC: begin
                    if (fe_tready) begin
                        if (tx_idx == 4'd4) tx_rptr <= tx_rptr + 13'd1;
                        if (tx_idx == 4'd5) begin
                            tx_rptr   <= tx_rptr + 13'd1;
                            tx_idx    <= 4'd6;
                            tx_last_r <= (tx_rem_r == 13'd0);
                            tx_state  <= TX_LB_DATA;
                        end else begin
                            tx_idx <= tx_idx + 4'd1;
                        end
                    end
                end
                TX_LB_DATA: begin
                    if (fe_tready) begin
                        tx_rptr <= tx_rptr + 13'd1;
                        if (tx_last_r) begin
                            tx_state      <= TX_IDLE;
                            tx_idx        <= 4'd0;
                            tx_last_r     <= 1'b0;
                            rd_ptr        <= rd_ptr + {1'b0, tx_words};
                            desc_rd       <= desc_rd + {{(DESC_AW-1){1'b0}}, 1'b1};
                            tx_frames_inc <= 1'b1;
                        end else begin
                            tx_rem_r  <= tx_rem_r - 13'd1;
                            tx_last_r <= (tx_rem_r == 13'd1);
                        end
                    end
                end
                TX_MB_PRE1: begin
                    mb_tx_odd_r <= mb_tx_rem[0];
                    tx_last_r   <= (mb_tx_rem[11:2] == 10'd0) && (mb_tx_rem[1:0] <= 2'd2);
                    if (ring_sel_ma) begin ma_tx_raddr <= 8'd1; ma_tx_re <= 1'b1; end
                    else             begin mb_tx_raddr <= 8'd1; mb_tx_re <= 1'b1; end
                    tx_state <= TX_MB_PRE2;
                end
                TX_MB_PRE2: begin
                    mb_tx_cur <= cur_ring_rdata;
                    tx_state  <= TX_MB_DATA;
                end
                TX_MB_DATA: begin
                    if (fe_tready) begin
                        if (tx_last_r) begin
                            if (ring_sel_ma) ma_tx_pop <= 1'b1;
                            else begin       mb_tx_pop <= 1'b1; mb_tx_frames_inc <= 1'b1; end
                            tx_last_r     <= 1'b0;
                            tx_frames_inc <= 1'b1;
                            tx_state      <= TX_IDLE;
                        end else begin
                            mb_tx_rem <= mb_tx_rem - 12'd2;
                            tx_last_r <= (mb_tx_rem[11:3] == 9'd0) && (mb_tx_rem[2:0] <= 3'd4);
                            if (mb_tx_beat == 2'd3) begin
                                mb_tx_cur <= cur_ring_rdata;
                                if (ring_sel_ma) begin
                                    ma_tx_raddr <= ma_tx_raddr + 8'd1; ma_tx_re <= 1'b1;
                                end else begin
                                    mb_tx_raddr <= mb_tx_raddr + 8'd1; mb_tx_re <= 1'b1;
                                end
                                mb_tx_beat <= 2'd0;
                            end else begin
                                mb_tx_cur  <= {16'd0, mb_tx_cur[63:16]};
                                mb_tx_beat <= mb_tx_beat + 2'd1;
                            end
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
