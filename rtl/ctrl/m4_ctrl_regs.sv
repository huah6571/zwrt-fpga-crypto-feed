// SPDX-License-Identifier: MIT
// Milestone 2 unified control & status register bank (shared by 0x88B6 mgmt
// and future SPI0 slave):
//   0x0000..0x003C : M1+M2+M3 (MAGIC_VER = 0xA7E5_0003)
//   0x0024         : REG_AES_BLOCKS (RO)
//   0x0028         : REG_CHACHA_BLOCKS (RO)
//   0x002C         : REG_AUTH_FAIL (RO)
//   0x000C         : REG_MB_RX_FRAMES (RO)
//   0x0030         : REG_CRYPTO_CAP (RO = 0x0003_0207: AES128|AES256|ChaCha|ModeB, 512 slots)
//   0x0034         : REG_MB_TX_FRAMES (RO)
//   0x0038         : REG_MB_OPS_DONE (RO)
//   0x003C         : REG_MB_DROPS (RO)
//   0x0100..0x011C : REG_KEY_WR_BUF[0..7] (RW, BE words)
//   0x0120         : REG_KEY_META (W: [8:0]=key_id, [10:9]=alg, [11]=dir, [12]=valid, [31]=commit)
//   0x0200         : REG_KAT_CTRL (W: [8:0]=key_id, [9]=decrypt, [10]=has_aad, [11]=has_data, [31]=start)
//   0x0204..0x020C : REG_KAT_NONCE[0..2]
//   0x0210..0x021C : REG_KAT_AAD[0..3]
//   0x0220..0x022C : REG_KAT_DIN[0..3]
//   0x0230..0x023C : REG_KAT_EXP_TAG[0..3]
//   0x0240..0x024C : REG_KAT_DOUT[0..3] (RO)
//   0x0250..0x025C : REG_KAT_TAG_OUT[0..3] (RO)
//   0x0260         : REG_KAT_STATUS (RO: [0]=busy, [1]=done, [2]=auth_ok)
`timescale 1ns/1ps
`default_nettype none

module m4_ctrl_regs (
    input  wire         clk,
    input  wire         rst,
    // Register bus (from m4_frame_engine / SPI0 slave)
    input  wire         reg_we,
    input  wire [15:0]  reg_addr,
    input  wire [31:0]  reg_wdata,
    output reg  [31:0]  reg_rdata,
    // Control outputs
    output wire         loopback_en,
    output wire         swap_mac_en,
    output wire         mode_b_en,
    output wire         mode_a_en,
    output wire         qos_ma_prio,
    // Status inputs
    input  wire         gtp_link,
    input  wire         mb_rx_full,
    input  wire         mb_tx_full,
    input  wire         ma_rx_full,
    input  wire         ma_tx_full,
    input  wire [3:0]   ma_peer_mask,
    input  wire         rx_fifo_ovf_inc,
    input  wire         tx_fifo_ovf_inc,
    // Frame stat pulses
    input  wire         rx_frames_inc,
    input  wire         tx_frames_inc,
    input  wire         crc_err_inc,
    input  wire         ctrl_frames_inc,
    // Crypto stat pulses
    input  wire         aes_block_inc,
    input  wire         chacha_block_inc,
    input  wire         auth_fail_inc,
    // Mode B stat pulses
    input  wire         mb_rx_frames_inc,
    input  wire         mb_tx_frames_inc,
    input  wire         mb_ops_inc,
    input  wire         mb_drop_inc,
    // Mode A stat pulses
    input  wire         ma_enc_inc,
    input  wire         ma_dec_inc,
    input  wire         ma_auth_inc,
    input  wire         ma_replay_inc,
    input  wire         ma_proto_inc,
    // Mode A Peer Session single-word write port -> peer_cfg_cdc
    output reg          pword_we   = 1'b0,
    output reg  [4:0]   pword_idx  = 5'd0,
    output reg  [31:0]  pword_data = 32'd0,
    // Key table write port
    output reg          kt_wr_en    = 1'b0,
    output reg  [8:0]   kt_wr_addr  = 9'd0,
    output reg          kt_wr_valid = 1'b0,
    output reg          kt_wr_dir   = 1'b0,
    output reg  [1:0]   kt_wr_alg   = 2'd0,
    output reg  [255:0] kt_wr_key   = 256'd0,
    // 1-block KAT mailbox -> aead_engine
    output reg          kat_cmd_valid    = 1'b0,
    input  wire         kat_cmd_ready,
    output reg  [8:0]   kat_cmd_key_id   = 9'd0,
    output reg          kat_cmd_decrypt  = 1'b0,
    output wire [95:0]  kat_cmd_nonce,
    output wire [15:0]  kat_cmd_aad_len,
    output wire [15:0]  kat_cmd_data_len,
    output wire [127:0] kat_cmd_exp_tag,
    output wire         kat_in_valid,
    input  wire         kat_in_ready,
    output wire [127:0] kat_in_data,
    output wire [4:0]   kat_in_bytes,
    output wire         kat_in_is_aad,
    output wire         kat_in_last,
    input  wire         kat_out_valid,
    output wire         kat_out_ready,
    input  wire [127:0] kat_out_data,
    input  wire         kat_done_valid,
    input  wire [127:0] kat_done_tag,
    input  wire         kat_done_auth_ok
);
    localparam [31:0] MAGIC_VER  = 32'ha7e5_0004;
    localparam [31:0] CRYPTO_CAP = 32'h0004_02ff;

    (* keep = "true" *) reg rst_r = 1'b1;
    always @(posedge clk) rst_r <= rst;

    reg [4:0]  ctrl_cfg      = 5'b01111; // mode_a=1, mode_b=1, swap_mac=1, loopback=1, qos_ma_prio=0
    reg        rx_fifo_ovf   = 1'b0;
    reg        tx_fifo_ovf   = 1'b0;
    reg [31:0] rx_frames     = 32'd0;
    reg [31:0] tx_frames     = 32'd0;
    reg [15:0] crc_err       = 16'd0;
    reg [15:0] ctrl_frames   = 16'd0;
    reg [31:0] scratch       = 32'd0;
    reg [31:0] aes_blocks    = 32'd0;
    reg [31:0] chacha_blocks = 32'd0;
    reg [31:0] auth_fail     = 32'd0;
    reg [31:0] mb_rx_frames  = 32'd0;
    reg [31:0] mb_tx_frames  = 32'd0;
    reg [31:0] mb_ops_done   = 32'd0;
    reg [15:0] mb_drops      = 16'd0;
    reg [31:0] ma_enc_pkts   = 32'd0;
    reg [31:0] ma_dec_pkts   = 32'd0;
    reg [15:0] ma_auth_drops = 16'd0;
    reg [15:0] ma_rpl_drops  = 16'd0;
    reg [15:0] ma_prt_drops  = 16'd0;

    // Key write staging buffer
    reg [31:0] key_buf  [0:7];

    // KAT mailbox registers
    reg [31:0]  kat_nonce_w [0:2];
    reg [31:0]  kat_aad_w   [0:3];
    reg [31:0]  kat_din_w   [0:3];
    reg [31:0]  kat_etag_w  [0:3];
    reg [127:0] kat_dout_r    = 128'd0;
    reg [127:0] kat_tag_out_r = 128'd0;
    reg         kat_has_aad   = 1'b0;
    reg         kat_has_data  = 1'b0;
    reg         kat_done_r    = 1'b0;
    reg         kat_auth_ok_r = 1'b0;

    localparam [1:0] K_IDLE = 2'd0,
                     K_CMD  = 2'd1,
                     K_AAD  = 2'd2,
                     K_DATA = 2'd3;
    reg [1:0] k_state = K_IDLE;
    reg       k_wait_done = 1'b0;

    // 1-cycle pre-decoded write stage for high-fanout crypto key/KAT registers
    reg [31:0] wd_kb0_r = 32'd0, wd_kb1_r = 32'd0;
    reg [12:0] wd_km_r  = 13'd0;
    reg [31:0] wd_non_r = 32'd0, wd_aad_r = 32'd0, wd_din_r = 32'd0, wd_et_r = 32'd0;
    reg [7:0]  we_key_buf   = 8'd0;
    reg        we_key_meta  = 1'b0;
    reg [2:0]  we_kat_nonce = 3'd0;
    reg [3:0]  we_kat_aad   = 4'd0;
    reg [3:0]  we_kat_din   = 4'd0;
    reg [3:0]  we_kat_etag  = 4'd0;

    assign loopback_en = ctrl_cfg[0];
    assign swap_mac_en = ctrl_cfg[1];
    assign mode_b_en   = ctrl_cfg[2];
    assign mode_a_en   = ctrl_cfg[3];
    assign qos_ma_prio = ctrl_cfg[4];

    assign kat_cmd_nonce    = {kat_nonce_w[0], kat_nonce_w[1], kat_nonce_w[2]};
    assign kat_cmd_aad_len  = kat_has_aad  ? 16'd16 : 16'd0;
    assign kat_cmd_data_len = kat_has_data ? 16'd16 : 16'd0;
    assign kat_cmd_exp_tag  = {kat_etag_w[0], kat_etag_w[1], kat_etag_w[2], kat_etag_w[3]};

    assign kat_in_valid  = (k_state == K_AAD) || (k_state == K_DATA);
    assign kat_in_data   = (k_state == K_AAD) ?
                           {kat_aad_w[0], kat_aad_w[1], kat_aad_w[2], kat_aad_w[3]} :
                           {kat_din_w[0], kat_din_w[1], kat_din_w[2], kat_din_w[3]};
    assign kat_in_bytes  = 5'd16;
    assign kat_in_is_aad = (k_state == K_AAD);
    assign kat_in_last   = 1'b1;
    assign kat_out_ready = 1'b1;

    // 1-cycle input pipeline + high-byte bank pre-decode (breaks cross-module reg_addr path)
    reg        reg_we_q    = 1'b0;
    reg [7:2]  reg_addr_q  = 6'd0;
    reg [31:0] reg_wdata_q = 32'd0;
    reg        addr_b0_q   = 1'b0;
    reg        addr_b1_q   = 1'b0;
    reg        addr_b2_q   = 1'b0;
    reg        addr_b3_q   = 1'b0;
    always @(posedge clk) begin
        reg_addr_q  <= reg_addr[7:2];
        reg_wdata_q <= reg_wdata;
        addr_b0_q   <= (reg_addr[15:8] == 8'h00) && (reg_addr[1:0] == 2'b00);
        addr_b1_q   <= (reg_addr[15:8] == 8'h01) && (reg_addr[1:0] == 2'b00);
        addr_b2_q   <= (reg_addr[15:8] == 8'h02) && (reg_addr[1:0] == 2'b00);
        addr_b3_q   <= (reg_addr[15:8] == 8'h03) && (reg_addr[1:0] == 2'b00);
    end
    reg we_wd_b0_q  = 1'b0, we_wd_kc_q  = 1'b0;
    reg we_wd_kb0_q = 1'b0, we_wd_kb1_q = 1'b0, we_wd_km_q  = 1'b0;
    reg we_wd_non_q = 1'b0, we_wd_aad_q = 1'b0, we_wd_din_q = 1'b0, we_wd_et_q = 1'b0;
    always @(posedge clk) begin
        if (rst_r) begin
            reg_we_q    <= 1'b0;
            we_wd_b0_q  <= 1'b0; we_wd_kc_q  <= 1'b0;
            we_wd_kb0_q <= 1'b0; we_wd_kb1_q <= 1'b0; we_wd_km_q  <= 1'b0;
            we_wd_non_q <= 1'b0; we_wd_aad_q <= 1'b0; we_wd_din_q <= 1'b0; we_wd_et_q <= 1'b0;
        end else begin
            reg_we_q    <= reg_we;
            we_wd_b0_q  <= reg_we && (reg_addr[15:8] == 8'h00) && (reg_addr[1:0] == 2'b00);
            we_wd_kc_q  <= reg_we && (reg_addr[15:8] == 8'h02) && (reg_addr[7:0] == 8'h00);
            we_wd_kb0_q <= reg_we && (reg_addr[15:4] == 12'h010);
            we_wd_kb1_q <= reg_we && (reg_addr[15:4] == 12'h011);
            we_wd_km_q  <= reg_we && (reg_addr[15:4] == 12'h012);
            we_wd_non_q <= reg_we && (reg_addr[15:4] == 12'h020);
            we_wd_aad_q <= reg_we && (reg_addr[15:4] == 12'h021);
            we_wd_din_q <= reg_we && (reg_addr[15:4] == 12'h022);
            we_wd_et_q  <= reg_we && (reg_addr[15:4] == 12'h023);
        end
    end

    // 1-bit pre-decoded write-enable FFs (keep reg_addr_q off all .CE pins)
    reg        clear_stats_r = 1'b0;
    reg        we_ctrl_cfg_r = 1'b0;
    reg        we_scratch_r  = 1'b0;
    reg        we_kat_ctrl_r = 1'b0;
    reg [31:0] wd_b0_r       = 32'd0;
    reg [11:0] wd_kc_r       = 12'd0;

    // 2-stage read mux: Stage 1 registers 4-bit-indexed banks
    reg [31:0] rd_low_r    = 32'd0;
    reg [31:0] rd_ma_r     = 32'd0;
    reg [31:0] rd_hi_r     = 32'd0;
    reg        rd_lo_sel_r = 1'b0;
    reg        rd_ma_sel_r = 1'b0;
    reg        rd_hi_sel_r = 1'b0;

    always @(posedge clk) begin
        rd_lo_sel_r <= addr_b0_q && (reg_addr_q[7:6] == 2'b00);
        rd_ma_sel_r <= addr_b0_q && (reg_addr_q[7:6] == 2'b01);
        rd_hi_sel_r <= addr_b2_q && (reg_addr_q[7:6] == 2'b01);
        case (reg_addr_q[5:2])
            4'h0: rd_low_r <= MAGIC_VER;
            4'h1: rd_low_r <= {27'd0, ctrl_cfg};
            4'h2: rd_low_r <= {25'd0, ma_tx_full, ma_rx_full, mb_tx_full, mb_rx_full, tx_fifo_ovf, rx_fifo_ovf, gtp_link};
            4'h3: rd_low_r <= mb_rx_frames;
            4'h4: rd_low_r <= rx_frames;
            4'h5: rd_low_r <= tx_frames;
            4'h6: rd_low_r <= {16'd0, crc_err};
            4'h7: rd_low_r <= {16'd0, ctrl_frames};
            4'h8: rd_low_r <= scratch;
            4'h9: rd_low_r <= aes_blocks;
            4'ha: rd_low_r <= chacha_blocks;
            4'hb: rd_low_r <= auth_fail;
            4'hc: rd_low_r <= CRYPTO_CAP;
            4'hd: rd_low_r <= mb_tx_frames;
            4'he: rd_low_r <= mb_ops_done;
            4'hf: rd_low_r <= {16'd0, mb_drops};
            default: rd_low_r <= 32'd0;
        endcase
        case (reg_addr_q[5:2])
            4'h0: rd_hi_r <= kat_dout_r[127:96];
            4'h1: rd_hi_r <= kat_dout_r[95:64];
            4'h2: rd_hi_r <= kat_dout_r[63:32];
            4'h3: rd_hi_r <= kat_dout_r[31:0];
            4'h4: rd_hi_r <= kat_tag_out_r[127:96];
            4'h5: rd_hi_r <= kat_tag_out_r[95:64];
            4'h6: rd_hi_r <= kat_tag_out_r[63:32];
            4'h7: rd_hi_r <= kat_tag_out_r[31:0];
            4'h8: rd_hi_r <= {29'd0, kat_auth_ok_r, kat_done_r, k_wait_done};
            default: rd_hi_r <= 32'd0;
        endcase
        case (reg_addr_q[5:2])
            4'h0: rd_ma_r <= ma_enc_pkts;
            4'h1: rd_ma_r <= ma_dec_pkts;
            4'h2: rd_ma_r <= {16'd0, ma_auth_drops};
            4'h3: rd_ma_r <= {16'd0, ma_rpl_drops};
            4'h4: rd_ma_r <= {16'd0, ma_prt_drops};
            4'h5: rd_ma_r <= {12'd0, 4'd4, 12'd0, ma_peer_mask};
            default: rd_ma_r <= 32'd0;
        endcase
    end

    always @(*) begin
        if (rd_lo_sel_r)      reg_rdata = rd_low_r;
        else if (rd_ma_sel_r) reg_rdata = rd_ma_r;
        else if (rd_hi_sel_r) reg_rdata = rd_hi_r;
        else                  reg_rdata = 32'd0;
    end

    always @(posedge clk) begin
        if (rst_r) begin
            ctrl_cfg        <= 5'b01111;
            rx_fifo_ovf     <= 1'b0;
            tx_fifo_ovf     <= 1'b0;
            rx_frames       <= 32'd0;
            tx_frames       <= 32'd0;
            crc_err         <= 16'd0;
            ctrl_frames     <= 16'd0;
            scratch         <= 32'd0;
            aes_blocks      <= 32'd0;
            chacha_blocks   <= 32'd0;
            auth_fail       <= 32'd0;
            mb_rx_frames    <= 32'd0;
            mb_tx_frames    <= 32'd0;
            mb_ops_done     <= 32'd0;
            mb_drops        <= 16'd0;
            ma_enc_pkts     <= 32'd0;
            ma_dec_pkts     <= 32'd0;
            ma_auth_drops   <= 16'd0;
            ma_rpl_drops    <= 16'd0;
            ma_prt_drops    <= 16'd0;
            kt_wr_en        <= 1'b0;
            pword_we        <= 1'b0;
            kat_cmd_valid   <= 1'b0;
            kat_done_r      <= 1'b0;
            kat_auth_ok_r   <= 1'b0;
            k_state         <= K_IDLE;
            k_wait_done     <= 1'b0;
            we_key_buf      <= 8'd0;
            we_key_meta     <= 1'b0;
            clear_stats_r   <= 1'b0;
            we_ctrl_cfg_r   <= 1'b0;
            we_scratch_r    <= 1'b0;
            we_kat_ctrl_r   <= 1'b0;
            we_kat_nonce    <= 3'd0;
            we_kat_aad      <= 4'd0;
            we_kat_din      <= 4'd0;
            we_kat_etag     <= 4'd0;
        end else begin
            kt_wr_en      <= 1'b0;
            pword_we      <= 1'b0;
            kat_cmd_valid <= 1'b0;
            we_key_buf    <= 8'd0;
            we_key_meta   <= 1'b0;
            clear_stats_r <= 1'b0;
            we_ctrl_cfg_r <= 1'b0;
            we_scratch_r  <= 1'b0;
            we_kat_ctrl_r <= 1'b0;
            we_kat_nonce  <= 3'd0;
            we_kat_aad    <= 4'd0;
            we_kat_din    <= 4'd0;
            we_kat_etag   <= 4'd0;

            if (reg_we_q && addr_b0_q) begin
                case (reg_addr_q[7:2])
                    6'h01: begin
                        we_ctrl_cfg_r <= 1'b1;
                        if (reg_wdata_q[31]) clear_stats_r <= 1'b1;
                    end
                    6'h08: we_scratch_r <= 1'b1;
                    default: ;
                endcase
            end
            if (we_ctrl_cfg_r) ctrl_cfg <= wd_b0_r[4:0];
            if (we_scratch_r)  scratch  <= wd_b0_r;
            if (reg_we_q && addr_b1_q) begin
                case (reg_addr_q[7:2])
                    6'h00: we_key_buf[0] <= 1'b1;
                    6'h01: we_key_buf[1] <= 1'b1;
                    6'h02: we_key_buf[2] <= 1'b1;
                    6'h03: we_key_buf[3] <= 1'b1;
                    6'h04: we_key_buf[4] <= 1'b1;
                    6'h05: we_key_buf[5] <= 1'b1;
                    6'h06: we_key_buf[6] <= 1'b1;
                    6'h07: we_key_buf[7] <= 1'b1;
                    6'h08: if (reg_wdata_q[31]) we_key_meta <= 1'b1;
                    default: ;
                endcase
            end
            if (reg_we_q && addr_b2_q) begin
                case (reg_addr_q[7:2])
                    6'h00: if (reg_wdata_q[31]) we_kat_ctrl_r <= 1'b1;
                    6'h01: we_kat_nonce[0] <= 1'b1;
                    6'h02: we_kat_nonce[1] <= 1'b1;
                    6'h03: we_kat_nonce[2] <= 1'b1;
                    6'h04: we_kat_aad[0]   <= 1'b1;
                    6'h05: we_kat_aad[1]   <= 1'b1;
                    6'h06: we_kat_aad[2]   <= 1'b1;
                    6'h07: we_kat_aad[3]   <= 1'b1;
                    6'h08: we_kat_din[0]   <= 1'b1;
                    6'h09: we_kat_din[1]   <= 1'b1;
                    6'h0a: we_kat_din[2]   <= 1'b1;
                    6'h0b: we_kat_din[3]   <= 1'b1;
                    6'h0c: we_kat_etag[0]  <= 1'b1;
                    6'h0d: we_kat_etag[1]  <= 1'b1;
                    6'h0e: we_kat_etag[2]  <= 1'b1;
                    6'h0f: we_kat_etag[3]  <= 1'b1;
                    default: ;
                endcase
            end

            if (reg_we_q && addr_b3_q) begin
                if ((reg_addr_q[7:6] == 2'b00) ||
                    ((reg_addr_q[7:2] == 6'h10) && reg_wdata_q[31])) begin
                    pword_we   <= 1'b1;
                    pword_idx  <= reg_addr_q[6:2];
                    pword_data <= reg_wdata_q;
                end
            end

            if (we_key_meta)
                kt_wr_en <= 1'b1;
            if (we_kat_ctrl_r && !k_wait_done && (k_state == K_IDLE)) begin
                kat_cmd_key_id  <= wd_kc_r[8:0];
                kat_cmd_decrypt <= wd_kc_r[9];
                kat_has_aad     <= wd_kc_r[10];
                kat_has_data    <= wd_kc_r[11];
                kat_done_r      <= 1'b0;
                kat_auth_ok_r   <= 1'b0;
                k_wait_done     <= 1'b1;
                k_state         <= K_CMD;
            end

            // KAT mailbox FSM
            case (k_state)
                K_CMD: begin
                    if (kat_cmd_ready) begin
                        kat_cmd_valid <= 1'b1;
                        if (kat_has_aad)       k_state <= K_AAD;
                        else if (kat_has_data) k_state <= K_DATA;
                        else                   k_state <= K_IDLE;
                    end
                end
                K_AAD: begin
                    if (kat_in_ready)
                        k_state <= kat_has_data ? K_DATA : K_IDLE;
                end
                K_DATA: begin
                    if (kat_in_ready)
                        k_state <= K_IDLE;
                end
                default: ;
            endcase

            if (kat_out_valid)
                kat_dout_r <= kat_out_data;
            if (kat_done_valid) begin
                kat_tag_out_r <= kat_done_tag;
                kat_auth_ok_r <= kat_done_auth_ok;
                kat_done_r    <= 1'b1;
                k_wait_done   <= 1'b0;
            end

            // Stats
            if (clear_stats_r) begin
                rx_fifo_ovf   <= rx_fifo_ovf_inc;
                tx_fifo_ovf   <= tx_fifo_ovf_inc;
                rx_frames     <= rx_frames_inc    ? 32'd1 : 32'd0;
                tx_frames     <= tx_frames_inc    ? 32'd1 : 32'd0;
                crc_err       <= crc_err_inc      ? 16'd1 : 16'd0;
                ctrl_frames   <= ctrl_frames_inc  ? 16'd1 : 16'd0;
                aes_blocks    <= aes_block_inc    ? 32'd1 : 32'd0;
                chacha_blocks <= chacha_block_inc ? 32'd1 : 32'd0;
                auth_fail     <= auth_fail_inc    ? 32'd1 : 32'd0;
                mb_rx_frames  <= mb_rx_frames_inc ? 32'd1 : 32'd0;
                mb_tx_frames  <= mb_tx_frames_inc ? 32'd1 : 32'd0;
                mb_ops_done   <= mb_ops_inc       ? 32'd1 : 32'd0;
                mb_drops      <= mb_drop_inc      ? 16'd1 : 16'd0;
                ma_enc_pkts   <= ma_enc_inc       ? 32'd1 : 32'd0;
                ma_dec_pkts   <= ma_dec_inc       ? 32'd1 : 32'd0;
                ma_auth_drops <= ma_auth_inc      ? 16'd1 : 16'd0;
                ma_rpl_drops  <= ma_replay_inc    ? 16'd1 : 16'd0;
                ma_prt_drops  <= ma_proto_inc     ? 16'd1 : 16'd0;
            end else begin
                if (rx_fifo_ovf_inc)  rx_fifo_ovf   <= 1'b1;
                if (tx_fifo_ovf_inc)  tx_fifo_ovf   <= 1'b1;
                if (rx_frames_inc)    rx_frames     <= rx_frames     + 32'd1;
                if (tx_frames_inc)    tx_frames     <= tx_frames     + 32'd1;
                if (crc_err_inc)      crc_err       <= crc_err       + 16'd1;
                if (ctrl_frames_inc)  ctrl_frames   <= ctrl_frames   + 16'd1;
                if (aes_block_inc)    aes_blocks    <= aes_blocks    + 32'd1;
                if (chacha_block_inc) chacha_blocks <= chacha_blocks + 32'd1;
                if (auth_fail_inc)    auth_fail     <= auth_fail     + 32'd1;
                if (mb_rx_frames_inc) mb_rx_frames  <= mb_rx_frames  + 32'd1;
                if (mb_tx_frames_inc) mb_tx_frames  <= mb_tx_frames  + 32'd1;
                if (mb_ops_inc)       mb_ops_done   <= mb_ops_done   + 32'd1;
                if (mb_drop_inc)      mb_drops      <= mb_drops      + 16'd1;
                if (ma_enc_inc)       ma_enc_pkts   <= ma_enc_pkts   + 32'd1;
                if (ma_dec_inc)       ma_dec_pkts   <= ma_dec_pkts   + 32'd1;
                if (ma_auth_inc)      ma_auth_drops <= ma_auth_drops + 16'd1;
                if (ma_replay_inc)    ma_rpl_drops  <= ma_rpl_drops  + 16'd1;
                if (ma_proto_inc)     ma_prt_drops  <= ma_prt_drops  + 16'd1;
            end
        end
    end
    // Reset-free per-bank write-data staging (max fanout 4 FFs/bit; un-mergeable by Yosys opt_merge)
    always @(posedge clk) begin
        if (we_wd_b0_q)  wd_b0_r  <= reg_wdata_q;
        if (we_wd_kc_q)  wd_kc_r  <= reg_wdata_q[11:0];
        if (we_wd_kb0_q) wd_kb0_r <= reg_wdata_q;
        if (we_wd_kb1_q) wd_kb1_r <= reg_wdata_q;
        if (we_wd_km_q)  wd_km_r  <= reg_wdata_q[12:0];
        if (we_wd_non_q) wd_non_r <= reg_wdata_q;
        if (we_wd_aad_q) wd_aad_r <= reg_wdata_q;
        if (we_wd_din_q) wd_din_r <= reg_wdata_q;
        if (we_wd_et_q)  wd_et_r  <= reg_wdata_q;

        if (we_key_buf[0])   key_buf[0]     <= wd_kb0_r;
        if (we_key_buf[1])   key_buf[1]     <= wd_kb0_r;
        if (we_key_buf[2])   key_buf[2]     <= wd_kb0_r;
        if (we_key_buf[3])   key_buf[3]     <= wd_kb0_r;
        if (we_key_buf[4])   key_buf[4]     <= wd_kb1_r;
        if (we_key_buf[5])   key_buf[5]     <= wd_kb1_r;
        if (we_key_buf[6])   key_buf[6]     <= wd_kb1_r;
        if (we_key_buf[7])   key_buf[7]     <= wd_kb1_r;
        if (we_kat_nonce[0]) kat_nonce_w[0] <= wd_non_r;
        if (we_kat_nonce[1]) kat_nonce_w[1] <= wd_non_r;
        if (we_kat_nonce[2]) kat_nonce_w[2] <= wd_non_r;
        if (we_kat_aad[0])   kat_aad_w[0]   <= wd_aad_r;
        if (we_kat_aad[1])   kat_aad_w[1]   <= wd_aad_r;
        if (we_kat_aad[2])   kat_aad_w[2]   <= wd_aad_r;
        if (we_kat_aad[3])   kat_aad_w[3]   <= wd_aad_r;
        if (we_kat_din[0])   kat_din_w[0]   <= wd_din_r;
        if (we_kat_din[1])   kat_din_w[1]   <= wd_din_r;
        if (we_kat_din[2])   kat_din_w[2]   <= wd_din_r;
        if (we_kat_din[3])   kat_din_w[3]   <= wd_din_r;
        if (we_kat_etag[0])  kat_etag_w[0]  <= wd_et_r;
        if (we_kat_etag[1])  kat_etag_w[1]  <= wd_et_r;
        if (we_kat_etag[2])  kat_etag_w[2]  <= wd_et_r;
        if (we_kat_etag[3])  kat_etag_w[3]  <= wd_et_r;
        if (we_key_meta) begin
            kt_wr_addr  <= wd_km_r[8:0];
            kt_wr_alg   <= wd_km_r[10:9];
            kt_wr_dir   <= wd_km_r[11];
            kt_wr_valid <= wd_km_r[12];
            kt_wr_key   <= {key_buf[0], key_buf[1], key_buf[2], key_buf[3],
                            key_buf[4], key_buf[5], key_buf[6], key_buf[7]};
        end
    end
endmodule

`default_nettype wire
