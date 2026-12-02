// ============================================================================
// Module: gcm_controller
// Description:
//   Coordinator FSM for AES-256-GCM authenticated encryption per
//   NIST SP 800-38D (Algorithm 4, 96-bit IV).
//   Orchestrates external aes256_core, gcm_counter, and ghash_controller
//   modules via registered 1-cycle handshake pulses.
//
//   Host Protocol (synchronous active-high reset rst):
//     1. Pulse start=1 with key_in[255:0] and iv_in[95:0] (both latched).
//     2. Controller computes H = E_K(0^128) and E_K(J0), initializes
//        gcm_counter (J0) and ghash_controller (H), then asserts in_ready=1.
//     3. While in_ready=1:
//          - Pulse aad_valid=1 with block_in & block_bytes (1..16) per AAD block.
//          - Pulse pt_valid=1 with block_in & block_bytes (1..16) per PT block;
//            ct_out[127:0], ct_bytes[4:0], and 1-cycle ct_valid pulse emit
//            the masked ciphertext block while feeding it to GHASH.
//          - Pulse finish=1 after all AAD and PT blocks (including 0 blocks)
//            to hash the length block and produce auth_tag = S ^ E_K(J0).
//     4. done pulses high for 1 cycle when auth_tag[127:0] is valid.
// ============================================================================

`ifndef GCM_CONTROLLER_V
`define GCM_CONTROLLER_V

module gcm_controller (
    input  wire         clk,
    input  wire         rst,

    // Host control & streaming interface
    input  wire         start,
    input  wire [255:0] key_in,
    input  wire [95:0]  iv_in,
    input  wire         aad_valid,
    input  wire         pt_valid,
    input  wire         finish,
    input  wire [127:0] block_in,
    input  wire [4:0]   block_bytes,
    output wire         in_ready,
    output reg  [127:0] ct_out,
    output reg          ct_valid,
    output reg  [4:0]   ct_bytes,
    output reg  [127:0] auth_tag,
    output wire         busy,
    output reg          done,

    // AES-256 core interface
    output reg          aes_start,
    output reg  [127:0] aes_pt,
    output wire [255:0] aes_key,
    input  wire [127:0] aes_ct,
    input  wire         aes_done,

    // GCM counter interface
    output reg          cnt_load_iv,
    output reg          cnt_inc,
    output wire [95:0]  cnt_iv_in,
    input  wire [127:0] cnt_counter_out,

    // GHASH controller interface
    output reg          gh_msg_start,
    output wire [127:0] gh_h_in,
    output reg          gh_aad_valid,
    output reg          gh_ct_valid,
    output reg          gh_finalize,
    output reg  [127:0] gh_data_in,
    output reg  [4:0]   gh_valid_bytes,
    input  wire         gh_ready,
    input  wire [127:0] gh_result,
    input  wire         gh_done
);

    localparam [3:0] ST_IDLE          = 4'd0;
    localparam [3:0] ST_GEN_H_WAIT    = 4'd1;
    localparam [3:0] ST_GEN_EKJ0_WAIT = 4'd2;
    localparam [3:0] ST_WAIT_INPUT    = 4'd3;
    localparam [3:0] ST_AAD_WAIT      = 4'd4;
    localparam [3:0] ST_PAYLOAD_INC      = 4'd5;
    localparam [3:0] ST_PAYLOAD_AES      = 4'd6;
    localparam [3:0] ST_PAYLOAD_GHASH    = 4'd7;
    localparam [3:0] ST_LEN_WAIT         = 4'd8;
    localparam [3:0] ST_PAYLOAD_WAIT_CNT = 4'd9;

    reg [3:0]   state;
    reg [255:0] key_reg;
    reg [95:0]  iv_reg;
    reg [127:0] h_reg;
    reg [127:0] ek_j0_reg;
    reg [127:0] pt_reg;
    reg [4:0]   pt_bytes_reg;

    wire [4:0]   clamped_bytes;
    wire         has_block_data;
    wire [127:0] masked_in;
    wire [127:0] raw_ct;
    wire [127:0] masked_ct;

    // Zero-mask unused trailing LSB bytes beyond nbytes (1..16)
    function [127:0] mask_128_by_bytes;
        input [127:0] blk;
        input [4:0]   nbytes;
        integer       k;
        reg   [127:0] res;
        reg   [7:0]   cur_byte;
        begin
            res = 128'h0;
            for (k = 0; k < 16; k = k + 1) begin
                case (k)
                    0:       cur_byte = blk[127:120];
                    1:       cur_byte = blk[119:112];
                    2:       cur_byte = blk[111:104];
                    3:       cur_byte = blk[103:96];
                    4:       cur_byte = blk[95:88];
                    5:       cur_byte = blk[87:80];
                    6:       cur_byte = blk[79:72];
                    7:       cur_byte = blk[71:64];
                    8:       cur_byte = blk[63:56];
                    9:       cur_byte = blk[55:48];
                    10:      cur_byte = blk[47:40];
                    11:      cur_byte = blk[39:32];
                    12:      cur_byte = blk[31:24];
                    13:      cur_byte = blk[23:16];
                    14:      cur_byte = blk[15:8];
                    default: cur_byte = blk[7:0];
                endcase
                if ({27'd0, nbytes} <= k) begin
                    cur_byte = 8'h00;
                end
                res = {res[119:0], cur_byte};
            end
            mask_128_by_bytes = res;
        end
    endfunction

    assign clamped_bytes  = (block_bytes > 5'd16) ? 5'd16 : block_bytes;
    assign has_block_data = (clamped_bytes != 5'd0);
    assign masked_in      = mask_128_by_bytes(block_in, clamped_bytes);
    assign raw_ct         = pt_reg ^ aes_ct;
    assign masked_ct      = mask_128_by_bytes(raw_ct, pt_bytes_reg);

    assign aes_key   = key_reg;
    assign cnt_iv_in = iv_reg;
    assign gh_h_in   = h_reg;
    assign in_ready  = (state == ST_WAIT_INPUT) && gh_ready && !start;
    assign busy      = (state != ST_IDLE);

    always @(posedge clk) begin
        if (rst) begin
            state          <= ST_IDLE;
            key_reg        <= 256'h0;
            iv_reg         <= 96'h0;
            h_reg          <= 128'h0;
            ek_j0_reg      <= 128'h0;
            pt_reg         <= 128'h0;
            pt_bytes_reg   <= 5'd0;
            ct_out         <= 128'h0;
            ct_valid       <= 1'b0;
            ct_bytes       <= 5'd0;
            auth_tag       <= 128'h0;
            done           <= 1'b0;
            aes_start      <= 1'b0;
            aes_pt         <= 128'h0;
            cnt_load_iv    <= 1'b0;
            cnt_inc        <= 1'b0;
            gh_msg_start   <= 1'b0;
            gh_aad_valid   <= 1'b0;
            gh_ct_valid    <= 1'b0;
            gh_finalize    <= 1'b0;
            gh_data_in     <= 128'h0;
            gh_valid_bytes <= 5'd0;
        end else if (start) begin
            key_reg        <= key_in;
            iv_reg         <= iv_in;
            h_reg          <= 128'h0;
            ek_j0_reg      <= 128'h0;
            pt_reg         <= 128'h0;
            pt_bytes_reg   <= 5'd0;
            ct_valid       <= 1'b0;
            done           <= 1'b0;
            aes_pt         <= 128'h0;
            aes_start      <= 1'b1;
            cnt_load_iv    <= 1'b1;
            cnt_inc        <= 1'b0;
            gh_msg_start   <= 1'b0;
            gh_aad_valid   <= 1'b0;
            gh_ct_valid    <= 1'b0;
            gh_finalize    <= 1'b0;
            state          <= ST_GEN_H_WAIT;
        end else begin
            // Default 1-cycle pulse deassertions
            ct_valid     <= 1'b0;
            done         <= 1'b0;
            aes_start    <= 1'b0;
            cnt_load_iv  <= 1'b0;
            cnt_inc      <= 1'b0;
            gh_msg_start <= 1'b0;
            gh_aad_valid <= 1'b0;
            gh_ct_valid  <= 1'b0;
            gh_finalize  <= 1'b0;

            case (state)
                ST_IDLE: begin
                    state <= ST_IDLE;
                end

                ST_GEN_H_WAIT: begin
                    if (aes_done && !aes_start) begin
                        h_reg        <= aes_ct;
                        aes_pt       <= cnt_counter_out;
                        aes_start    <= 1'b1;
                        gh_msg_start <= 1'b1;
                        state        <= ST_GEN_EKJ0_WAIT;
                    end
                end

                ST_GEN_EKJ0_WAIT: begin
                    if (aes_done && !aes_start) begin
                        ek_j0_reg <= aes_ct;
                        state     <= ST_WAIT_INPUT;
                    end
                end

                ST_WAIT_INPUT: begin
                    if (gh_ready) begin
                        if (aad_valid && has_block_data) begin
                            gh_data_in     <= masked_in;
                            gh_valid_bytes <= clamped_bytes;
                            gh_aad_valid   <= 1'b1;
                            state          <= ST_AAD_WAIT;
                        end else if (!aad_valid && pt_valid && has_block_data) begin
                            pt_reg       <= masked_in;
                            pt_bytes_reg <= clamped_bytes;
                            cnt_inc      <= 1'b1;
                            state        <= ST_PAYLOAD_INC;
                        end else if (!aad_valid && !pt_valid && finish) begin
                            gh_finalize <= 1'b1;
                            state       <= ST_LEN_WAIT;
                        end
                    end
                end

                ST_AAD_WAIT: begin
                    if (gh_ready && !gh_aad_valid) begin
                        state <= ST_WAIT_INPUT;
                    end
                end

                // Allow 1 clock edge for gcm_counter to register cnt_inc before sampling cnt_counter_out
                ST_PAYLOAD_INC: begin
                    state <= ST_PAYLOAD_WAIT_CNT;
                end

                ST_PAYLOAD_WAIT_CNT: begin
                    aes_pt    <= cnt_counter_out;
                    aes_start <= 1'b1;
                    state     <= ST_PAYLOAD_AES;
                end

                ST_PAYLOAD_AES: begin
                    if (aes_done && !aes_start) begin
                        ct_out         <= masked_ct;
                        ct_bytes       <= pt_bytes_reg;
                        ct_valid       <= 1'b1;
                        gh_data_in     <= masked_ct;
                        gh_valid_bytes <= pt_bytes_reg;
                        gh_ct_valid    <= 1'b1;
                        state          <= ST_PAYLOAD_GHASH;
                    end
                end

                ST_PAYLOAD_GHASH: begin
                    if (gh_ready && !gh_ct_valid) begin
                        state <= ST_WAIT_INPUT;
                    end
                end

                ST_LEN_WAIT: begin
                    if (gh_done && !gh_finalize) begin
                        auth_tag <= gh_result ^ ek_j0_reg;
                        done     <= 1'b1;
                        state    <= ST_IDLE;
                    end
                end

                default: begin
                    state <= ST_IDLE;
                end
            endcase
        end
    end

endmodule

`endif
