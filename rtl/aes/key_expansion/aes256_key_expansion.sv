// ============================================================================
// Module: aes256_key_expansion
// Description:
//   Iterative sequential AES-256 key expansion module per NIST FIPS 197
//   (Section 5.2: Nk = 8, Nr = 14, producing 15 128-bit round keys rk[0..14]).
//
//   Hardware Design Notes:
//     - Synchronous active-high reset (rst).
//     - Maintains a 256-bit sliding window (win_a, win_b) holding the last 8
//       32-bit words instead of a 1,920-bit key schedule array.
//     - Reuses 1 rot_word instance, 1 rcon instance, and 4 aes_sbox instances
//       (SubWord) to produce one 128-bit round key per clock cycle.
//
//   Interface Protocol:
//     - Pulse start=1 for 1 clock cycle with valid key_in[255:0] (MSB-first:
//       key_in[255:128] = w[0..3] = rk[0], key_in[127:0] = w[4..7] = rk[1]).
//     - Over the next 15 clock cycles, valid=1 and round_key outputs rk[0]
//       through rk[14] sequentially with round_num = 4'd0..4'd14.
//     - done asserts high alongside valid on round_num == 4'd14.
// ============================================================================

`ifndef AES256_KEY_EXPANSION_SV
`define AES256_KEY_EXPANSION_SV

`include "rtl/aes/key_expansion/rot_word.sv"
`include "rtl/aes/key_expansion/rcon.sv"
`include "rtl/aes/functions/aes_sbox.sv"

module aes256_key_expansion (
    input  logic         clk,
    input  logic         rst,
    input  logic         start,
    input  logic [255:0] key_in,
    output logic [127:0] round_key,
    output logic [3:0]   round_num,
    output logic         valid,
    output logic         done
);

    // State registers
    logic [127:0] win_a;
    logic [127:0] win_b;
    logic [3:0]   round_cnt;

    // Combinational next-round-key datapath
    logic         use_rot_rcon;
    logic [31:0]  last_word;
    logic [31:0]  rot_out;
    logic [31:0]  sub_word_in;
    logic [31:0]  sub_word_out;
    logic [3:0]   rcon_idx;
    logic [31:0]  rcon_out;
    logic [31:0]  temp_word;
    logic [31:0]  w_new0;
    logic [31:0]  w_new1;
    logic [31:0]  w_new2;
    logic [31:0]  w_new3;
    logic [127:0] next_rk;

    assign last_word    = win_b[31:0];
    assign use_rot_rcon = round_cnt[0];
    assign rcon_idx     = {1'b0, round_cnt[3:1]} + 4'd1;

    rot_word u_rot_word (
        .word_in  (last_word),
        .word_out (rot_out)
    );

    assign sub_word_in = use_rot_rcon ? rot_out : last_word;

    genvar byte_idx;
    generate
        for (byte_idx = 0; byte_idx < 4; byte_idx = byte_idx + 1) begin : gen_sub_word
            aes_sbox u_sbox (
                .in_byte  (sub_word_in[31 - (8 * byte_idx) : 24 - (8 * byte_idx)]),
                .out_byte (sub_word_out[31 - (8 * byte_idx) : 24 - (8 * byte_idx)])
            );
        end
    endgenerate

    rcon u_rcon (
        .rcon_idx (rcon_idx),
        .rcon_out (rcon_out)
    );

    assign temp_word = use_rot_rcon ? (sub_word_out ^ rcon_out) : sub_word_out;

    assign w_new0  = win_a[127:96] ^ temp_word;
    assign w_new1  = win_a[95:64]  ^ w_new0;
    assign w_new2  = win_a[63:32]  ^ w_new1;
    assign w_new3  = win_a[31:0]   ^ w_new2;
    assign next_rk = {w_new0, w_new1, w_new2, w_new3};

    // Sequential control & sliding window state update
    always_ff @(posedge clk) begin
        if (rst) begin
            win_a     <= '0;
            win_b     <= '0;
            round_cnt <= 4'd0;
            valid     <= 1'b0;
        end else if (start) begin
            win_a     <= key_in[255:128];
            win_b     <= key_in[127:0];
            round_cnt <= 4'd0;
            valid     <= 1'b1;
        end else if (valid) begin
            if (round_cnt == 4'd14) begin
                valid     <= 1'b0;
                round_cnt <= 4'd0;
            end else begin
                round_cnt <= round_cnt + 4'd1;
                if (round_cnt != 4'd0) begin
                    win_a <= win_b;
                    win_b <= next_rk;
                end
            end
        end
    end

    assign round_num = valid ? round_cnt : 4'd0;
    assign round_key = valid ? ((round_cnt == 4'd0) ? win_a : win_b) : 128'h0;
    assign done      = valid && (round_cnt == 4'd14);

endmodule

`endif
