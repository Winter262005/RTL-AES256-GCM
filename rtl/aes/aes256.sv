// design.v — write your module here, or load one from Examples
// ============================================================================
// Module: aes256_core
// Description:
//   Iterative AES-256 block encryption core compliant with NIST FIPS 197
//   (128-bit block, 256-bit key, 14 rounds).
//
//   Architecture:
//     - Synchronous active-high reset (rst).
//     - Coordinates aes256_key_expansion in lockstep with:
//         Round  0    : aes_add_round_key (initial key whitening)
//         Rounds 1..13: aes_round
//         Round  14   : aes_final_round (omits MixColumns)
//
//   Interface Protocol:
//     - Pulse start=1 for 1 clock cycle with valid plaintext[127:0] and
//       key[255:0] (both latched on the start clock edge).
//     - busy asserts high for 15 clock cycles while Rounds 0..14 execute.
//     - On cycle 15, done pulses high for 1 clock cycle, busy returns low,
//       and ciphertext[127:0] holds the encrypted block until the next
//       encryption start or rst.
// ============================================================================

`ifndef AES256_CORE_SV
`define AES256_CORE_SV

`include "rtl/aes/key_expansion/aes256_key_expansion.sv"
`include "rtl/aes/functions/aes_add_round_key.sv"
`include "rtl/aes/rounds/aes_round.sv"
`include "rtl/aes/rounds/aes_final_round.sv"

module aes256_core (
    input  logic         clk,
    input  logic         rst,
    input  logic         start,
    input  logic [127:0] plaintext,
    input  logic [255:0] key,
    output logic [127:0] ciphertext,
    output logic         busy,
    output logic         done
);

    logic [127:0] state_reg;

    logic [127:0] ke_round_key;
    logic [3:0]   ke_round_num;
    logic         ke_valid;
    logic         ke_done;

    logic [127:0] init_ark_out;
    logic [127:0] std_round_out;
    logic [127:0] final_round_out;

    aes256_key_expansion u_key_exp (
        .clk       (clk),
        .rst       (rst),
        .start     (start),
        .key_in    (key),
        .round_key (ke_round_key),
        .round_num (ke_round_num),
        .valid     (ke_valid),
        .done      (ke_done)
    );

    aes_add_round_key u_init_ark (
        .state_in  (state_reg),
        .round_key (ke_round_key),
        .state_out (init_ark_out)
    );

    aes_round u_std_round (
        .state_in  (state_reg),
        .round_key (ke_round_key),
        .state_out (std_round_out)
    );

    aes_final_round u_final_round (
        .state_in  (state_reg),
        .round_key (ke_round_key),
        .state_out (final_round_out)
    );

    always_ff @(posedge clk) begin
        if (rst) begin
            state_reg  <= '0;
            ciphertext <= '0;
            busy       <= 1'b0;
            done       <= 1'b0;
        end else if (start) begin
            state_reg  <= plaintext;
            busy       <= 1'b1;
            done       <= 1'b0;
        end else begin
            done <= 1'b0;
            if (ke_valid && busy) begin
                if (ke_round_num == 4'd0) begin
                    state_reg <= init_ark_out;
                end else if (ke_done) begin
                    ciphertext <= final_round_out;
                    busy       <= 1'b0;
                    done       <= 1'b1;
                end else begin
                    state_reg <= std_round_out;
                end
            end
        end
    end

endmodule

`endif

