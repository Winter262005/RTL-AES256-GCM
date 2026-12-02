// ============================================================================
// Testbench: tb_aes_add_round_key
// Description:
//   Self-checking Verilog-2005 testbench for aes_add_round_key.
//   Verifies:
//     1. Live examples in action (NIST FIPS 197 Appendix B Round 0,
//        Appendix C.3 AES-256 Round 0 & Round 1, plus 4x4 state matrices).
//     2. Boundary and algebraic XOR properties (zero identity, self-inverse).
//     3. Walking-1 bit sweep across all 128 bits of state_in.
//     4. Walking-1 bit sweep across all 128 bits of round_key.
//     5. Multi-pattern 256-vector byte sweep across state_in and round_key.
// ============================================================================

module tb_aes_add_round_key;

    reg  [127:0] state_in;
    reg  [127:0] round_key;
    wire [127:0] state_out;

    reg  [127:0] vec_in;
    reg  [127:0] vec_key;
    reg  [127:0] vec_exp;
    reg  [7:0]   b_in;
    reg  [7:0]   b_key;
    integer      blk;
    integer      lane;
    integer      bit_pos;
    integer      tmp_in;
    integer      tmp_key;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    aes_add_round_key dut (
        .state_in  (state_in),
        .round_key (round_key),
        .state_out (state_out)
    );

    // Independent bit-by-bit GF(2) addition oracle
    task compute_expected_add_round_key;
        input  [127:0] st;
        input  [127:0] rk;
        output [127:0] exp_st;
        integer        b;
        begin
            for (b = 0; b < 128; b = b + 1) begin
                exp_st[b] = (st[b] !== rk[b]) ? 1'b1 : 1'b0;
            end
        end
    endtask

    task print_state_matrix;
        input [127:0] st;
        begin
            $display("    Row 0: %h %h %h %h", st[127:120], st[95:88],  st[63:56], st[31:24]);
            $display("    Row 1: %h %h %h %h", st[119:112], st[87:80],  st[55:48], st[23:16]);
            $display("    Row 2: %h %h %h %h", st[111:104], st[79:72],  st[47:40], st[15:8]);
            $display("    Row 3: %h %h %h %h", st[103:96],  st[71:64],  st[39:32], st[7:0]);
        end
    endtask

    task check_vector;
        input [127:0] test_in;
        input [127:0] test_key;
        input [127:0] exp_out;
        input         verbose;
        begin
            state_in  = test_in;
            round_key = test_key;
            #1;
            total_count = total_count + 1;
            if (state_out === exp_out) begin
                pass_count = pass_count + 1;
                if (verbose) begin
                    $display("EXAMPLE PASS (vec %0d):", total_count);
                    $display("  in  = 128'h%h", test_in);
                    $display("  key = 128'h%h", test_key);
                    $display("  out = 128'h%h", state_out);
                    $display("  exp = 128'h%h", exp_out);
                end
            end else begin
                fail_count = fail_count + 1;
                $display("FAIL (vec %0d): in=128'h%h key=128'h%h expected=128'h%h got=128'h%h",
                         total_count, test_in, test_key, exp_out, state_out);
            end
        end
    endtask

    initial begin
        state_in    = 128'h0;
        round_key   = 128'h0;
        vec_in      = 128'h0;
        vec_key     = 128'h0;
        vec_exp     = 128'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        // 1. Official NIST FIPS 197 AddRoundKey examples in action
        $display("=== AES AddRoundKey Examples in Action ===");
        // Appendix B, Round 0 initial AddRoundKey
        check_vector(
            128'h3243f6a8_885a308d_313198a2_e0370734,
            128'h2b7e1516_28aed2a6_abf71588_09cf4f3c,
            128'h193de3be_a0f4e22b_9ac68d2a_e9f84808,
            1'b1
        );
        $display("  Input 4x4 State Matrix (FIPS 197 App. B Plaintext):");
        print_state_matrix(state_in);
        $display("  Round Key 4x4 Matrix (Round 0 Key):");
        print_state_matrix(round_key);
        $display("  Output 4x4 State Matrix (after AddRoundKey):");
        print_state_matrix(state_out);

        // Appendix C.3 (AES-256), Round 0 initial AddRoundKey
        check_vector(
            128'h00112233_44556677_8899aabb_ccddeeff,
            128'h00010203_04050607_08090a0b_0c0d0e0f,
            128'h00102030_40506070_8090a0b0_c0d0e0f0,
            1'b1
        );

        // Appendix C.3 (AES-256), Round 1 AddRoundKey
        check_vector(
            128'h5f726415_57f5bc92_f7be3b29_1db9f91a,
            128'h10111213_14151617_18191a1b_1c1d1e1f,
            128'h4f637606_43e0aa85_efa72132_01a4e705,
            1'b1
        );

        // 2. Boundary and algebraic XOR properties
        check_vector(
            128'h00000000_00000000_00000000_00000000,
            128'h00000000_00000000_00000000_00000000,
            128'h00000000_00000000_00000000_00000000,
            1'b0
        );
        check_vector(
            128'hdeadbeef_cafebabe_01234567_89abcdef,
            128'h00000000_00000000_00000000_00000000,
            128'hdeadbeef_cafebabe_01234567_89abcdef,
            1'b0
        );
        check_vector(
            128'hdeadbeef_cafebabe_01234567_89abcdef,
            128'hdeadbeef_cafebabe_01234567_89abcdef,
            128'h00000000_00000000_00000000_00000000,
            1'b0
        );
        check_vector(
            128'hffffffff_ffffffff_ffffffff_ffffffff,
            128'h00000000_00000000_00000000_00000000,
            128'hffffffff_ffffffff_ffffffff_ffffffff,
            1'b0
        );
        check_vector(
            128'hffffffff_ffffffff_ffffffff_ffffffff,
            128'hffffffff_ffffffff_ffffffff_ffffffff,
            128'h00000000_00000000_00000000_00000000,
            1'b0
        );

        // 3. Walking-1 bit sweep across all 128 bits of state_in
        vec_key = 128'ha5a5a5a5_5a5a5a5a_f0f0f0f0_0f0f0f0f;
        for (bit_pos = 0; bit_pos < 128; bit_pos = bit_pos + 1) begin
            vec_in = (128'h00000000_00000000_00000000_00000001 << bit_pos);
            compute_expected_add_round_key(vec_in, vec_key, vec_exp);
            check_vector(vec_in, vec_key, vec_exp, 1'b0);
        end

        // 4. Walking-1 bit sweep across all 128 bits of round_key
        vec_in = 128'h01234567_89abcdef_fedcba98_76543210;
        for (bit_pos = 0; bit_pos < 128; bit_pos = bit_pos + 1) begin
            vec_key = (128'h00000000_00000000_00000000_00000001 << bit_pos);
            compute_expected_add_round_key(vec_in, vec_key, vec_exp);
            check_vector(vec_in, vec_key, vec_exp, 1'b0);
        end

        // 5. Multi-pattern 256-vector byte sweep across both inputs
        for (blk = 0; blk < 256; blk = blk + 1) begin
            for (lane = 0; lane < 16; lane = lane + 1) begin
                tmp_in  = blk + (lane * 13);
                tmp_key = (255 - blk) + (lane * 29);
                b_in    = tmp_in[7:0];
                b_key   = tmp_key[7:0];
                vec_in  = {vec_in[119:0],  b_in};
                vec_key = {vec_key[119:0], b_key};
            end
            compute_expected_add_round_key(vec_in, vec_key, vec_exp);
            check_vector(vec_in, vec_key, vec_exp, 1'b0);
        end

        $display("----------------------------------------");
        $display("AES AddRoundKey Test Summary");
        $display("Total Tests : %0d", total_count);
        $display("Passed      : %0d", pass_count);
        $display("Failed      : %0d", fail_count);
        if ((pass_count == total_count) && (fail_count == 0)) begin
            $display("RESULT: PASS");
        end else begin
            $display("RESULT: FAIL");
        end
        $display("----------------------------------------");

        $finish;
    end

endmodule
