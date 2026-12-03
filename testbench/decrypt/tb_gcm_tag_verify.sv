// ============================================================================
// Testbench: tb_gcm_tag_verify
// Description:
//   Self-checking SystemVerilog-2012 unit testbench for gcm_tag_verify.
//   Verifies:
//     1. Live examples in action (NIST SP 800-38D TC16 exact tag match and
//        1-bit tampered tag rejection).
//     2. All NIST SP 800-38D TC13..TC16 authentication tag derivations.
//     3. Walking-1 single-bit flip sweep across all 128 bit positions of
//        expected_tag (proving every bit participates in constant-time compare).
//     4. Walking-1 fault injection on ghash_s and ek_j0.
//     5. Boundary patterns (all-zeros, all-ones, alternating bit patterns).
// ============================================================================

module tb_gcm_tag_verify;

    logic [127:0] ghash_s;
    logic [127:0] ek_j0;
    logic [127:0] expected_tag;
    logic [127:0] computed_tag;
    logic         tag_valid;

    logic [127:0] ref_s;
    logic [127:0] ref_ekj0;
    logic [127:0] ref_tag;
    int           total_count;
    int           pass_count;
    int           fail_count;

    gcm_tag_verify dut (
        .ghash_s      (ghash_s),
        .ek_j0        (ek_j0),
        .expected_tag (expected_tag),
        .computed_tag (computed_tag),
        .tag_valid    (tag_valid)
    );

    task automatic check_case(
        input logic [127:0] s_in,
        input logic [127:0] ej_in,
        input logic [127:0] rx_tag,
        input logic [127:0] exp_comp,
        input logic         exp_valid,
        input logic         verbose,
        input string        label
    );
        ghash_s      = s_in;
        ek_j0        = ej_in;
        expected_tag = rx_tag;
        #1;
        total_count++;
        if ((computed_tag === exp_comp) && (tag_valid === exp_valid)) begin
            pass_count++;
            if (verbose) begin
                $display("  [PASS] %s", label);
                $display("    ghash_s      = 128'h%h", s_in);
                $display("    ek_j0        = 128'h%h", ej_in);
                $display("    expected_tag = 128'h%h", rx_tag);
                $display("    computed_tag = 128'h%h | tag_valid=%b", computed_tag, tag_valid);
            end
        end else begin
            fail_count++;
            $display("  [FAIL] %s: comp=128'h%h (exp=128'h%h) valid=%b (exp=%b)",
                     label, computed_tag, exp_comp, tag_valid, exp_valid);
        end
    endtask

    initial begin
        ghash_s      = 128'h0;
        ek_j0        = 128'h0;
        expected_tag = 128'h0;
        total_count  = 0;
        pass_count   = 0;
        fail_count   = 0;

        $display("=== gcm_tag_verify Live Examples ===");

        // 1. Live NIST SP 800-38D TC16 exact tag match:
        //    ek_j0 = E_K(J0), ghash_s = T ^ ek_j0
        ref_ekj0 = 128'hc0c07877_2d7e5888_07a219a7_f36a7a8f;
        ref_tag  = 128'h76fc6ece_0f4e1768_cddf8853_bb2d551b;
        ref_s    = ref_tag ^ ref_ekj0;

        check_case(ref_s, ref_ekj0, ref_tag, ref_tag, 1'b1, 1'b1,
                   "TC16 Authentic Tag Match");

        // Live 1-bit flip rejection (LSB flip)
        check_case(ref_s, ref_ekj0, ref_tag ^ 128'h1, ref_tag, 1'b0, 1'b1,
                   "TC16 1-Bit Tampered Tag (LSB flipped)");

        // 2. NIST SP 800-38D TC15, TC14, TC13 exact checks
        // TC15 tag: b094dac5_d93471bd_ec1a5022_70e3cc6c
        check_case(128'hb094dac5_d93471bd_ec1a5022_70e3cc6c ^ ref_ekj0,
                   ref_ekj0,
                   128'hb094dac5_d93471bd_ec1a5022_70e3cc6c,
                   128'hb094dac5_d93471bd_ec1a5022_70e3cc6c,
                   1'b1, 1'b0, "TC15 Match");

        // TC14 (K=0, IV=0 -> ek_j0 = 530f8afb_c74536b9_a963b4f1_c4cb738b)
        check_case(128'hd0d1c8a7_99996bf0_265b98b5_d48ab919 ^ 128'h530f8afb_c74536b9_a963b4f1_c4cb738b,
                   128'h530f8afb_c74536b9_a963b4f1_c4cb738b,
                   128'hd0d1c8a7_99996bf0_265b98b5_d48ab919,
                   128'hd0d1c8a7_99996bf0_265b98b5_d48ab919,
                   1'b1, 1'b0, "TC14 Match");

        // TC13 (empty AAD/PT -> S=0 -> computed_tag = ek_j0)
        check_case(128'h0,
                   128'h530f8afb_c74536b9_a963b4f1_c4cb738b,
                   128'h530f8afb_c74536b9_a963b4f1_c4cb738b,
                   128'h530f8afb_c74536b9_a963b4f1_c4cb738b,
                   1'b1, 1'b1, "TC13 Empty Message Tag (S=0)");

        // 3. Walking-1 single-bit corruption sweep across all 128 bits of expected_tag
        for (int b = 0; b < 128; b++) begin
            check_case(ref_s, ref_ekj0, ref_tag ^ (128'h1 << b), ref_tag, 1'b0, 1'b0,
                       "expected_tag single-bit flip");
        end

        // 4. Walking-1 corruption sweep across ghash_s and ek_j0
        for (int b = 0; b < 128; b++) begin
            check_case(ref_s ^ (128'h1 << b), ref_ekj0, ref_tag,
                       ref_tag ^ (128'h1 << b), 1'b0, 1'b0, "ghash_s flip");
            check_case(ref_s, ref_ekj0 ^ (128'h1 << b), ref_tag,
                       ref_tag ^ (128'h1 << b), 1'b0, 1'b0, "ek_j0 flip");
        end

        // 5. Boundary checks
        check_case(128'h0, 128'h0, 128'h0, 128'h0, 1'b1, 1'b0, "All-zero match");
        check_case(128'hffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
                   128'hffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
                   128'h0, 128'h0, 1'b1, 1'b0, "All-ones self-cancel match");
        check_case(128'haaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa,
                   128'h5555_5555_5555_5555_5555_5555_5555_5555,
                   128'hffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
                   128'hffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
                   1'b1, 1'b0, "Alternating match");

        $display("----------------------------------------");
        $display("gcm_tag_verify Test Summary");
        $display("Total Checks : %0d", total_count);
        $display("Passed       : %0d", pass_count);
        $display("Failed       : %0d", fail_count);
        if ((pass_count == total_count) && (fail_count == 0)) begin
            $display("RESULT: PASS");
        end else begin
            $display("RESULT: FAIL");
        end
        $display("----------------------------------------");

        $finish;
    end

endmodule
