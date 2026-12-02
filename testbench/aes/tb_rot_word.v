// ============================================================================
// Testbench: tb_rot_word
// Description:
//   Self-checking Verilog-2005 testbench for rot_word.
//   Verifies:
//     1. Live examples in action (NIST FIPS 197 Appendix A.3 AES-256 w[7],
//        Appendix A.1 w[3], and sequential 4-byte pattern with byte view).
//     2. Boundary and wrap-around patterns.
//     3. Walking-1 bit sweep across all 32 input bit positions.
//     4. Exhaustive 256-vector multi-byte sweep covering all 8-bit values.
// ============================================================================

module tb_rot_word;

    reg  [31:0] word_in;
    wire [31:0] word_out;

    reg  [31:0] vec_in;
    reg  [31:0] vec_exp;
    reg  [7:0]  b0;
    reg  [7:0]  b1;
    reg  [7:0]  b2;
    reg  [7:0]  b3;
    integer     bit_pos;
    integer     out_bit_pos;
    integer     i;
    integer     tmp2;
    integer     total_count;
    integer     pass_count;
    integer     fail_count;

    rot_word dut (
        .word_in  (word_in),
        .word_out (word_out)
    );

    task print_word_bytes;
        input [31:0] w;
        begin
            $display("    [a0 a1 a2 a3] = [%h %h %h %h]",
                     w[31:24], w[23:16], w[15:8], w[7:0]);
        end
    endtask

    task check_vector;
        input [31:0] test_in;
        input [31:0] exp_out;
        input        verbose;
        begin
            word_in = test_in;
            #1;
            total_count = total_count + 1;
            if (word_out === exp_out) begin
                pass_count = pass_count + 1;
                if (verbose) begin
                    $display("EXAMPLE PASS (vec %0d):", total_count);
                    $display("  in  = 32'h%h", test_in);
                    $display("  out = 32'h%h", word_out);
                    $display("  exp = 32'h%h", exp_out);
                end
            end else begin
                fail_count = fail_count + 1;
                $display("FAIL (vec %0d): in=32'h%h expected=32'h%h got=32'h%h",
                         total_count, test_in, exp_out, word_out);
            end
        end
    endtask

    initial begin
        word_in     = 32'h0;
        vec_in      = 32'h0;
        vec_exp     = 32'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        // 1. Official NIST FIPS 197 and textbook examples in action
        $display("=== AES RotWord Examples in Action ===");
        // NIST FIPS 197 Appendix A.3 (AES-256 Key Expansion, i=8: w[7])
        check_vector(32'h1c1d1e1f, 32'h1d1e1f1c, 1'b1);
        $display("  Input Word Bytes (FIPS 197 App. A.3 w[7]):");
        print_word_bytes(word_in);
        $display("  Output Word Bytes (after RotWord):");
        print_word_bytes(word_out);

        // NIST FIPS 197 Appendix A.1 (Key Expansion, i=4: w[3])
        check_vector(32'h09cf4f3c, 32'hcf4f3c09, 1'b1);

        // Sequential byte pattern [01 02 03 04] -> [02 03 04 01]
        check_vector(32'h01020304, 32'h02030401, 1'b1);
        $display("  Input Word Bytes (sequential 01..04):");
        print_word_bytes(word_in);
        $display("  Output Word Bytes (after RotWord):");
        print_word_bytes(word_out);

        // 2. Boundary and wrap-around patterns
        check_vector(32'h00000000, 32'h00000000, 1'b0);
        check_vector(32'hffffffff, 32'hffffffff, 1'b0);
        check_vector(32'ha5a5a5a5, 32'ha5a5a5a5, 1'b0);
        check_vector(32'hff000000, 32'h000000ff, 1'b0);
        check_vector(32'h00ff0000, 32'hff000000, 1'b0);

        // 3. Walking-1 bit sweep across all 32 input bit positions
        for (bit_pos = 0; bit_pos < 32; bit_pos = bit_pos + 1) begin
            out_bit_pos = (bit_pos + 8) % 32;
            vec_in      = (32'h00000001 << bit_pos);
            vec_exp     = (32'h00000001 << out_bit_pos);
            check_vector(vec_in, vec_exp, 1'b0);
        end

        // 4. Exhaustive 256-vector multi-byte sweep across all 4 byte lanes
        for (i = 0; i < 256; i = i + 1) begin
            tmp2    = i + 17;
            b0      = i[7:0];
            b1      = i[7:0] ^ 8'h55;
            b2      = tmp2[7:0];
            b3      = ~i[7:0];
            vec_in  = {b0, b1, b2, b3};
            vec_exp = {b1, b2, b3, b0};
            check_vector(vec_in, vec_exp, 1'b0);
        end

        $display("----------------------------------------");
        $display("AES RotWord Test Summary");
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
