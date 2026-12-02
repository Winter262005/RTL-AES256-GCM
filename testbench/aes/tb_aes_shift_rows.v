// ============================================================================
// Testbench: tb_aes_shift_rows
// Description:
//   Self-checking Verilog-2005 testbench for aes_shift_rows.
//   Verifies:
//     1. Official NIST FIPS 197 ShiftRows vectors (Appendix B & Appendix C.3).
//     2. Boundary and row-invariant state patterns.
//     3. Sequential byte-index permutation (8'h00..8'h0f).
//     4. Walking byte-lane isolation across all 16 byte positions.
//     5. Walking-1 bit wire-integrity sweep across all 128 bit positions.
// ============================================================================

module tb_aes_shift_rows;

    reg  [127:0] state_in;
    wire [127:0] state_out;

    reg  [127:0] vec_in;
    reg  [127:0] vec_exp;
    integer      byte_in_idx;
    integer      byte_out_idx;
    integer      bit_pos;
    integer      bit_in_byte;
    integer      bit_out_pos;
    integer      row_idx;
    integer      col_in_idx;
    integer      col_out_idx;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    aes_shift_rows dut (
        .state_in  (state_in),
        .state_out (state_out)
    );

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
        input [127:0] exp_out;
        input         verbose;
        begin
            state_in = test_in;
            #1;
            total_count = total_count + 1;
            if (state_out === exp_out) begin
                pass_count = pass_count + 1;
                if (verbose) begin
                    $display("EXAMPLE PASS (vec %0d):", total_count);
                    $display("  in  = 128'h%h", test_in);
                    $display("  out = 128'h%h", state_out);
                    $display("  exp = 128'h%h", exp_out);
                end
            end else begin
                fail_count = fail_count + 1;
                $display("FAIL (vec %0d): in=128'h%h expected=128'h%h got=128'h%h",
                         total_count, test_in, exp_out, state_out);
            end
        end
    endtask

    initial begin
        state_in    = 128'h0;
        vec_in      = 128'h0;
        vec_exp     = 128'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        // 1. Official NIST FIPS 197 known-answer ShiftRows vectors (examples in action)
        $display("=== AES ShiftRows Examples in Action ===");
        // Appendix B, Round 1 ShiftRows
        check_vector(
            128'hd42711ae_e0bf98f1_b8b45de5_1e415230,
            128'hd4bf5d30_e0b452ae_b84111f1_1e2798e5,
            1'b1
        );
        // Appendix C.3 (AES-256), Round 1 ShiftRows
        check_vector(
            128'h63cab704_0953d051_cd60e0e7_ba70e18c,
            128'h6353e08c_0960e104_cd70b751_bacad0e7,
            1'b1
        );

        // 2. Boundary and row-invariant patterns
        check_vector(
            128'h00000000_00000000_00000000_00000000,
            128'h00000000_00000000_00000000_00000000,
            1'b0
        );
        check_vector(
            128'hffffffff_ffffffff_ffffffff_ffffffff,
            128'hffffffff_ffffffff_ffffffff_ffffffff,
            1'b0
        );
        check_vector(
            128'h01020304_01020304_01020304_01020304,
            128'h01020304_01020304_01020304_01020304,
            1'b0
        );

        // 3. Sequential byte-index permutation check (bytes 0..15) with matrix view
        check_vector(
            128'h00010203_04050607_08090a0b_0c0d0e0f,
            128'h00050a0f_04090e03_080d0207_0c01060b,
            1'b1
        );
        $display("  Input 4x4 State Matrix (sequential bytes 00..0f):");
        print_state_matrix(state_in);
        $display("  Output 4x4 State Matrix (after ShiftRows):");
        print_state_matrix(state_out);

        // 4. Walking byte-lane isolation across all 16 byte positions (8'ha5)
        for (byte_in_idx = 0; byte_in_idx < 16; byte_in_idx = byte_in_idx + 1) begin
            row_idx      = byte_in_idx % 4;
            col_in_idx   = byte_in_idx / 4;
            col_out_idx  = (col_in_idx + 4 - row_idx) % 4;
            byte_out_idx = row_idx + (4 * col_out_idx);

            vec_in  = ({120'h0, 8'ha5} << ((15 - byte_in_idx) * 8));
            vec_exp = ({120'h0, 8'ha5} << ((15 - byte_out_idx) * 8));
            check_vector(vec_in, vec_exp, 1'b0);
        end

        // 5. Walking-1 bit wire-integrity sweep across all 128 bit positions
        for (bit_pos = 0; bit_pos < 128; bit_pos = bit_pos + 1) begin
            byte_in_idx  = 15 - (bit_pos / 8);
            bit_in_byte  = bit_pos % 8;
            row_idx      = byte_in_idx % 4;
            col_in_idx   = byte_in_idx / 4;
            col_out_idx  = (col_in_idx + 4 - row_idx) % 4;
            byte_out_idx = row_idx + (4 * col_out_idx);
            bit_out_pos  = ((15 - byte_out_idx) * 8) + bit_in_byte;

            vec_in  = (128'h00000000_00000000_00000000_00000001 << bit_pos);
            vec_exp = (128'h00000000_00000000_00000000_00000001 << bit_out_pos);
            check_vector(vec_in, vec_exp, 1'b0);
        end

        $display("----------------------------------------");
        $display("AES ShiftRows Test Summary");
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
