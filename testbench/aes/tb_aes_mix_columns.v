// ============================================================================
// Testbench: tb_aes_mix_columns
// Description:
//   Self-checking Verilog-2005 testbench for aes_mix_columns.
//   Verifies:
//     1. Live examples in action (NIST FIPS 197 Appendix B & Appendix C.3,
//        classic single-column vectors, and 4x4 state matrices).
//     2. Boundary patterns including GF(2^8) 8'h80 MSB reduction triggers.
//     3. Column isolation across all four 32-bit columns.
//     4. Walking-1 bit diffusion sweep across all 128 input bit positions.
//     5. Multi-column 256-vector diffusion sweep across all byte values.
// ============================================================================

module tb_aes_mix_columns;

    reg  [127:0] state_in;
    wire [127:0] state_out;

    reg  [127:0] vec_in;
    reg  [127:0] vec_exp;
    reg  [7:0]   b_val;
    integer      blk;
    integer      lane;
    integer      bit_pos;
    integer      col_idx;
    integer      tmp;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    aes_mix_columns dut (
        .state_in  (state_in),
        .state_out (state_out)
    );

    // Independent textbook GF(2^8) multiply-by-{02} reference helper
    function [7:0] ref_gf_mul2;
        input [7:0] a;
        begin
            ref_gf_mul2 = a[7] ? ({a[6:0], 1'b0} ^ 8'h1b) : {a[6:0], 1'b0};
        end
    endfunction

    // Independent textbook FIPS 197 matrix-multiplication reference oracle
    task compute_expected_mix_columns;
        input  [127:0] st;
        output [127:0] exp_st;
        integer        c;
        reg    [31:0]  col_in;
        reg    [31:0]  col_out;
        reg    [7:0]   b0;
        reg    [7:0]   b1;
        reg    [7:0]   b2;
        reg    [7:0]   b3;
        reg    [7:0]   m2_0;
        reg    [7:0]   m2_1;
        reg    [7:0]   m2_2;
        reg    [7:0]   m2_3;
        begin
            exp_st = 128'h0;
            for (c = 0; c < 4; c = c + 1) begin
                case (c)
                    0:       col_in = st[127:96];
                    1:       col_in = st[95:64];
                    2:       col_in = st[63:32];
                    default: col_in = st[31:0];
                endcase
                b0   = col_in[31:24];
                b1   = col_in[23:16];
                b2   = col_in[15:8];
                b3   = col_in[7:0];
                m2_0 = ref_gf_mul2(b0);
                m2_1 = ref_gf_mul2(b1);
                m2_2 = ref_gf_mul2(b2);
                m2_3 = ref_gf_mul2(b3);
                col_out = {
                    m2_0 ^ (m2_1 ^ b1) ^ b2 ^ b3,
                    b0   ^ m2_1 ^ (m2_2 ^ b2) ^ b3,
                    b0   ^ b1   ^ m2_2 ^ (m2_3 ^ b3),
                    (m2_0 ^ b0) ^ b1 ^ b2 ^ m2_3
                };
                exp_st = {exp_st[95:0], col_out};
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

        // 1. Official NIST FIPS 197 and textbook examples in action
        $display("=== AES MixColumns Examples in Action ===");
        // Appendix B, Round 1 MixColumns
        check_vector(
            128'hd4bf5d30_e0b452ae_b84111f1_1e2798e5,
            128'h046681e5_e0cb199a_48f8d37a_2806264c,
            1'b1
        );
        $display("  Input 4x4 State Matrix (FIPS 197 App. B):");
        print_state_matrix(state_in);
        $display("  Output 4x4 State Matrix (after MixColumns):");
        print_state_matrix(state_out);

        // Appendix C.3 (AES-256), Round 1 MixColumns
        check_vector(
            128'h6353e08c_0960e104_cd70b751_bacad0e7,
            128'h5f726415_57f5bc92_f7be3b29_1db9f91a,
            1'b1
        );

        // Classic single-column vectors + column identity check
        check_vector(
            128'hdb135345_f20a225c_01010101_c6c6c6c6,
            128'h8e4da1bc_9fdc589d_01010101_c6c6c6c6,
            1'b1
        );

        // 2. Boundary and GF(2^8) MSB reduction triggers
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
            128'ha5a5a5a5_a5a5a5a5_a5a5a5a5_a5a5a5a5,
            128'ha5a5a5a5_a5a5a5a5_a5a5a5a5_a5a5a5a5,
            1'b0
        );
        check_vector(
            128'h80000000_00800000_00008000_00000080,
            128'h1b80809b_9b1b8080_809b1b80_80809b1b,
            1'b0
        );

        // 3. Column isolation across all four 32-bit columns
        for (col_idx = 0; col_idx < 4; col_idx = col_idx + 1) begin
            vec_in  = ({96'h0, 32'hdb135345} << ((3 - col_idx) * 32));
            vec_exp = ({96'h0, 32'h8e4da1bc} << ((3 - col_idx) * 32));
            check_vector(vec_in, vec_exp, 1'b0);
        end

        // 4. Walking-1 bit diffusion sweep across all 128 input bits
        for (bit_pos = 0; bit_pos < 128; bit_pos = bit_pos + 1) begin
            vec_in = (128'h00000000_00000000_00000000_00000001 << bit_pos);
            compute_expected_mix_columns(vec_in, vec_exp);
            check_vector(vec_in, vec_exp, 1'b0);
        end

        // 5. Multi-column 256-vector byte diffusion sweep
        for (blk = 0; blk < 256; blk = blk + 1) begin
            for (lane = 0; lane < 16; lane = lane + 1) begin
                tmp    = blk + (lane * 17);
                b_val  = tmp[7:0];
                vec_in = {vec_in[119:0], b_val};
            end
            compute_expected_mix_columns(vec_in, vec_exp);
            check_vector(vec_in, vec_exp, 1'b0);
        end

        $display("----------------------------------------");
        $display("AES MixColumns Test Summary");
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
