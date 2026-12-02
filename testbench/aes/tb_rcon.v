// ============================================================================
// Testbench: tb_rcon
// Description:
//   Self-checking Verilog-2005 testbench for rcon.
//   Verifies:
//     1. Live examples in action (AES-256 Rcon[1] and Rcon[7], Rcon[9]
//        GF(2^8) reduction to 8'h1b, and out-of-range Rcon[0]).
//     2. Explicit NIST FIPS 197 Appendix A.3 AES-256 constants (1..7).
//     3. Exhaustive check of all 16 possible 4-bit inputs (0..15) against
//        an independent GF(2^8) xtime recurrence oracle.
// ============================================================================

module tb_rcon;

    reg  [3:0]  rcon_idx;
    wire [31:0] rcon_out;

    reg  [31:0] ref_rcon [0:15];
    reg  [7:0]  rc_cur;
    integer     idx;
    integer     total_count;
    integer     pass_count;
    integer     fail_count;

    rcon dut (
        .rcon_idx (rcon_idx),
        .rcon_out (rcon_out)
    );

    task check_vector;
        input [3:0]  test_idx;
        input [31:0] exp_out;
        input        verbose;
        begin
            rcon_idx = test_idx;
            #1;
            total_count = total_count + 1;
            if (rcon_out === exp_out) begin
                pass_count = pass_count + 1;
                if (verbose) begin
                    $display("EXAMPLE PASS (vec %0d): rcon_idx=%0d -> rcon_out=32'h%h (exp=32'h%h)",
                             total_count, test_idx, rcon_out, exp_out);
                end
            end else begin
                fail_count = fail_count + 1;
                $display("FAIL (vec %0d): rcon_idx=%0d expected=32'h%h got=32'h%h",
                         total_count, test_idx, exp_out, rcon_out);
            end
        end
    endtask

    initial begin
        rcon_idx    = 4'd0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        // Build independent GF(2^8) recurrence oracle for all 16 4-bit inputs
        ref_rcon[0] = 32'h00000000;
        rc_cur      = 8'h01;
        for (idx = 1; idx <= 10; idx = idx + 1) begin
            ref_rcon[idx[3:0]] = {rc_cur, 24'h000000};
            rc_cur = rc_cur[7] ? ({rc_cur[6:0], 1'b0} ^ 8'h1b) : {rc_cur[6:0], 1'b0};
        end
        for (idx = 11; idx < 16; idx = idx + 1) begin
            ref_rcon[idx[3:0]] = 32'h00000000;
        end

        // 1. Live examples and explicit NIST FIPS 197 AES-256 sequence (1..7)
        $display("=== AES Rcon Examples in Action ===");
        check_vector(4'd1, 32'h01000000, 1'b1);
        check_vector(4'd2, 32'h02000000, 1'b0);
        check_vector(4'd3, 32'h04000000, 1'b0);
        check_vector(4'd4, 32'h08000000, 1'b0);
        check_vector(4'd5, 32'h10000000, 1'b0);
        check_vector(4'd6, 32'h20000000, 1'b0);
        check_vector(4'd7, 32'h40000000, 1'b1);

        // 2. Exhaustive sweep across all 16 4-bit input values (0..15)
        for (idx = 0; idx < 16; idx = idx + 1) begin
            if ((idx == 0) || (idx == 9) || (idx == 10)) begin
                check_vector(idx[3:0], ref_rcon[idx[3:0]], 1'b1);
            end else begin
                check_vector(idx[3:0], ref_rcon[idx[3:0]], 1'b0);
            end
        end

        $display("----------------------------------------");
        $display("AES Rcon Test Summary");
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
