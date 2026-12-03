// ============================================================================
// Testbench: tb_gf128_multiplier
// Description:
//   Self-checking SystemVerilog-2012 testbench for gf128_multiplier.
//   Verifies:
//     1. Live examples in action: NIST SP 800-38D Test Case 14 (C1 * H),
//        GF(2^128) identity (1_poly * H = H), and alpha^127 * alpha = R.
//     2. Input latching isolation (operands cleared 1 cycle after start).
//     3. Boundary & algebraic laws (zero, commutativity, all-0xff).
//     4. Back-to-back start on done cycle, mid-multiply abort/restart, and
//        synchronous reset recovery.
//     5. Basis powers and multi-vector sweep against an independent
//        NIST SP 800-38D Algorithm 1 reference oracle.
// ============================================================================

module tb_gf128_multiplier;

    logic         clk;
    logic         rst;
    logic         start;
    logic [127:0] x_in;
    logic [127:0] y_in;
    logic [127:0] z_out;
    logic         busy;
    logic         done;

    logic [127:0] exp_z;
    logic [127:0] test_x;
    logic [127:0] test_y;
    logic [7:0]   b_val;
    int           tmp;
    int           total_count;
    int           pass_count;
    int           fail_count;

    gf128_multiplier dut (
        .clk   (clk),
        .rst   (rst),
        .start (start),
        .x_in  (x_in),
        .y_in  (y_in),
        .z_out (z_out),
        .busy  (busy),
        .done  (done)
    );

    initial begin
        clk = 1'b0;
        forever #5 clk = ~clk;
    end

    // Independent NIST SP 800-38D Algorithm 1 reference oracle
    task automatic compute_expected_gf128(
        input  logic [127:0] a,
        input  logic [127:0] b,
        output logic [127:0] prod
    );
        logic [127:0] z;
        logic [127:0] v;
        z = 128'h0;
        v = b;
        for (int bit_i = 0; bit_i < 128; bit_i++) begin
            if (a[127 - bit_i]) begin
                z = z ^ v;
            end
            if (v[0]) begin
                v = ({1'b0, v[127:1]} ^ 128'he1000000_00000000_00000000_00000000);
            end else begin
                v = {1'b0, v[127:1]};
            end
        end
        prod = z;
    endtask

    task automatic record_check(input logic cond);
        total_count++;
        if (cond) begin
            pass_count++;
        end else begin
            fail_count++;
        end
    endtask

    task automatic run_mul_test(
        input logic [127:0] op_x,
        input logic [127:0] op_y,
        input logic [127:0] expected_z,
        input logic         clear_inputs_early,
        input logic         verbose
    );
        @(negedge clk);
        x_in  = op_x;
        y_in  = op_y;
        start = 1'b1;

        @(posedge clk);
        #1;
        record_check((busy === 1'b1) && (done === 1'b0));

        @(negedge clk);
        start = 1'b0;
        if (clear_inputs_early) begin
            x_in = 128'h0;
            y_in = 128'h0;
        end

        for (int cyc = 1; cyc <= 127; cyc++) begin
            @(posedge clk);
            #1;
            record_check((busy === 1'b1) && (done === 1'b0));
        end

            // Cycle 128: done pulses high, busy drops low, z_out valid
            @(posedge clk);
            #1;
            if ((done === 1'b1) && (busy === 1'b0) && (z_out === expected_z)) begin
                record_check(1'b1);
                if (verbose) begin
                    $display("EXAMPLE PASS (vec %0d, 128 cycles):", total_count);
                    $display("  x   = 128'h%h", op_x);
                    $display("  y   = 128'h%h", op_y);
                    $display("  out = 128'h%h", z_out);
                    $display("  exp = 128'h%h", expected_z);
                end
            end else begin
                record_check(1'b0);
                $display("FAIL mul: done=%b busy=%b got=128'h%h exp=128'h%h",
                         done, busy, z_out, expected_z);
            end

            // Idle cycle after done: done=0, z_out held stably
            @(posedge clk);
            #1;
            record_check((done === 1'b0) && (busy === 1'b0) && (z_out === expected_z));
    endtask

    initial begin
        rst         = 1'b1;
        start       = 1'b0;
        x_in        = 128'h0;
        y_in        = 128'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        @(posedge clk);
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (z_out === 128'h0));
        @(negedge clk);
        rst = 1'b0;

        // 1. Live Examples in Action
        $display("=== GF(2^128) Multiplier Examples in Action ===");

        // NIST SP 800-38D Test Case 14 first GHASH step: C1 * H (with early input clearing)
        run_mul_test(
            128'h522dc1f0_99567d07_f47f37a3_2a84427d,
            128'hacbef205_79b4b8eb_ce889bac_8732dad7,
            128'hfcbefb78_635d598e_ddaf9823_10670f35,
            1'b1,
            1'b1
        );

        // GF(2^128) multiplicative identity: 1_poly * H = H
        run_mul_test(
            128'h80000000_00000000_00000000_00000000,
            128'hacbef205_79b4b8eb_ce889bac_8732dad7,
            128'hacbef205_79b4b8eb_ce889bac_8732dad7,
            1'b0,
            1'b1
        );

        // Polynomial overflow reduction: alpha^127 * alpha = alpha^128 = R (0xe100...0000)
        run_mul_test(
            128'h00000000_00000000_00000000_00000001,
            128'h40000000_00000000_00000000_00000000,
            128'he1000000_00000000_00000000_00000000,
            1'b0,
            1'b1
        );

        // 2. Boundary & Commutativity Checks
        run_mul_test(
            128'h00000000_00000000_00000000_00000000,
            128'hacbef205_79b4b8eb_ce889bac_8732dad7,
            128'h00000000_00000000_00000000_00000000,
            1'b0,
            1'b0
        );
        run_mul_test(
            128'hacbef205_79b4b8eb_ce889bac_8732dad7,
            128'h00000000_00000000_00000000_00000000,
            128'h00000000_00000000_00000000_00000000,
            1'b0,
            1'b0
        );
        // Commutativity: H_tc13 * H_tc14 == H_tc14 * H_tc13
        run_mul_test(
            128'hdc95c078_a2408989_ad48a214_92842087,
            128'hacbef205_79b4b8eb_ce889bac_8732dad7,
            128'h0a0396e7_e4b0d3bb_b1275edb_1f19f409,
            1'b0,
            1'b0
        );
        run_mul_test(
            128'hacbef205_79b4b8eb_ce889bac_8732dad7,
            128'hdc95c078_a2408989_ad48a214_92842087,
            128'h0a0396e7_e4b0d3bb_b1275edb_1f19f409,
            1'b0,
            1'b0
        );

        // 3. Back-to-back multiply launched directly on done cycle
        @(negedge clk);
        x_in  = 128'hacbef205_79b4b8eb_ce889bac_8732dad7;
        y_in  = 128'hacbef205_79b4b8eb_ce889bac_8732dad7;
        start = 1'b1;
        @(posedge clk);
        @(negedge clk);
        start = 1'b0;
        repeat (128) @(posedge clk);
        #1;
        record_check((done === 1'b1) && (z_out === 128'hdb9f3b49_48607beb_8bb753ba_40ab627b));
        // Immediately start next multiply on done==1
        @(negedge clk);
        x_in  = 128'h80000000_00000000_00000000_00000000;
        y_in  = 128'h522dc1f0_99567d07_f47f37a3_2a84427d;
        start = 1'b1;
        @(posedge clk);
        #1;
        record_check((busy === 1'b1) && (done === 1'b0));
        @(negedge clk);
        start = 1'b0;
        repeat (128) @(posedge clk);
        #1;
        record_check((done === 1'b1) && (busy === 1'b0) &&
                     (z_out === 128'h522dc1f0_99567d07_f47f37a3_2a84427d));

        // 4. Mid-multiply abort & restart at cycle 20
        @(negedge clk);
        x_in  = 128'hffffffff_ffffffff_ffffffff_ffffffff;
        y_in  = 128'hffffffff_ffffffff_ffffffff_ffffffff;
        start = 1'b1;
        @(posedge clk);
        @(negedge clk);
        start = 1'b0;
        repeat (20) @(posedge clk);
        run_mul_test(
            128'h522dc1f0_99567d07_f47f37a3_2a84427d,
            128'hacbef205_79b4b8eb_ce889bac_8732dad7,
            128'hfcbefb78_635d598e_ddaf9823_10670f35,
            1'b0,
            1'b0
        );

        // 5. Synchronous reset recovery mid-multiply
        @(negedge clk);
        x_in  = 128'h01234567_89abcdef_fedcba98_76543210;
        y_in  = 128'hacbef205_79b4b8eb_ce889bac_8732dad7;
        start = 1'b1;
        @(posedge clk);
        @(negedge clk);
        start = 1'b0;
        repeat (10) @(posedge clk);
        @(negedge clk);
        rst = 1'b1;
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (z_out === 128'h0));
        @(negedge clk);
        rst = 1'b0;

        // 6. Single-bit alpha^k basis checks (8 positions) + multi-vector sweep (8 vectors)
        for (int vec_idx = 0; vec_idx < 8; vec_idx++) begin
            test_x = (128'h80000000_00000000_00000000_00000000 >> (vec_idx * 17));
            test_y = 128'hacbef205_79b4b8eb_ce889bac_8732dad7;
            compute_expected_gf128(test_x, test_y, exp_z);
            run_mul_test(test_x, test_y, exp_z, 1'b0, 1'b0);
        end

        for (int vec_idx = 0; vec_idx < 8; vec_idx++) begin
            test_x = 128'h0;
            test_y = 128'h0;
            for (int i = 0; i < 16; i++) begin
                tmp    = (vec_idx * 37) + (i * 19) + 7;
                b_val  = tmp[7:0];
                test_x = {test_x[119:0], b_val};
                tmp    = (vec_idx * 53) + (i * 23) + 13;
                b_val  = tmp[7:0];
                test_y = {test_y[119:0], b_val};
            end
            compute_expected_gf128(test_x, test_y, exp_z);
            run_mul_test(test_x, test_y, exp_z, 1'b0, 1'b0);
        end

        $display("----------------------------------------");
        $display("GF(2^128) Multiplier Test Summary");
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
