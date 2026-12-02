// ============================================================================
// Testbench: tb_gcm_counter
// Description:
//   Self-checking Verilog-2005 testbench for gcm_counter.
//   Verifies:
//     1. Live examples in action: NIST SP 800-38D Test Case 14 (96-bit IV
//        J0 generation and inc_32 counter sequence) and 32-bit rollover
//        boundary (0xffff_ffff -> 0x0000_0000 without carry into IV[95:0]).
//     2. NIST SP 800-38D Test Case 13 all-zero IV sequence.
//     3. Hold state stability when control signals are idle.
//     4. Control priority rules (rst > load_iv > load_j0 > inc).
//     5. Multi-IV & multi-step sweep across 8 diverse 96-bit IVs and 4
//        rollover boundary blocks against an independent inc_32 oracle.
// ============================================================================

module tb_gcm_counter;

    reg          clk;
    reg          rst;
    reg          load_iv;
    reg          load_j0;
    reg          inc;
    reg  [95:0]  iv_in;
    reg  [127:0] j0_in;
    wire [127:0] counter_out;

    reg  [127:0] exp_cb;
    reg  [95:0]  test_iv;
    reg  [31:0]  low_word;
    reg  [7:0]   b_val;
    integer      iv_idx;
    integer      step;
    integer      i;
    integer      tmp;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    gcm_counter dut (
        .clk         (clk),
        .rst         (rst),
        .load_iv     (load_iv),
        .load_j0     (load_j0),
        .inc         (inc),
        .iv_in       (iv_in),
        .j0_in       (j0_in),
        .counter_out (counter_out)
    );

    initial begin
        clk = 1'b0;
        forever #5 clk = ~clk;
    end

    task record_check;
        input         cond;
        input [127:0] expected_val;
        begin
            total_count = total_count + 1;
            if (cond) begin
                pass_count = pass_count + 1;
            end else begin
                fail_count = fail_count + 1;
                $display("FAIL (check %0d): expected=128'h%h got=128'h%h",
                         total_count, expected_val, counter_out);
            end
        end
    endtask

    // Independent behavioral inc_32 computation
    function [127:0] ref_inc32;
        input [127:0] cb;
        reg   [31:0]  next_lo;
        begin
            next_lo   = cb[31:0] + 32'd1;
            ref_inc32 = {cb[127:32], next_lo};
        end
    endfunction

    initial begin
        rst         = 1'b1;
        load_iv     = 1'b0;
        load_j0     = 1'b0;
        inc         = 1'b0;
        iv_in       = 96'h0;
        j0_in       = 128'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        // Hold synchronous reset and verify 0 output
        @(posedge clk);
        @(posedge clk);
        #1;
        record_check(counter_out === 128'h0, 128'h0);
        @(negedge clk);
        rst = 1'b0;

        // 1. Live Examples in Action
        $display("=== AES-GCM Counter Examples in Action ===");

        // Example A: NIST SP 800-38D Test Case 14 (IV = cafebabefacedbaddecaf888)
        @(negedge clk);
        iv_in   = 96'hcafebabe_facedbad_decaf888;
        load_iv = 1'b1;
        @(posedge clk);
        #1;
        exp_cb = 128'hcafebabe_facedbad_decaf888_00000001;
        record_check(counter_out === exp_cb, exp_cb);
        $display("  [TC14 J0 ] iv=96'h%h -> counter_out=128'h%h (exp=128'h%h)",
                 iv_in, counter_out, exp_cb);

        @(negedge clk);
        load_iv = 1'b0;
        inc     = 1'b1;
        for (step = 1; step <= 4; step = step + 1) begin
            @(posedge clk);
            #1;
            exp_cb = ref_inc32(exp_cb);
            record_check(counter_out === exp_cb, exp_cb);
            $display("  [TC14 CB%0d] inc_32 -> counter_out=128'h%h (exp=128'h%h)",
                     step, counter_out, exp_cb);
        end
        @(negedge clk);
        inc = 1'b0;

        // Example B: 32-bit rollover isolation (0xffff_fffe -> 0xffff_ffff -> 0x0000_0000 -> 0x0000_0001)
        @(negedge clk);
        j0_in   = 128'haabbccdd_eeff0011_22334455_fffffffe;
        load_j0 = 1'b1;
        @(posedge clk);
        #1;
        exp_cb = 128'haabbccdd_eeff0011_22334455_fffffffe;
        record_check(counter_out === exp_cb, exp_cb);
        $display("  [Rollover Init] counter_out=128'h%h", counter_out);

        @(negedge clk);
        load_j0 = 1'b0;
        inc     = 1'b1;
        for (step = 1; step <= 3; step = step + 1) begin
            @(posedge clk);
            #1;
            exp_cb = ref_inc32(exp_cb);
            record_check(counter_out === exp_cb, exp_cb);
            $display("  [Rollover +%0d ] counter_out=128'h%h (exp=128'h%h)",
                     step, counter_out, exp_cb);
        end
        @(negedge clk);
        inc = 1'b0;

        // 2. Hold state stability (5 idle cycles)
        for (step = 0; step < 5; step = step + 1) begin
            @(posedge clk);
            #1;
            record_check(counter_out === exp_cb, exp_cb);
        end

        // 3. NIST SP 800-38D Test Case 13 (all-zero 96-bit IV)
        @(negedge clk);
        iv_in   = 96'h0;
        load_iv = 1'b1;
        @(posedge clk);
        #1;
        exp_cb = 128'h00000000_00000000_00000000_00000001;
        record_check(counter_out === exp_cb, exp_cb);
        @(negedge clk);
        load_iv = 1'b0;
        inc     = 1'b1;
        for (step = 1; step <= 4; step = step + 1) begin
            @(posedge clk);
            #1;
            exp_cb = ref_inc32(exp_cb);
            record_check(counter_out === exp_cb, exp_cb);
        end
        @(negedge clk);
        inc = 1'b0;

        // 4. Priority checks: load_iv > load_j0 > inc, and rst > all
        @(negedge clk);
        iv_in   = 96'h11223344_55667788_99aabbcc;
        j0_in   = 128'hffffffff_ffffffff_ffffffff_ffffffff;
        load_iv = 1'b1;
        load_j0 = 1'b1;
        inc     = 1'b1;
        @(posedge clk);
        #1;
        exp_cb = 128'h11223344_55667788_99aabbcc_00000001;
        record_check(counter_out === exp_cb, exp_cb);

        // load_j0 > inc when load_iv=0
        @(negedge clk);
        load_iv = 1'b0;
        load_j0 = 1'b1;
        inc     = 1'b1;
        @(posedge clk);
        #1;
        exp_cb = 128'hffffffff_ffffffff_ffffffff_ffffffff;
        record_check(counter_out === exp_cb, exp_cb);

        // Synchronous rst overrides load_iv, load_j0, inc
        @(negedge clk);
        rst     = 1'b1;
        load_iv = 1'b1;
        load_j0 = 1'b1;
        inc     = 1'b1;
        @(posedge clk);
        #1;
        record_check(counter_out === 128'h0, 128'h0);
        @(negedge clk);
        rst     = 1'b0;
        load_iv = 1'b0;
        load_j0 = 1'b0;
        inc     = 1'b0;

        // 5. Multi-IV & rollover sweep (8 diverse IVs x 16 steps + 4 rollover cases)
        for (iv_idx = 0; iv_idx < 8; iv_idx = iv_idx + 1) begin
            test_iv = 96'h0;
            for (i = 0; i < 12; i = i + 1) begin
                tmp     = (iv_idx * 31) + (i * 19) + 3;
                b_val   = tmp[7:0];
                test_iv = {test_iv[87:0], b_val};
            end

            @(negedge clk);
            iv_in   = test_iv;
            load_iv = 1'b1;
            @(posedge clk);
            #1;
            exp_cb = {test_iv, 32'h0000_0001};
            record_check(counter_out === exp_cb, exp_cb);

            @(negedge clk);
            load_iv = 1'b0;
            inc     = 1'b1;
            for (step = 0; step < 16; step = step + 1) begin
                @(posedge clk);
                #1;
                exp_cb = ref_inc32(exp_cb);
                record_check(counter_out === exp_cb, exp_cb);
            end
            @(negedge clk);
            inc = 1'b0;
        end

        for (iv_idx = 0; iv_idx < 4; iv_idx = iv_idx + 1) begin
            low_word = 32'hffff_fffe - iv_idx[31:0];
            @(negedge clk);
            j0_in   = {96'hdeadbeef_cafebabe_01234567, low_word};
            load_j0 = 1'b1;
            @(posedge clk);
            #1;
            exp_cb = {96'hdeadbeef_cafebabe_01234567, low_word};
            record_check(counter_out === exp_cb, exp_cb);

            @(negedge clk);
            load_j0 = 1'b0;
            inc     = 1'b1;
            for (step = 0; step < 6; step = step + 1) begin
                @(posedge clk);
                #1;
                exp_cb = ref_inc32(exp_cb);
                record_check(counter_out === exp_cb, exp_cb);
            end
            @(negedge clk);
            inc = 1'b0;
        end

        $display("----------------------------------------");
        $display("GCM Counter Test Summary");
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
