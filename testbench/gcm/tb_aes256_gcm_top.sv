// ============================================================================
// Testbench: tb_aes256_gcm_top
// Description:
//   Self-checking end-to-end SystemVerilog-2012 integration testbench for
//   aes256_gcm_top (aes256_core + gcm_counter + ghash_controller +
//   ghash_core + gf128_multiplier + gcm_controller).
//
//   Coverage:
//     1. NIST SP 800-38D Test Case 16 (20B AAD + 60B PT, partial-block
//        trailing garbage masking on 4B AAD and 12B PT/CT).
//     2. NIST SP 800-38D Test Case 15 (0B AAD + 64B PT, back-to-back on done).
//     3. NIST SP 800-38D Test Case 14 (0B AAD + 16B zero PT, K=0, IV=0).
//     4. NIST SP 800-38D Test Case 13 (0B AAD + 0B PT empty message).
//     5. GMAC mode (20B AAD + 0B PT).
//     6. Non-aligned mixed partial AAD (7B) + partial PT (5B) with garbage
//        trailing bytes and distinct 256-bit key / 96-bit IV.
//     7. Zero-byte block_bytes=0 ignore check.
//     8. Mid-operation synchronous rst abort & full recovery check (TC14).
//     9. Custom CLI Input Mode via plusargs (+KEY/+IV/+AAD/+PT, +CUSTOM, +HELP).
// ============================================================================

module tb_aes256_gcm_top;

    logic         clk;
    logic         rst;
    logic         start;
    logic [255:0] key_in;
    logic [95:0]  iv_in;
    logic         aad_valid;
    logic         pt_valid;
    logic         finish;
    logic [127:0] block_in;
    logic [4:0]   block_bytes;

    logic         in_ready;
    logic [127:0] ct_out;
    logic         ct_valid;
    logic [4:0]   ct_bytes;
    logic [127:0] auth_tag;
    logic         busy;
    logic         done;

    logic [127:0] got_ct [0:31];
    logic [4:0]   got_cb [0:31];
    logic [127:0] exp_ct [0:3];
    int           total_count;
    int           pass_count;
    int           fail_count;

    aes256_gcm_top dut (
        .clk         (clk),
        .rst         (rst),
        .start       (start),
        .key_in      (key_in),
        .iv_in       (iv_in),
        .aad_valid   (aad_valid),
        .pt_valid    (pt_valid),
        .finish      (finish),
        .block_in    (block_in),
        .block_bytes (block_bytes),
        .in_ready    (in_ready),
        .ct_out      (ct_out),
        .ct_valid    (ct_valid),
        .ct_bytes    (ct_bytes),
        .auth_tag    (auth_tag),
        .busy        (busy),
        .done        (done)
    );

    initial clk = 1'b0;
    always #5 clk = ~clk;

    function automatic int hex_char_val(input byte c);
        if (c >= "0" && c <= "9") return c - "0";
        if (c >= "a" && c <= "f") return c - "a" + 10;
        if (c >= "A" && c <= "F") return c - "A" + 10;
        return -1;
    endfunction

    task automatic parse_hex_stream(
        input  string      hex_in,
        output logic [7:0] out_arr [0:511],
        output int         nbytes
    );
        int slen, val, nib_cnt;
        logic [3:0] nibs [0:1023];
        byte c;
        string clean;
        for (int k = 0; k < 512; k++) out_arr[k] = 8'h00;
        clean = hex_in;
        if (clean == "" || clean == "none" || clean == "empty") begin
            nbytes = 0;
            return;
        end
        if (clean.len() >= 2 && clean.getc(0) == "0" &&
            (clean.getc(1) == "x" || clean.getc(1) == "X")) begin
            clean = clean.substr(2, clean.len() - 1);
        end
        slen    = clean.len();
        nib_cnt = 0;
        for (int i = 0; i < slen; i++) begin
            c = clean.getc(i);
            if (c == "_") continue;
            val = hex_char_val(c);
            if (val < 0) begin
                nbytes = -3;
                return;
            end
            if (nib_cnt >= 1024) begin
                nbytes = -2;
                return;
            end
            nibs[nib_cnt] = val[3:0];
            nib_cnt++;
        end
        if ((nib_cnt % 2) != 0) begin
            nbytes = -1;
            return;
        end
        nbytes = nib_cnt / 2;
        for (int b = 0; b < nbytes; b++) begin
            out_arr[b] = {nibs[b * 2], nibs[b * 2 + 1]};
        end
    endtask

    task automatic parse_fixed_hex256(
        input  string        hex_in,
        input  int           max_nibbles,
        output logic [255:0] out_val,
        output int           status
    );
        int slen, val, nib_cnt;
        byte c;
        string clean;
        out_val = 256'h0;
        status  = 0;
        clean   = hex_in;
        if (clean.len() >= 2 && clean.getc(0) == "0" &&
            (clean.getc(1) == "x" || clean.getc(1) == "X")) begin
            clean = clean.substr(2, clean.len() - 1);
        end
        slen    = clean.len();
        nib_cnt = 0;
        for (int i = 0; i < slen; i++) begin
            c = clean.getc(i);
            if (c == "_") continue;
            val = hex_char_val(c);
            if (val < 0) begin
                status = -3;
                return;
            end
            nib_cnt++;
            if (nib_cnt > max_nibbles) begin
                status = -2;
                return;
            end
            out_val = {out_val[251:0], val[3:0]};
        end
    endtask

    function automatic logic [127:0] pack_block_bytes(
        input logic [7:0] arr [0:511],
        input int         offset,
        input int         nbytes
    );
        logic [127:0] blk;
        blk = 128'h0;
        for (int b = 0; b < 16; b++) begin
            if (b < nbytes) blk[127 - (8 * b) -: 8] = arr[offset + b];
        end
        return blk;
    endfunction

    task automatic record_check(input logic cond);
        total_count++;
        if (cond) begin
            pass_count++;
        end else begin
            fail_count++;
        end
    endtask

    task automatic start_session(
        input logic [255:0] k_val,
        input logic [95:0]  iv_val,
        input logic         verbose
    );
        logic unexpected_ct;
        if (verbose) begin
            $display("  Key        = 256'h%h", k_val);
            $display("  IV         = 96'h%h", iv_val);
        end
        unexpected_ct = 1'b0;
        @(negedge clk);
        key_in = k_val;
        iv_in  = iv_val;
        start  = 1'b1;
        @(posedge clk);
        #1;
        record_check((busy === 1'b1) && (in_ready === 1'b0) && (done === 1'b0));
        @(negedge clk);
        start  = 1'b0;
        key_in = 256'h0;
        iv_in  = 96'h0;
        for (int cyc = 0; cyc < 100; cyc++) begin
            @(posedge clk);
            #1;
            if (ct_valid !== 1'b0) unexpected_ct = 1'b1;
            if (in_ready === 1'b1) break;
        end
        record_check((in_ready === 1'b1) && !unexpected_ct);
    endtask

    task automatic send_aad(
        input logic [127:0] blk,
        input logic [4:0]   nbytes,
        input int           slot,
        input logic         verbose
    );
        logic unexpected_ct;
        if (verbose) begin
            $display("  AAD[%0d] (%0dB)     = 128'h%h", slot, nbytes, blk);
        end
        unexpected_ct = 1'b0;
        @(negedge clk);
        block_in    = blk;
        block_bytes = nbytes;
        aad_valid   = 1'b1;
        @(posedge clk);
        #1;
        record_check((in_ready === 1'b0) && (ct_valid === 1'b0));
        @(negedge clk);
        aad_valid   = 1'b0;
        block_in    = 128'h0;
        block_bytes = 5'd0;
        for (int cyc = 0; cyc < 200; cyc++) begin
            @(posedge clk);
            #1;
            if (ct_valid !== 1'b0) unexpected_ct = 1'b1;
            if (in_ready === 1'b1) break;
        end
        record_check((in_ready === 1'b1) && !unexpected_ct);
    endtask

    task automatic send_pt(
        input logic [127:0] blk,
        input logic [4:0]   nbytes,
        input int           slot,
        input logic         verbose
    );
        int ct_pulses;
        ct_pulses = 0;
        @(negedge clk);
        block_in    = blk;
        block_bytes = nbytes;
        pt_valid    = 1'b1;
        @(posedge clk);
        #1;
        record_check((in_ready === 1'b0) && (ct_valid === 1'b0));
        @(negedge clk);
        pt_valid    = 1'b0;
        block_in    = 128'h0;
        block_bytes = 5'd0;
        for (int cyc = 0; cyc < 220; cyc++) begin
            @(posedge clk);
            #1;
            if (ct_valid === 1'b1) begin
                got_ct[slot] = ct_out;
                got_cb[slot] = ct_bytes;
                ct_pulses++;
            end
            if (in_ready === 1'b1) break;
        end
        record_check((ct_pulses == 1) && (in_ready === 1'b1));
        if (verbose) begin
            $display("  Plaintext[%0d]  (%0dB) = 128'h%h", slot, nbytes, blk);
            $display("  Ciphertext[%0d] (%0dB) = 128'h%h", slot, got_cb[slot], got_ct[slot]);
        end
    endtask

    task automatic finish_session(
        input logic [127:0] exp_tag,
        input logic         check_pulse_drop,
        input logic         verbose
    );
        @(negedge clk);
        finish = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b0);
        @(negedge clk);
        finish = 1'b0;
        for (int cyc = 0; cyc < 200; cyc++) begin
            @(posedge clk);
            #1;
            if (done === 1'b1) break;
        end
        if ((done === 1'b1) && (busy === 1'b0) && (auth_tag === exp_tag)) begin
            record_check(1'b1);
            if (verbose) begin
                $display("  [TOP PASS] auth_tag=128'h%h (exp=128'h%h)", auth_tag, exp_tag);
            end
        end else begin
            record_check(1'b0);
            $display("FAIL top finish: done=%b busy=%b tag=128'h%h exp=128'h%h",
                     done, busy, auth_tag, exp_tag);
        end
        if (check_pulse_drop) begin
            @(posedge clk);
            #1;
            record_check((done === 1'b0) && (busy === 1'b0) && (auth_tag === exp_tag));
        end
    endtask

    task automatic run_custom_encryption(
        input logic [255:0] k_val,
        input logic [95:0]  iv_val,
        input logic [7:0]   aad_arr [0:511],
        input int           aad_len,
        input logic [7:0]   pt_arr [0:511],
        input int           pt_len
    );
        int aad_blks, pt_blks, offset, chunk;
        logic [127:0] cur_blk;
        aad_blks = (aad_len + 15) / 16;
        pt_blks  = (pt_len + 15) / 16;

        $display("=== AES-256-GCM Custom Encryption Mode ===");
        $display("  AAD Bytes  = %0d (%0d block(s))", aad_len, aad_blks);
        $display("  PT  Bytes  = %0d (%0d block(s))", pt_len, pt_blks);

        start_session(k_val, iv_val, 1'b1);
        for (int b = 0; b < aad_blks; b++) begin
            offset  = b * 16;
            chunk   = ((aad_len - offset) >= 16) ? 16 : (aad_len - offset);
            cur_blk = pack_block_bytes(aad_arr, offset, chunk);
            send_aad(cur_blk, chunk[4:0], b, 1'b1);
        end
        for (int b = 0; b < pt_blks; b++) begin
            offset  = b * 16;
            chunk   = ((pt_len - offset) >= 16) ? 16 : (pt_len - offset);
            cur_blk = pack_block_bytes(pt_arr, offset, chunk);
            send_pt(cur_blk, chunk[4:0], b, 1'b1);
        end

        @(negedge clk);
        finish = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b0);
        @(negedge clk);
        finish = 1'b0;
        for (int cyc = 0; cyc < 200; cyc++) begin
            @(posedge clk);
            #1;
            if (done === 1'b1) break;
        end
        record_check((done === 1'b1) && (busy === 1'b0));

        $write("  CT_HEX     = ");
        if (pt_len == 0) begin
            $write("none");
        end else begin
            for (int b = 0; b < pt_blks; b++) begin
                for (int i = 0; i < got_cb[b]; i++) begin
                    $write("%02x", got_ct[b][127 - (8 * i) -: 8]);
                end
            end
        end
        $write("\n");
        $display("  AUTH_TAG   = %032h", auth_tag);
        $display("----------------------------------------");
        if (fail_count == 0) $display("RESULT: PASS");
        else                 $display("RESULT: FAIL");
        $display("----------------------------------------");
    endtask

    initial begin
        string        key_s, iv_s, aad_s, pt_s;
        logic         has_key, has_iv, has_aad, has_pt, custom_mode;
        logic [255:0] custom_tmp;
        logic [255:0] custom_key;
        logic [95:0]  custom_iv;
        logic [7:0]   custom_aad [0:511];
        logic [7:0]   custom_pt  [0:511];
        int           aad_n, pt_n, st;

        if ($test$plusargs("HELP")) begin
            $display("Usage: vvp <sim.vvp> [+KEY=<hex>] [+IV=<hex>] [+AAD=<hex|none>] [+PT=<hex|none>]");
            $display("  KEY : up to 64 hex chars (256-bit, default 0)");
            $display("  IV  : up to 24 hex chars (96-bit, default 0)");
            $display("  AAD : even hex byte string up to 512 bytes (default none)");
            $display("  PT  : even hex byte string up to 512 bytes (default none)");
            $display("  Omit all custom flags to run the 84-check built-in NIST self-test.");
            $finish;
        end

        rst         = 1'b1;
        start       = 1'b0;
        key_in      = 256'h0;
        iv_in       = 96'h0;
        aad_valid   = 1'b0;
        pt_valid    = 1'b0;
        finish      = 1'b0;
        block_in    = 128'h0;
        block_bytes = 5'd0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        @(posedge clk);
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (in_ready === 1'b0) && (ct_valid === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        has_key     = $value$plusargs("KEY=%s", key_s);
        has_iv      = $value$plusargs("IV=%s",  iv_s);
        has_aad     = $value$plusargs("AAD=%s", aad_s);
        has_pt      = $value$plusargs("PT=%s",  pt_s);
        custom_mode = $test$plusargs("CUSTOM") || has_key || has_iv || has_aad || has_pt;

        if (custom_mode) begin
            custom_key = 256'h0;
            custom_iv  = 96'h0;
            for (int k = 0; k < 512; k++) begin
                custom_aad[k] = 8'h00;
                custom_pt[k]  = 8'h00;
            end
            aad_n = 0;
            pt_n  = 0;

            if (has_key) begin
                parse_fixed_hex256(key_s, 64, custom_tmp, st);
                if (st != 0) begin
                    $display("ERROR: invalid +KEY (expect <= 64 hex chars): %s", key_s);
                    $finish;
                end
                custom_key = custom_tmp;
            end
            if (has_iv) begin
                parse_fixed_hex256(iv_s, 24, custom_tmp, st);
                if (st != 0) begin
                    $display("ERROR: invalid +IV (expect <= 24 hex chars): %s", iv_s);
                    $finish;
                end
                custom_iv = custom_tmp[95:0];
            end
            if (has_aad) begin
                parse_hex_stream(aad_s, custom_aad, aad_n);
                if (aad_n < 0) begin
                    $display("ERROR: invalid +AAD hex byte string (err=%0d): %s", aad_n, aad_s);
                    $finish;
                end
            end
            if (has_pt) begin
                parse_hex_stream(pt_s, custom_pt, pt_n);
                if (pt_n < 0) begin
                    $display("ERROR: invalid +PT hex byte string (err=%0d): %s", pt_n, pt_s);
                    $finish;
                end
            end
            run_custom_encryption(custom_key, custom_iv, custom_aad, aad_n, custom_pt, pt_n);
            $finish;
        end

        $display("=== AES-256-GCM Top-Level Examples in Action ===");

        // 1. NIST SP 800-38D Test Case 16 (20B AAD + 60B PT)
        $display("[NIST SP 800-38D TC16: 20B AAD + 60B PT]");
        exp_ct[0] = 128'h522dc1f0_99567d07_f47f37a3_2a84427d;
        exp_ct[1] = 128'h643a8cdc_bfe5c0c9_7598a2bd_2555d1aa;
        exp_ct[2] = 128'h8cb08e48_590dbb3d_a7b08b10_56828838;
        exp_ct[3] = 128'hc5f61e63_93ba7a0a_bcc9f662_00000000;

        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b1
        );
        send_aad(128'hfeedface_deadbeef_feedface_deadbeef, 5'd16, 2'd0, 1'b1);
        send_aad(128'habaddad2_ffffffff_ffffffff_ffffffff, 5'd4,  2'd1, 1'b1);
        send_pt(128'hd9313225_f88406e5_a55909c5_aff5269a, 5'd16, 2'd0, 1'b1);
        send_pt(128'h86a7a953_1534f7da_2e4c303d_8a318a72, 5'd16, 2'd1, 1'b1);
        send_pt(128'h1c3c0c95_95680953_2fcf0e24_49a6b525, 5'd16, 2'd2, 1'b1);
        send_pt(128'hb16aedf5_aa0de657_ba637b39_deadbeef, 5'd12, 2'd3, 1'b1);

        record_check((got_ct[0] === exp_ct[0]) && (got_cb[0] === 5'd16));
        record_check((got_ct[1] === exp_ct[1]) && (got_cb[1] === 5'd16));
        record_check((got_ct[2] === exp_ct[2]) && (got_cb[2] === 5'd16));
        record_check((got_ct[3] === exp_ct[3]) && (got_cb[3] === 5'd12));
        $display("  CT0 = 128'h%h", got_ct[0]);
        $display("  CT3 = 128'h%h (12 valid bytes, trailing 4B masked)", got_ct[3]);
        // Omit check_pulse_drop here so TC15 launches immediately on the done==1 cycle
        finish_session(128'h76fc6ece_0f4e1768_cddf8853_bb2d551b, 1'b0, 1'b1);

        // 2. NIST SP 800-38D Test Case 15 (0B AAD + 64B PT, launched back-to-back on done)
        $display("[NIST SP 800-38D TC15: 0B AAD + 64B PT (back-to-back)]");
        exp_ct[3] = 128'hc5f61e63_93ba7a0a_bcc9f662_898015ad;
        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b1
        );
        send_pt(128'hd9313225_f88406e5_a55909c5_aff5269a, 5'd16, 2'd0, 1'b1);
        send_pt(128'h86a7a953_1534f7da_2e4c303d_8a318a72, 5'd16, 2'd1, 1'b1);
        send_pt(128'h1c3c0c95_95680953_2fcf0e24_49a6b525, 5'd16, 2'd2, 1'b1);
        send_pt(128'hb16aedf5_aa0de657_ba637b39_1aafd255, 5'd16, 2'd3, 1'b1);

        record_check(got_ct[0] === exp_ct[0]);
        record_check(got_ct[1] === exp_ct[1]);
        record_check(got_ct[2] === exp_ct[2]);
        record_check(got_ct[3] === exp_ct[3]);
        finish_session(128'hb094dac5_d93471bd_ec1a5022_70e3cc6c, 1'b1, 1'b1);

        // 3. NIST SP 800-38D Test Case 14 (0B AAD + 16B zero PT, K=0, IV=0)
        $display("[NIST SP 800-38D TC14: 0B AAD + 16B zero PT (K=0, IV=0)]");
        start_session(256'h0, 96'h0, 1'b1);
        send_pt(128'h0, 5'd16, 2'd0, 1'b1);
        record_check((got_ct[0] === 128'hcea7403d_4d606b6e_074ec5d3_baf39d18) &&
                     (got_cb[0] === 5'd16));
        $display("  CT0 = 128'h%h", got_ct[0]);
        finish_session(128'hd0d1c8a7_99996bf0_265b98b5_d48ab919, 1'b1, 1'b1);

        // 4. NIST SP 800-38D Test Case 13 (0B AAD + 0B PT, K=0, IV=0)
        $display("[NIST SP 800-38D TC13: Empty AAD & PT (K=0, IV=0)]");
        start_session(256'h0, 96'h0, 1'b1);
        finish_session(128'h530f8afb_c74536b9_a963b4f1_c4cb738b, 1'b1, 1'b1);

        // 5. GMAC Mode (20B AAD + 0B PT)
        $display("[GMAC Mode: 20B AAD + 0B PT]");
        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b1
        );
        send_aad(128'hfeedface_deadbeef_feedface_deadbeef, 5'd16, 2'd0, 1'b1);
        send_aad(128'habaddad2_ffffffff_ffffffff_ffffffff, 5'd4,  2'd1, 1'b1);
        finish_session(128'h9f6be076_03c0b0bd_12728540_63e9c9ba, 1'b1, 1'b1);

        // 6. Non-aligned Mixed Partial AAD (7B) + Partial PT (5B) with trailing garbage
        $display("[Mixed Partial: 7B AAD + 5B PT]");
        start_session(
            256'h00010203_04050607_08090a0b_0c0d0e0f_10111213_14151617_18191a1b_1c1d1e1f,
            96'ha1b2c3d4_e5f60708_090a0b0c,
            1'b1
        );
        send_aad(128'h11223344_556677de_adbeef01_23456789, 5'd7, 2'd0, 1'b1);
        send_pt(128'haabbccdd_eecafeba_be123456_7890abcd, 5'd5, 2'd0, 1'b1);
        record_check((got_ct[0] === 128'h3a730901_03000000_00000000_00000000) &&
                     (got_cb[0] === 5'd5));
        $display("  CT0 = 128'h%h (5 valid bytes, trailing 11B masked)", got_ct[0]);
        finish_session(128'h28a19ce8_44fb05ec_20fdb788_288526f4, 1'b1, 1'b1);

        // 7. Zero-byte block_bytes=0 ignore check + mid-operation synchronous rst recovery
        start_session(256'h0, 96'h0, 1'b0);
        @(negedge clk);
        block_in    = 128'hffffffff_ffffffff_ffffffff_ffffffff;
        block_bytes = 5'd0;
        aad_valid   = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b1);
        @(negedge clk);
        aad_valid = 1'b0;
        pt_valid  = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b1);
        @(negedge clk);
        pt_valid = 1'b0;

        // Trigger active encryption, abort mid-flight with rst, then verify clean TC14 pass
        block_in    = 128'h01234567_89abcdef_01234567_89abcdef;
        block_bytes = 5'd16;
        pt_valid    = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b0);
        @(negedge clk);
        pt_valid = 1'b0;
        @(posedge clk);
        @(posedge clk);
        @(negedge clk);
        rst = 1'b1;
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (in_ready === 1'b0) && (ct_valid === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        // Re-run TC14 immediately after reset abort to confirm clean internal state
        start_session(256'h0, 96'h0, 1'b0);
        send_pt(128'h0, 5'd16, 2'd0, 1'b0);
        record_check(got_ct[0] === 128'hcea7403d_4d606b6e_074ec5d3_baf39d18);
        finish_session(128'hd0d1c8a7_99996bf0_265b98b5_d48ab919, 1'b1, 1'b0);

        $display("----------------------------------------");
        $display("AES-256-GCM Top Test Summary");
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
