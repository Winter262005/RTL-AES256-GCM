// ============================================================================
// Module: gcm_tag_verify
// Description:
//   Combinational NIST SP 800-38D (Section 7.2, Algorithm 5) authentication tag
//   computation and constant-time comparison unit for AES-256-GCM decryption.
//
//   Computes:
//     computed_tag = ghash_s ^ ek_j0
//     tag_valid    = ~(|(computed_tag ^ expected_tag))
//
//   Because comparison evaluates all 128 XOR bits through a uniform reduction
//   gate without short-circuit branching, verification latency is strictly
//   constant with respect to bit mismatch position.
// ============================================================================

`ifndef GCM_TAG_VERIFY_SV
`define GCM_TAG_VERIFY_SV

module gcm_tag_verify (
    input  logic [127:0] ghash_s,
    input  logic [127:0] ek_j0,
    input  logic [127:0] expected_tag,
    output logic [127:0] computed_tag,
    output logic         tag_valid
);

    logic [127:0] tag_diff;

    assign computed_tag = ghash_s ^ ek_j0;
    assign tag_diff     = computed_tag ^ expected_tag;
    assign tag_valid    = ~(|tag_diff);

endmodule

`endif
