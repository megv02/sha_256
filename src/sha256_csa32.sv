`default_nettype none
module sha256_csa32(
                    input  wire [31 : 0] x,
                    input  wire [31 : 0] y,
                    input  wire [31 : 0] z,
                    output wire [31 : 0] s,   // sum vector
                    output wire [31 : 0] c    // carry vector, already shifted left by 1
                   );

  wire [31 : 0] maj_v;

  assign s     = x ^ y ^ z;
  assign maj_v = (x & y) | (x & z) | (y & z);
  assign c     = {maj_v[30 : 0], 1'b0};

endmodule // sha256_csa32
