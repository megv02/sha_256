`default_nettype none
module sha256_w_mem(
                    input wire           clk,
                    input wire           reset_n,
                    input wire [511 : 0] block,
                    input wire           init,     // load the 16 block words
                    input wire           shift,    // advance the window by one word
                    output wire [31 : 0] w_ahead   // W[t+1], used to precompute K[t+1]+W[t+1]
                   );

  //----------------------------------------------------------------
  // Window: w_mem[i] holds W[t+i] during round t.
  //----------------------------------------------------------------
  reg [31 : 0] w_mem [0 : 15];
  integer      i;
  wire [31 : 0] w_new;

  //----------------------------------------------------------------
  // Functions
  //----------------------------------------------------------------
  function [31 : 0] rotr32;
    input [31 : 0] x;
    input [4 : 0]  n;
    begin
      rotr32 = (x >> n) | (x << (6'd32 - n));
    end
  endfunction

  function [31 : 0] sigma0;
    input [31 : 0] x;
    begin
      sigma0 = rotr32(x, 5'd7) ^ rotr32(x, 5'd18) ^ (x >> 3);
    end
  endfunction

  function [31 : 0] sigma1;
    input [31 : 0] x;
    begin
      sigma1 = rotr32(x, 5'd17) ^ rotr32(x, 5'd19) ^ (x >> 10);
    end
  endfunction

  //----------------------------------------------------------------
  // Concurrent connectivity.
  // W[t+16] = sigma1(W[t+14]) + W[t+9] + sigma0(W[t+1]) + W[t]
  //----------------------------------------------------------------
  assign w_new   = sigma1(w_mem[14]) + w_mem[9] + sigma0(w_mem[1]) + w_mem[0];
  assign w_ahead = w_mem[1];

  //----------------------------------------------------------------
  // Window register: load on init, shift on shift.
  // Asynchronous active-low reset, as in the original design.
  //----------------------------------------------------------------
  always @ (posedge clk or negedge reset_n)
    begin : window_update
      if (!reset_n)
        begin
          for (i = 0 ; i < 16 ; i = i + 1)
            w_mem[i] <= 32'h0;
        end
      else if (init)
        begin
          w_mem[00] <= block[511 : 480];
          w_mem[01] <= block[479 : 448];
          w_mem[02] <= block[447 : 416];
          w_mem[03] <= block[415 : 384];
          w_mem[04] <= block[383 : 352];
          w_mem[05] <= block[351 : 320];
          w_mem[06] <= block[319 : 288];
          w_mem[07] <= block[287 : 256];
          w_mem[08] <= block[255 : 224];
          w_mem[09] <= block[223 : 192];
          w_mem[10] <= block[191 : 160];
          w_mem[11] <= block[159 : 128];
          w_mem[12] <= block[127 :  96];
          w_mem[13] <= block[95  :  64];
          w_mem[14] <= block[63  :  32];
          w_mem[15] <= block[31  :   0];
        end
      else if (shift)
        begin
          for (i = 0 ; i < 15 ; i = i + 1)
            w_mem[i] <= w_mem[i + 1];
          w_mem[15] <= w_new;
        end
    end // window_update

endmodule // sha256_w_mem
