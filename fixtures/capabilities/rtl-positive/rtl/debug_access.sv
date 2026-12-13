module debug_access(input logic clk, input logic reset_n, input logic debug_enable, output logic debug_out);
  always_ff @(posedge clk or negedge reset_n) begin
    if (!reset_n) debug_out <= 1'b0;
    else debug_out <= debug_enable;
  end
endmodule
