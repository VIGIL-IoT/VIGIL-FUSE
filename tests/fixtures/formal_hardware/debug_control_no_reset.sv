module debug_control (
    input logic clk,
    input logic auth_ok,
    input logic debug_req,
    output logic debug_enable
);
    always_ff @(posedge clk) begin
        debug_enable <= auth_ok && debug_req;
    end
endmodule
