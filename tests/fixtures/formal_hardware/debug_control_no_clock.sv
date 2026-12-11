module debug_control (
    input logic auth_ok,
    input logic debug_req,
    output logic debug_enable
);
    always_comb begin
        debug_enable = auth_ok && debug_req;
    end
endmodule
