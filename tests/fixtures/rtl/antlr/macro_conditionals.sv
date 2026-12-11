`include "rtl_defs.svh"
module macro_gate (
    input logic debug_req,
    output logic debug_enable
);
`ifdef FUSE_ENABLE_DEBUG
    assign debug_enable = debug_req;
`else
    assign debug_enable = 1'b0;
`endif
endmodule
