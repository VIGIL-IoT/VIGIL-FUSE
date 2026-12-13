void payload_init(void) { CFE_SB_CreatePipe(&pipe, DEPTH, "PAYLOAD"); CFE_SB_Subscribe(ADCS_CMD_MID, pipe); CFE_SB_Subscribe(ADCS_CMD_MID, pipe); }
