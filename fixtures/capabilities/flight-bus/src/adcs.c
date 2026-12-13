void adcs_init(void) { CFE_SB_CreatePipe(&pipe, DEPTH, "ADCS"); CFE_SB_Subscribe(ADCS_CMD_MID, pipe); }
