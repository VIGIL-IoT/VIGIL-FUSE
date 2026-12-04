function runCommand
reader = @getenv;
command = reader("FUSE_TEST_COMMAND");
system(command);
end
