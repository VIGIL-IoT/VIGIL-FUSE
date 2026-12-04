function runEnvironmentCommand()
command = getenv("FUSE_COMMAND");
system(command);
end
