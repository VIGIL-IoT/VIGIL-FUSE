function runWhitelistedCommand()
command = validatestring(input("Command: ", "s"), {"shutdown", "reboot"});
system(command);
end
