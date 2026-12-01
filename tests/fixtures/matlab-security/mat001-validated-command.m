function runWhitelisted()
command = validatestring(input("Command: ", "s"), {"ipconfig", "whoami"});
system(command);
end
