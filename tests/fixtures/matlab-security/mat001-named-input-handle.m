function runCommand
reader = @input;
command = reader("Command: ", "s");
system(command);
end
