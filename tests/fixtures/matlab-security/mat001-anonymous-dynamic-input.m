function runCommand
reader = @() feval("input", "Command: ", "s");
command = feval(reader);
system(command);
end
