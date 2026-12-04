function runCommand
reader = @() input("Command: ", "s");
command = feval(reader);
system(command);
end
