function runCommand
command = input("Command: ", "s");
reader = @() command;
command = feval(reader);
system(command);
end
