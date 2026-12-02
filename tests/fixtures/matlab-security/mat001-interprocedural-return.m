function command = readCommand()
command = input("Command:", "s");
end
function runCommand()
command = readCommand();
system(command);
end
