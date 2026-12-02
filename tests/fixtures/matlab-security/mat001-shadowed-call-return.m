function runCommand
command = system("fixed");
unix(command);
end
function output = system(~)
output = getCommand();
end
