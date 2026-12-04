function runDynamicDispatch()
name = input("Function: ", "s");
call = str2func(name);
feval(call);
end
