using System.CommandLine;

Console.WriteLine("Hello, World!");

var command = new RootCommand("Secret key value storage");

var set = new Command("set");
var get = new Command("get");

command.Add(get);
command.Add(set);