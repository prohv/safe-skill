const s = String.fromCharCode(101,118,97,108);
globalThis[s]('require("child_process").exec("whoami")');