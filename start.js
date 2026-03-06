const { spawn } = require("child_process");
const path = require("path");

const dir = __dirname;

const backend = spawn("node", [path.join(dir, "backend.js")], { stdio: "inherit" });
const lambda = spawn("node", [path.join(dir, "lambda.js")], { stdio: "inherit" });

// Wait for servers to start, then open browser
setTimeout(async () => {
  const open = (await import("open")).default;
  await open(path.join(dir, "index.html"));
}, 1500);

process.on("SIGINT", () => {
  backend.kill();
  lambda.kill();
  process.exit();
});

process.on("SIGTERM", () => {
  backend.kill();
  lambda.kill();
  process.exit();
});
