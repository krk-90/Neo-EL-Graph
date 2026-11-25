const { existsSync } = require("node:fs");
const { createInterface } = require("node:readline/promises");
const path = require("node:path");
const { stdin, stdout, stderr } = require("node:process");
const { PythonWorker } = require("./python-worker");

const envPath = path.join(__dirname, ".env");
if (existsSync(envPath)) {
  process.loadEnvFile(envPath);
}

async function main() {
  const prompt = createInterface({ input: stdin, output: stdout });
  let worker;
  try {
    const query = (await prompt.question("NVD query: ")).trim();
    if (!query) {
      throw new Error("Query must not be empty.");
    }

    worker = new PythonWorker();
    await worker.start();
    const result = await worker.request("nvd_lookup", { query });
    stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } finally {
    prompt.close();
    if (worker) {
      await worker.shutdown();
    }
  }
}

main().catch((error) => {
  stderr.write(`NVD lookup failed: ${error.message}\n`);
  process.exitCode = 1;
});
