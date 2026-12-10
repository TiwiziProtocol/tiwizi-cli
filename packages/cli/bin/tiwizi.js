#!/usr/bin/env node
import { run } from "../dist/index.js";
const result = await run(process.argv);
const isJson = process.argv.includes("--json");
if (isJson) console.log(JSON.stringify(result.output, null, 2));
else console.log(result.human);
process.exit(result.exitCode);
