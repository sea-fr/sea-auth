#!/usr/bin/env node
import { runCli } from './runner';
async function main() {
    const result = await runCli(process.argv.slice(2));
    process.exitCode = result.exitCode;
}
void main();
//# sourceMappingURL=cli.js.map