#!/usr/bin/env node
import { runCli } from '../dist/index.mjs';

async function main() {
  const result = await runCli(process.argv.slice(2));
  process.exitCode = result.exitCode;
}

void main();
