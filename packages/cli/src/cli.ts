#!/usr/bin/env node
import { runCli } from './runner';

async function main(): Promise<void> {
  const result = await runCli(process.argv.slice(2));
  process.exitCode = result.exitCode;
}

void main();
