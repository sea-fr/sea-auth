export {
  formatCliHelp,
  parseGenerateArgs,
  runGenerateCommand,
  type CliMergeMode,
  type CliOrmTarget,
  type GenerateCommandOptions,
  type GenerateCommandResult,
} from './generate';

export {
  isWeakOrPlaceholderSecret,
  parseEnvFile,
  redactConnectionString,
  redactEnvSummary,
  redactSecretValue,
  resolveSafeOutputPath,
} from './redaction';

export {
  parseInitArgs,
  runInitCommand,
  type InitCommandOptions,
  type InitCommandResult,
  type InitDatabase,
  type InitFramework,
  type InitPluginName,
} from './commands/init';

export {
  parseMigrateArgs,
  runMigrateCommand,
  type MigrateAction,
  type MigrateCommandOptions,
  type MigrateCommandResult,
} from './commands/migrate';

export {
  formatDoctorReport,
  parseDoctorArgs,
  runDoctorCommand,
  type DoctorCheck,
  type DoctorCheckStatus,
  type DoctorCommandOptions,
  type DoctorReport,
} from './commands/doctor';

export {
  formatInfoReport,
  parseInfoArgs,
  runInfoCommand,
  type InfoCommandOptions,
  type InfoReport,
} from './commands/info';

export {
  runCli,
  type CliIo,
  type CliRunResult,
} from './runner';
