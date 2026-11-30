import { SeaAuthConfigError } from '../errors/sea-auth-error';
import type { DurationInput } from '../types/common';

const UNIT_SECONDS: Readonly<Record<'s' | 'm' | 'h' | 'd', number>> = Object.freeze({
  s: 1,
  m: 60,
  h: 3600,
  d: 86400,
});

const DURATION_PATTERN = /^(\d+)(s|m|h|d)$/;

/**
 * Maximum supported duration: 365 days in seconds (prevents accidental overflow or infinite TTLs).
 */
export const MAX_DURATION_SECONDS = 365 * 86400;

export interface ParseDurationBounds {
  readonly fieldName: string;
  readonly minSeconds?: number;
  readonly maxSeconds?: number;
}

/**
 * Parses a duration input (`"30s"`, `"15m"`, `"24h"`, `"7d"`, or finite positive integer seconds)
 * into a validated number of seconds.
 */
export function parseDurationToSeconds(
  input: DurationInput,
  bounds: ParseDurationBounds
): number {
  const minSeconds = bounds.minSeconds ?? 1;
  const maxSeconds = bounds.maxSeconds ?? MAX_DURATION_SECONDS;

  let seconds: number;

  if (typeof input === 'number') {
    if (!Number.isFinite(input) || !Number.isInteger(input)) {
      throw new SeaAuthConfigError(
        'CONFIG_DURATION_INVALID',
        `Configuration field "${bounds.fieldName}" must be a finite integer number of seconds or a duration string (e.g., "7d", "15m").`,
        { details: { fieldName: bounds.fieldName } }
      );
    }
    seconds = input;
  } else if (typeof input === 'string') {
    const trimmed = input.trim();
    const match = DURATION_PATTERN.exec(trimmed);
    if (!match || !match[1] || !match[2]) {
      throw new SeaAuthConfigError(
        'CONFIG_DURATION_INVALID',
        `Configuration field "${bounds.fieldName}" has invalid duration format "${trimmed}". Expected "<integer><s|m|h|d>" (e.g., "7d", "12h", "15m").`,
        { details: { fieldName: bounds.fieldName } }
      );
    }
    const amount = Number(match[1]);
    const unit = match[2] as 's' | 'm' | 'h' | 'd';
    const multiplier = UNIT_SECONDS[unit];
    if (!Number.isSafeInteger(amount) || amount <= 0) {
      throw new SeaAuthConfigError(
        'CONFIG_DURATION_INVALID',
        `Configuration field "${bounds.fieldName}" must specify a positive duration.`,
        { details: { fieldName: bounds.fieldName } }
      );
    }
    seconds = amount * multiplier;
  } else {
    throw new SeaAuthConfigError(
      'CONFIG_DURATION_INVALID',
      `Configuration field "${bounds.fieldName}" must be a number or duration string.`,
      { details: { fieldName: bounds.fieldName } }
    );
  }

  if (!Number.isSafeInteger(seconds) || seconds < minSeconds || seconds > maxSeconds) {
    throw new SeaAuthConfigError(
      'CONFIG_DURATION_INVALID',
      `Configuration field "${bounds.fieldName}" (${seconds}s) must be between ${minSeconds}s and ${maxSeconds}s.`,
      { details: { fieldName: bounds.fieldName, minSeconds, maxSeconds } }
    );
  }

  return seconds;
}
