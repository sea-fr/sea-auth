import type { DurationInput } from '../types/common';
/**
 * Maximum supported duration: 365 days in seconds (prevents accidental overflow or infinite TTLs).
 */
export declare const MAX_DURATION_SECONDS: number;
export interface ParseDurationBounds {
    readonly fieldName: string;
    readonly minSeconds?: number;
    readonly maxSeconds?: number;
}
/**
 * Parses a duration input (`"30s"`, `"15m"`, `"24h"`, `"7d"`, or finite positive integer seconds)
 * into a validated number of seconds.
 */
export declare function parseDurationToSeconds(input: DurationInput, bounds: ParseDurationBounds): number;
//# sourceMappingURL=duration.d.ts.map