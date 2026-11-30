interface ParsedSemver {
    readonly major: number;
    readonly minor: number;
    readonly patch: number;
}
export declare function parseSemver(version: string): ParsedSemver | null;
/**
 * Lightweight, zero-dependency semver range evaluator supporting `*`, exact versions,
 * `^`, `~`, `>=`, `<=`, `>`, `<`, space-separated AND comparators, and `||` OR branches.
 */
export declare function satisfiesSemverRange(version: string, range: string): boolean;
export {};
//# sourceMappingURL=semver.d.ts.map