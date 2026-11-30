import { type SessionRecord, type UserRecord, type VerificationTokenRecord } from 'sea-auth';
/**
 * Ensures query filter inputs are strictly primitive strings — blocks NoSQL operator injection
 * payloads like `{ $gt: "" }` or `{ $ne: null }`.
 */
export declare function assertStrictString(value: unknown, fieldName: string): string;
export declare function toDate(value: unknown): Date;
export declare function toNullableDate(value: unknown): Date | null;
export declare function toBoolean(value: unknown): boolean;
export declare function parseJsonColumn<T>(value: unknown): T | null;
export declare function serializeJsonColumn(value: unknown): string | null;
export declare function mapUserRow(row: Readonly<Record<string, unknown>>): UserRecord;
export declare function mapSessionRow(row: Readonly<Record<string, unknown>>): SessionRecord;
export declare function mapVerificationTokenRow(row: Readonly<Record<string, unknown>>): VerificationTokenRecord;
//# sourceMappingURL=row-mappers.d.ts.map