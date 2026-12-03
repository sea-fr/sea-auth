export type ScimFilterResourceKind = 'user' | 'group';
export type ScimPredicate = (resource: Record<string, unknown>) => boolean;
/**
 * Compiles an RFC 7644 Section 3.4.2.2 filter string into a safe allowlisted predicate.
 */
export declare function compileScimFilter(filter: string | undefined, kind: ScimFilterResourceKind): ScimPredicate;
//# sourceMappingURL=filter.d.ts.map