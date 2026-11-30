import { type TableNameOptions } from '@sea-auth/adapters';
import { type CoreDatabaseAdapter } from 'sea-auth';
export interface MongoCursorLike<TDoc> {
    sort?(spec: Record<string, 1 | -1>): MongoCursorLike<TDoc>;
    toArray(): Promise<TDoc[]>;
}
export interface MongoCollectionLike<TDoc extends Record<string, unknown>> {
    insertOne(doc: TDoc, options?: {
        session?: unknown;
    }): Promise<{
        acknowledged?: boolean;
    }>;
    findOne(filter: Record<string, unknown>, options?: {
        session?: unknown;
    }): Promise<TDoc | null>;
    find(filter: Record<string, unknown>, options?: {
        session?: unknown;
    }): MongoCursorLike<TDoc>;
    findOneAndUpdate(filter: Record<string, unknown>, update: Record<string, unknown>, options?: {
        returnDocument?: 'before' | 'after';
        session?: unknown;
    }): Promise<TDoc | {
        value?: TDoc | null;
    } | null>;
    deleteOne(filter: Record<string, unknown>, options?: {
        session?: unknown;
    }): Promise<{
        deletedCount: number;
    }>;
    deleteMany(filter: Record<string, unknown>, options?: {
        session?: unknown;
    }): Promise<{
        deletedCount: number;
    }>;
    createIndex?(indexSpec: Record<string, 1 | -1>, options?: {
        unique?: boolean;
        expireAfterSeconds?: number;
        name?: string;
    }): Promise<string>;
}
export interface MongoClientSessionLike {
    withTransaction<T>(fn: () => Promise<T>): Promise<T>;
    endSession(): Promise<void>;
}
export interface MongoDbLike {
    collection<TDoc extends Record<string, unknown> = Record<string, unknown>>(name: string): MongoCollectionLike<TDoc>;
    command?(command: Record<string, unknown>): Promise<Record<string, unknown>>;
}
export interface MongoAdapterOptions extends TableNameOptions {
    /** Optional MongoClient-like session factory to enable multi-document transactions. */
    readonly startSession?: () => MongoClientSessionLike;
    /** Automatically create unique and TTL indexes during `connect()`. Default: true. */
    readonly ensureIndexesOnConnect?: boolean;
}
export interface MongoDatabaseAdapter extends CoreDatabaseAdapter {
    ensureIndexes(): Promise<void>;
}
/**
 * Creates a production-grade MongoDB `CoreDatabaseAdapter` with NoSQL injection guards,
 * atomic token consumption, unique/TTL index management, and optional ClientSession transactions.
 */
export declare function createMongoAdapter(db: MongoDbLike, options?: MongoAdapterOptions): MongoDatabaseAdapter;
//# sourceMappingURL=index.d.ts.map