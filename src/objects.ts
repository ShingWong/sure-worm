// SPDX-License-Identifier: MIT
// Shared object-store contract implemented by the S3 Object Lock client and the
// offline WORM simulators.

export type ObjectLockMode = 'COMPLIANCE' | 'GOVERNANCE';

export interface PutObjectInput {
  key: string;
  body: Uint8Array;
  contentType?: string;
  lockMode?: ObjectLockMode;
  retainUntil?: string;
  ifNoneMatch?: string;
  metadata?: Record<string, string>;
}

export interface PutObjectResult {
  key: string;
  status: number;
  etag?: string;
  sha256Hex: string;
  sha256Base64: string;
  headers: Record<string, string>;
}

export interface HeadObjectResult {
  exists: boolean;
  key: string;
  contentLength?: number;
  etag?: string;
  lastModified?: string;
  checksumSha256Base64?: string;
  checksumSha256Hex?: string;
  lockMode?: ObjectLockMode;
  retainUntil?: string;
  metadata?: Record<string, string>;
}

export interface GetObjectResult {
  key: string;
  body: Uint8Array;
  sha256Hex: string;
  etag?: string;
  lastModified?: string;
  lockMode?: ObjectLockMode;
  retainUntil?: string;
  headers: Record<string, string>;
}

export interface ObjectRetention {
  mode: ObjectLockMode;
  retainUntil: string;
}

export interface ListedObject {
  key: string;
  size: number;
  lastModified?: string;
  etag?: string;
  checksumSha256Base64?: string;
  checksumSha256Hex?: string;
  lockMode?: ObjectLockMode;
  retainUntil?: string;
}

export interface ListObjectsResult {
  prefix: string;
  keys: string[];
  objects: ListedObject[];
}

export interface DeleteObjectOptions {
  bypassGovernance?: boolean;
}

export interface WormObjectStore {
  putObject(input: PutObjectInput): Promise<PutObjectResult>;
  headObject(key: string): Promise<HeadObjectResult>;
  getObject(key: string): Promise<GetObjectResult>;
  getObjectRetention(key: string): Promise<ObjectRetention | null>;
  deleteObject(key: string, options?: DeleteObjectOptions): Promise<void>;
  listObjectsV2(options?: { prefix?: string }): Promise<ListObjectsResult>;
}
