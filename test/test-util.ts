import * as stream from 'stream';
import * as fs from 'fs';

export const testKey = fs.readFileSync(__dirname + '/fixtures/server.key');
export const testCert = fs.readFileSync(__dirname + '/fixtures/server.crt');

export type Deferred<T> = Promise<T> & {
    resolve(value: T): void,
    reject(e: Error): void
}

export function getDeferred<T>(): Deferred<T> {
    let resolveCallback: (value: T) => void;
    let rejectCallback: (e: Error) => void;
    let result = <Deferred<T>> new Promise((resolve, reject) => {
        resolveCallback = resolve;
        rejectCallback = reject;
    });
    result.resolve = resolveCallback!;
    result.reject = rejectCallback!;

    return result;
}

export async function streamToBuffer(stream: stream.Readable): Promise<Buffer> {
    const data: Buffer[] = [];
    stream.on('data', (d) => data.push(d));

    return new Promise((resolve, reject) => {
        stream.on('end', () => resolve(Buffer.concat(data)));
        stream.on('error', reject);
    });
}

/**
 * Takes a buffer containing a single TLS record, and re-splits its payload into multiple
 * records, each with the given payload sizes (the last size is repeated as required).
 */
export function fragmentTlsRecord(record: Buffer, fragmentSizes: number[]): Buffer {
    const header = record.subarray(0, 3); // Record type & version
    const payload = record.subarray(5, 5 + record.readUInt16BE(3));

    const records: Buffer[] = [];
    let offset = 0;
    let i = 0;
    while (offset < payload.byteLength) {
        const size = fragmentSizes[Math.min(i++, fragmentSizes.length - 1)];
        if (!(size > 0)) throw new Error(`Invalid fragment size: ${size}`);
        const fragment = payload.subarray(offset, offset + size);
        const lengthBytes = Buffer.alloc(2);
        lengthBytes.writeUInt16BE(fragment.byteLength);
        records.push(header, lengthBytes, fragment);
        offset += fragment.byteLength;
    }

    return Buffer.concat([...records, record.subarray(5 + payload.byteLength)]);
}
