import * as stream from 'stream';
import * as crypto from 'crypto';
import * as tls from 'tls';
import * as net from 'net';

import { extensionParsers } from './extension-parsers';
import type { ExtensionDataMap } from './extension-parsers';
import { EXTENSION_IDS } from './lookup-tables';
import type { ExtensionName } from './lookup-tables';

export { extensionParsers } from './extension-parsers';
export type { ExtensionDataMap } from './extension-parsers';
export * from './lookup-tables';

// https://datatracker.ietf.org/doc/html/draft-davidben-tls-grease-01 defines GREASE values for various
// TLS fields, reserving 0a0a, 1a1a, 2a2a, etc for ciphers, extension ids & supported groups.
export const isGREASE = (value: number) => (value & 0x0f0f) == 0x0a0a;

export type TlsExtension = {
    id: number;
    data: Record<string, unknown> | null;
};

export type TlsClientHelloMessage = {
    version: number;
    random: Buffer;
    sessionId: Buffer;
    cipherSuites: number[];
    compressionMethods: number[];
    extensions: TlsExtension[];
};

// Resolve an ExtensionName (string) to the numeric key in extensionParsers
type ResolveExtensionId<N extends ExtensionName> = (typeof EXTENSION_IDS)[N] & keyof ExtensionDataMap;

// Per-extension typed overloads: known numeric ID or string name → specific return type
export function getExtensionData<K extends keyof ExtensionDataMap>(
    clientHello: TlsClientHelloMessage, id: K
): ExtensionDataMap[K] | null | undefined;
export function getExtensionData<N extends ExtensionName>(
    clientHello: TlsClientHelloMessage, id: N
): ExtensionDataMap[ResolveExtensionId<N>] | null | undefined;
export function getExtensionData(
    clientHello: TlsClientHelloMessage, id: number
): Record<string, unknown> | null | undefined;
export function getExtensionData(clientHello: TlsClientHelloMessage, id: number | ExtensionName) {
    const numId = typeof id === 'string'
        ? EXTENSION_IDS[id]
        : id;
    return clientHello.extensions.find(e => e.id === numId)?.data;
}

/**
 * Separate error class. If you want to detect TLS parsing errors, but ignore TLS fingerprint
 * issues from definitely-not-TLS traffic, you can ignore all instances of this error.
 */
export class NonTlsError extends Error {
    constructor(message: string) {
        super(message);

        // Fix prototypes (required for custom error types):
        const actualProto = new.target.prototype;
        Object.setPrototypeOf(this, actualProto);
    }
}

// Client hellos may be fragmented across multiple records, so we limit the size (excluding the 4-byte
// handshake header) to avoid unbounded buffering. This matches OpenSSL's limit, above which it
// rejects hellos with 'excessive message size'.
export const MAX_CLIENT_HELLO_LENGTH = 131396;

/**
 * Reassemble the handshake message from the TLS records at the start of the data, or return undefined
 * if more data is required. Stops early if the handshake header shows this can't be a valid client
 * hello, so it can be rejected during parsing without waiting for more data.
 */
function reassembleHandshakeMessage(data: Buffer): Buffer | undefined {
    const fragments: Buffer[] = [];
    let handshakeLength = 0;
    let expectedLength: number | undefined;
    let offset = 0;

    while (expectedLength === undefined || handshakeLength < expectedLength) {
        if (offset >= data.byteLength) return;

        const recordType = data[offset];
        if (recordType !== 0x16) {
            throw new Error(offset === 0
                ? "Can't calculate TLS fingerprint - not a TLS stream"
                : `Unexpected TLS record type 0x${
                    recordType.toString(16).padStart(2, '0')
                } within fragmented client hello`
            );
        }

        if (offset + 5 > data.byteLength) return;
        const recordLength = data.readUInt16BE(offset + 3);
        if (recordLength === 0) throw new Error('Unexpected empty TLS handshake record');

        const recordEnd = offset + 5 + recordLength;
        if (recordEnd > data.byteLength) return;

        fragments.push(data.subarray(offset + 5, recordEnd));
        handshakeLength += recordLength;
        offset = recordEnd;

        if (expectedLength === undefined && handshakeLength >= 4) {
            const header = Buffer.concat(fragments, 4);
            const helloLength = header.readUIntBE(1, 3);
            if (header[0] !== 0x1 || helloLength > MAX_CLIENT_HELLO_LENGTH) break;
            expectedLength = 4 + helloLength;
        }
    }

    // Copied, so parsed results don't retain the (potentially large) raw stream data
    return Buffer.concat(fragments, handshakeLength);
}

/**
 * Read the client hello handshake message from the stream. All consumed data is synchronously returned
 * to the stream as soon as reading completes or fails (unless the stream itself has closed), to avoid
 * any gap in which the stream could otherwise emit 'end' while temporarily empty.
 */
const extractTlsHello = (inputStream: stream.Readable) => new Promise<Buffer>((resolve, reject) => {
    let rawData: Buffer | undefined;
    let settled = false;

    // Existing readers must not see the data we read (read() emits 'data' events) since it's all
    // returned to the stream afterwards, so we detach them temporarily. Adding a 'readable' listener
    // below also stops the stream flowing until we're done.
    const initialFlowing = inputStream.readableFlowing;
    const dataListeners = inputStream.rawListeners('data') as Array<(...args: unknown[]) => void>;
    // Not removeAllListeners, which doesn't reset Readable's internal 'data' listening state:
    for (const listener of dataListeners) inputStream.removeListener('data', listener);

    const finish = (result: { hello: Buffer } | { error: unknown }) => {
        if (settled) return;
        settled = true;

        inputStream.removeListener('readable', onReadable);
        inputStream.removeListener('end', onEnd);
        inputStream.removeListener('close', onEnd);
        inputStream.removeListener('error', onError);

        // Paused with no 'data' listeners, nothing can consume the returned data until we're ready
        inputStream.pause();
        if (rawData && !inputStream.readableEnded && !inputStream.destroyed) {
            inputStream.unshift(rawData);
        }

        // Removing the 'readable' listener recalculates the flowing state in a nextTick, so we restore
        // the original state afterwards, and only settle once that's complete.
        process.nextTick(() => {
            if (initialFlowing === false) inputStream.pause();
            for (const listener of dataListeners) inputStream.on('data', listener);
            if (initialFlowing === true) inputStream.resume();

            if ('hello' in result) resolve(result.hello);
            else reject(result.error);
        });
    };

    const onEnd = () => finish({ error: new Error('Stream closed before expected data could be read') });
    const onError = (error: Error) => finish({ error });
    const onReadable = () => {
        let chunk: Buffer | null;
        while ((chunk = inputStream.read()) !== null) {
            rawData = rawData ? Buffer.concat([rawData, chunk]) : chunk;
            try {
                const hello = reassembleHandshakeMessage(rawData);
                if (hello) return finish({ hello });
            } catch (error) {
                return finish({ error });
            }
        }

        if (inputStream.readableEnded || inputStream.destroyed) onEnd();
    };

    inputStream.on('readable', onReadable);
    inputStream.on('end', onEnd);
    inputStream.on('close', onEnd);
    inputStream.on('error', onError);
    onReadable(); // Handle any data that's already buffered
});

export async function readTlsClientHello(inputStream: stream.Readable): Promise<TlsClientHelloMessage> {
    let clientHello: Buffer;
    try {
        clientHello = await extractTlsHello(inputStream);
    } catch (error) {
        throw new NonTlsError(error instanceof Error ? error.message : String(error));
    }

    let offset = 0;
    const advance = (byteLength: number) => {
        if (offset + byteLength > clientHello.byteLength) throw new Error('Client hello truncated');
        return (offset += byteLength) - byteLength;
    };
    const readUInt8 = () => clientHello[advance(1)];
    const readUInt16 = () => clientHello.readUInt16BE(advance(2));
    const readHelloBytes = (byteLength: number) => clientHello.subarray(advance(byteLength), offset);

    const helloType = readUInt8();
    if (helloType !== 0x1) throw new Error("Can't calculate TLS fingerprint - not a TLS client hello");

    const helloLength = readHelloBytes(3).readUIntBE(0, 3);
    if (helloLength > MAX_CLIENT_HELLO_LENGTH) throw new Error(
        `Client hello too large: ${helloLength} bytes (max ${MAX_CLIENT_HELLO_LENGTH})`
    );
    if (helloLength !== clientHello.byteLength - 4) throw new Error(
        `Unexpected client hello length: ${helloLength} (of ${clientHello.byteLength})`
    );

    const clientTlsVersion = readHelloBytes(2);
    const clientRandom = readHelloBytes(32);

    const sessionIdLength = readUInt8();
    const sessionId = readHelloBytes(sessionIdLength);

    const cipherSuitesLength = readUInt16();
    const cipherSuites = readHelloBytes(cipherSuitesLength);

    const compressionMethodsLength = readUInt8();
    const compressionMethods = readHelloBytes(compressionMethodsLength);

    const allCipherSuiteIds: number[] = [];
    for (let i = 0; i < cipherSuites.length; i += 2) {
        allCipherSuiteIds.push(cipherSuites.readUInt16BE(i));
    }

    const allCompressionMethods: number[] = Array.from(compressionMethods);

    // Extensions are optional before TLS 1.3, and the block may be omitted entirely:
    const extensionsLength = offset < clientHello.byteLength ? readUInt16() : 0;
    let readExtensionsDataLength = 0;
    const parsedExtensions: TlsExtension[] = [];

    while (readExtensionsDataLength < extensionsLength) {
        const extensionId = readUInt16();
        const extensionLength = readUInt16();
        const extensionData = readHelloBytes(extensionLength);

        let parsedData: Record<string, unknown> | null = null;
        const parser = (extensionParsers as Record<number, ((data: Buffer) => Record<string, unknown> | null) | undefined>)[extensionId];
        if (parser && !isGREASE(extensionId)) {
            try {
                parsedData = parser(extensionData);
            } catch {
                parsedData = null; // Malformed extension data - fall back gracefully
            }
        }

        parsedExtensions.push({ id: extensionId, data: parsedData });
        readExtensionsDataLength += 4 + extensionLength;
    }

    return {
        version: clientTlsVersion.readUInt16BE(0),
        random: clientRandom,
        sessionId,
        cipherSuites: allCipherSuiteIds,
        compressionMethods: allCompressionMethods,
        extensions: parsedExtensions
    };
}

// One-shot hashing is significantly faster, but only available in Node 20.12+/21.7+
const hashHex: (algorithm: string, data: string) => string = typeof crypto.hash === 'function'
    ? (algorithm, data) => crypto.hash(algorithm, data, 'hex')
    : (algorithm, data) => crypto.createHash(algorithm).update(data).digest('hex');

const hexList = (values: ArrayLike<number>) => {
    let result = '';
    for (let i = 0; i < values.length; i++) {
        if (i > 0) result += ',';
        result += values[i].toString(16).padStart(4, '0');
    }
    return result;
};

export function calculateJa3(clientHello: TlsClientHelloMessage) {
    const ciphers = clientHello.cipherSuites.filter(id => !isGREASE(id));
    const extensionIds = clientHello.extensions.map(e => e.id).filter(id => !isGREASE(id));

    const groups = getExtensionData(clientHello, 0x000A)
        ?.groups.filter(id => !isGREASE(id)) ?? [];

    const curveFormats = getExtensionData(clientHello, 0x000B)
        ?.formats ?? [];

    const fingerprintString = [
        clientHello.version,
        ciphers.join('-'),
        extensionIds.join('-'),
        groups.join('-'),
        curveFormats.join('-')
    ].join(',');

    return hashHex('md5', fingerprintString);
}

export async function getTlsFingerprintAsJa3(rawStream: stream.Readable) {
    return calculateJa3(await readTlsClientHello(rawStream));
}

export function calculateJa4(clientHello: TlsClientHelloMessage): string {
    const ciphers = clientHello.cipherSuites.filter(id => !isGREASE(id));
    const extensionIds = clientHello.extensions.map(e => e.id).filter(id => !isGREASE(id));

    const serverName = getExtensionData(clientHello, 0x0000)?.serverName;
    const alpnProtocols = getExtensionData(clientHello, 0x0010)?.protocols;
    const sigAlgorithms = getExtensionData(clientHello, 0x000D)?.algorithms ?? [];

    // Part A: Protocol info
    const protocol = 't'; // We only handle TCP for now

    const version = extensionIds.includes(0x002B)
        ? '13' // TLS 1.3 uses the supported versions extension, and 1.4+ doesn't exist (yet)
        : { // Previous TLS sets the version in the handshake up front:
            0x0303: '12',
            0x0302: '11',
            0x0301: '10'
        }[clientHello.version]
        ?? '00'; // Other unknown version

    const sni = !serverName ? 'i' : 'd'; // 'i' for IP (no SNI), 'd' for domain

    // Handle different ALPN protocols
    let alpn = '00';
    const firstProtocol = alpnProtocols?.[0];
    if (firstProtocol && firstProtocol.length >= 1) {
        // Take first and last character of the protocol string
        alpn = firstProtocol.length >= 2
            ? `${firstProtocol[0]}${firstProtocol[firstProtocol.length - 1]}`
            : `${firstProtocol[0]}${firstProtocol[0]}`;
    }

    // Format numbers as fixed-width hex
    const cipherCount = ciphers.length.toString().padStart(2, '0');
    const extensionCount = extensionIds.length.toString().padStart(2, '0');

    const ja4_a = `${protocol}${version}${sni}${cipherCount}${extensionCount}${alpn}`;

    // Part B: Truncated SHA256 of cipher suites
    const cipherHash = ciphers.length
        ? hashHex('sha256', hexList(Uint16Array.from(ciphers).sort())).slice(0, 12)
        : '000000000000'; // No ciphers provided

    // Part C: Truncated SHA256 of extensions + sig algorithms
    // Get extensions (excluding SNI and ALPN)
    const extensionsStr = hexList(
        Uint16Array.from(extensionIds.filter(e => e !== 0x0 && e !== 0x10)).sort()
    );

    const signatureAlgorithmsStr = hexList(sigAlgorithms.filter(s => !isGREASE(s)));

    // Add separator only if we have signature algorithms
    const separator = signatureAlgorithmsStr ? '_' : '';

    // Combine and hash
    const ja4_c_raw = `${extensionsStr}${separator}${signatureAlgorithmsStr}`;

    const extensionHash = hashHex('sha256', ja4_c_raw).slice(0, 12);

    return `${ja4_a}_${cipherHash}_${extensionHash}`;
}

export async function getTlsFingerprintAsJa4(rawStream: stream.Readable) {
    return calculateJa4(await readTlsClientHello(rawStream));
}

interface SocketWithHello extends net.Socket {
    tlsClientHello?: TlsClientHelloMessage & {
        ja3: string;
        ja4: string;
    }
}

declare module 'tls' {
    interface TLSSocket {
        /**
         * This module extends the global TLS types so that all TLS sockets may include
         * TLS fingerprint data.
         *
         * This is only set if the socket came from a TLS server where fingerprinting
         * has been enabled with `trackClientHellos`.
         */
        tlsClientHello?: TlsClientHelloMessage & {
            ja3: string;
            ja4: string;
        }
    }
}

/**
 * Modify a TLS server, so that the TLS client hello is always parsed and the result is
 * attached to all sockets at the point when the 'secureConnection' event fires.
 *
 * This method mutates and returns the TLS server provided. TLS client hello data is
 * available from all TLS sockets afterwards in the `socket.tlsClientHello` property.
 *
 * This will work for all standard uses of a TLS server or similar (e.g. an HTTPS server)
 * but may behave unpredictably for advanced use cases, e.g. if you are already
 * manually injecting connections, hooking methods or events or otherwise doing something
 * funky & complicated. In those cases you probably want to use the fingerprint
 * calculation methods directly inside your funky logic instead.
 */
export function trackClientHellos(tlsServer: tls.Server) {
    // Disable the normal TLS 'connection' event listener that triggers TLS setup:
    const tlsConnectionListener = tlsServer.listeners('connection')[0] as (socket: net.Socket) => {};
    if (!tlsConnectionListener) throw new Error('TLS server is not listening for connection events');
    tlsServer.removeListener('connection', tlsConnectionListener);

    // Listen ourselves for connections, get the fingerprint first, then let TLS setup resume:
    tlsServer.on('connection', async (socket: SocketWithHello) => {
        try {
            const clientHello = await readTlsClientHello(socket);

            socket.tlsClientHello = {
                ...clientHello,
                ja3: calculateJa3(clientHello),
                ja4: calculateJa4(clientHello)
            };
        } catch (e) {
            if (!(e instanceof NonTlsError)) { // Ignore totally non-TLS traffic
                console.warn(`TLS client hello data not available for TLS connection from ${
                    socket.remoteAddress ?? 'unknown address'
                }: ${(e as Error).message ?? e}`);
            }
        }

        // Once we have a fingerprint, TLS handshakes can continue as normal:
        tlsConnectionListener.call(tlsServer, socket);
    });

    tlsServer.prependListener('secureConnection', (tlsSocket: tls.TLSSocket) => {
        const fingerprint = (tlsSocket as unknown as {
            _parent?: SocketWithHello, // Private TLS socket field which points to the source
        })._parent?.tlsClientHello;

        tlsSocket.tlsClientHello = fingerprint;
    });

    return tlsServer;
}