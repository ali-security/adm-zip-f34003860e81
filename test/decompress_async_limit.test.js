"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const Zip = require("../adm-zip");
const Inflater = require("../methods/inflater");
const Constants = require("../util").Constants;

// Regression tests for GHSA-c6fg-446q-cg94:
// getData() caps inflation at the entry's declared uncompressed size
// (maxOutputLength), but getDataAsync() streamed the entry through
// zlib.createInflateRaw(), which ignores maxOutputLength, and handed back the
// whole decompressed output no matter what size the archive declared. A tiny
// high-ratio entry that lies about its size could therefore exhaust memory
// through the async API while the sync API rejected it.

const nodeMajor = +process.versions.node.split(".")[0] || 0;
const SIZE_LIMIT_ERROR = /exceeds the declared uncompressed size/;

// 8 MiB of a single repeated byte deflates to a few KiB, and inflating it emits
// many zlib output chunks, so the async path has to stop mid-stream.
const BOMB_PAYLOAD = Buffer.alloc(8 * 1024 * 1024, 0x41);

function buildZip(name, content) {
    const zip = new Zip();
    zip.addFile(name, content);
    return zip.toBuffer();
}

// Locate the single entry's local and central headers through the END record.
function locateHeaders(buf) {
    const end = buf.length - Constants.ENDHDR;
    expect(buf.readUInt32LE(end)).to.equal(Constants.ENDSIG);
    const cen = buf.readUInt32LE(end + Constants.ENDOFF);
    expect(buf.readUInt32LE(cen)).to.equal(Constants.CENSIG);
    const loc = buf.readUInt32LE(cen + Constants.CENOFF);
    expect(buf.readUInt32LE(loc)).to.equal(Constants.LOCSIG);
    return { loc, cen };
}

// Rewrite the declared uncompressed size in both the local and the central
// header, leaving the (valid) deflate stream and its crc untouched.
function withDeclaredSize(zipBuffer, declaredSize) {
    const buf = Buffer.from(zipBuffer);
    const { loc, cen } = locateHeaders(buf);
    buf.writeUInt32LE(declaredSize, loc + Constants.LOCLEN);
    buf.writeUInt32LE(declaredSize, cen + Constants.CENLEN);
    return buf;
}

// Corrupt the first byte of the deflate stream: 0xff starts a final block of
// the reserved type 3, which zlib rejects with "invalid block type".
function withCorruptDeflate(zipBuffer) {
    const buf = Buffer.from(zipBuffer);
    const { loc } = locateHeaders(buf);
    const dataStart = loc + Constants.LOCHDR + buf.readUInt16LE(loc + Constants.LOCNAM) + buf.readUInt16LE(loc + Constants.LOCEXT);
    buf[dataStart] = 0xff;
    return buf;
}

describe("decompression bomb (async size guard) - GHSA-c6fg-446q-cg94", () => {
    it("getDataAsync() rejects an entry that inflates past its declared size", (done) => {
        const zip = new Zip(withDeclaredSize(buildZip("bomb.bin", BOMB_PAYLOAD), 1));
        const entry = zip.getEntries()[0];
        expect(entry.header.size).to.equal(1);

        let calls = 0;
        entry.getDataAsync(function (data, err) {
            calls++;
            if (calls > 1) return;
            try {
                expect(err, "the async path must enforce the declared size").to.be.an.instanceof(Error);
                expect(err.message).to.match(SIZE_LIMIT_ERROR);
                expect(data.length, "no decompressed data may be returned").to.equal(0);
            } catch (e) {
                return done(e);
            }
            // the stream is torn down after the cap trips: no second callback
            setTimeout(function () {
                try {
                    expect(calls).to.equal(1);
                    done();
                } catch (e) {
                    done(e);
                }
            }, 50);
        });
    });

    it("getDataAsync() rejects whatever getData() rejects for a lying size", (done) => {
        const zip = new Zip(withDeclaredSize(buildZip("bomb.bin", BOMB_PAYLOAD), 1));
        const entry = zip.getEntries()[0];
        // getData() relies on zlib's maxOutputLength, which this code base only
        // passes on Node >= 15; the async guard holds on every Node version.
        if (nodeMajor >= 15) {
            expect(() => entry.getData()).to.throw();
        }
        entry.getDataAsync(function (data, err) {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(err.message).to.match(SIZE_LIMIT_ERROR);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("readFileAsync() forwards the size-limit error", (done) => {
        const zip = new Zip(withDeclaredSize(buildZip("bomb.bin", BOMB_PAYLOAD), 1024));
        zip.readFileAsync("bomb.bin", function (data, err) {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(err.message).to.match(SIZE_LIMIT_ERROR);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("readAsTextAsync() forwards the size-limit error", (done) => {
        const zip = new Zip(withDeclaredSize(buildZip("bomb.txt", BOMB_PAYLOAD), 16));
        zip.readAsTextAsync("bomb.txt", function (data, err) {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(err.message).to.match(SIZE_LIMIT_ERROR);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("inflateAsync() stops at the expected length", (done) => {
        const inflater = new Inflater(zlib.deflateRawSync(BOMB_PAYLOAD), 4096);
        inflater.inflateAsync(function (data, err) {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(err.message).to.match(SIZE_LIMIT_ERROR);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("getDataAsync() reports a malformed deflate stream through the callback", (done) => {
        const zip = new Zip(withCorruptDeflate(buildZip("broken.bin", BOMB_PAYLOAD)));
        zip.getEntries()[0].getDataAsync(function (data, err) {
            try {
                expect(err).to.be.an.instanceof(Error);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("getDataAsync() still reads an entry that matches its declared size", (done) => {
        const payload = Buffer.from("hello world ".repeat(100000));
        const zip = new Zip(buildZip("ok.txt", payload));
        const entry = zip.getEntries()[0];
        expect(entry.header.size).to.equal(payload.length);
        entry.getDataAsync(function (data, err) {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(payload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("inflateAsync() still inflates data up to the expected length", (done) => {
        const payload = Buffer.from("abcdefghij".repeat(50000));
        const inflater = new Inflater(zlib.deflateRawSync(payload), payload.length);
        inflater.inflateAsync(function (data, err) {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(payload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
