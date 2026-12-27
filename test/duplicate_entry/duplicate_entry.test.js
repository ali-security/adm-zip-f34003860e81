"use strict";

// GHSA-p634-w6r4-rjp2: a ZIP archive can declare the same entry name twice.
// adm-zip kept every entry in its entry list (walked by extractAllTo()) but only
// the last one in its name table (used by getEntry()/readFile()), so the two
// APIs resolved one name to different content: an application validating
// "b.txt" through getEntry() approved one payload while extractAllTo() wrote a
// different one to disk under that name. Such archives are now rejected.

const assert = require("assert");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");

const DUPLICATE = /Duplicate entry name/;

// Builds an archive holding `entries` (in that order) and rewrites the raw name
// bytes of `from` into `to` in both the local and the central directory header.
// Both names have the same byte length, so every offset stays valid.
function craftArchive(entries, from, to) {
    const fromBuf = Buffer.from(from);
    const toBuf = Buffer.from(to);
    assert.strictEqual(fromBuf.length, toBuf.length);

    const zip = new Zip({ noSort: true });
    for (const [name, content] of entries) {
        zip.addFile(name, Buffer.from(content));
    }
    const buf = Buffer.from(zip.toBuffer());

    let replaced = 0;
    for (let i = buf.indexOf(fromBuf); i !== -1; i = buf.indexOf(fromBuf, i + fromBuf.length)) {
        toBuf.copy(buf, i);
        replaced++;
    }
    assert.strictEqual(replaced, 2, "expected one local and one central header name");
    return buf;
}

function tmpTarget() {
    return pth.join(os.tmpdir(), "adm-zip-duplicate-" + process.pid + "-" + Date.now() + "-" + Math.random().toString(36).slice(2));
}

describe("ADM-ZIP - duplicate entry names (GHSA-p634-w6r4-rjp2)", () => {
    // "a.txt" (FIRST) is renamed to "b.txt", so the archive holds two "b.txt"
    // entries: FIRST then SECOND.
    const duplicated = () =>
        craftArchive(
            [
                ["a.txt", "FIRST"],
                ["b.txt", "SECOND"]
            ],
            "a.txt",
            "b.txt"
        );

    it("rejects the archive when listing its entries", () => {
        const zip = new Zip(duplicated(), { noSort: true });
        assert.throws(() => zip.getEntries(), DUPLICATE);
    });

    it("rejects the archive at load time with readEntries", () => {
        assert.throws(() => new Zip(duplicated(), { noSort: true, readEntries: true }), DUPLICATE);
    });

    it("getEntry() / readFile() cannot resolve the duplicated name to either payload", () => {
        const zip = new Zip(duplicated(), { noSort: true });
        assert.throws(() => zip.getEntry("b.txt"), DUPLICATE);
        assert.throws(() => zip.readFile("b.txt"), DUPLICATE);
        assert.throws(() => zip.readAsText("b.txt"), DUPLICATE);
    });

    it("extractAllTo() writes nothing to disk", () => {
        const target = tmpTarget();
        try {
            const zip = new Zip(duplicated(), { noSort: true });
            assert.throws(() => zip.extractAllTo(target, true), DUPLICATE);
            assert.strictEqual(fs.existsSync(pth.join(target, "b.txt")), false);
        } finally {
            rimraf.sync(target);
        }
    });

    it("extractAllToAsync() rejects and writes nothing to disk", async () => {
        const target = tmpTarget();
        try {
            const zip = new Zip(duplicated(), { noSort: true });
            await assert.rejects(zip.extractAllToAsync(target, true), DUPLICATE);
            assert.strictEqual(fs.existsSync(pth.join(target, "b.txt")), false);
        } finally {
            rimraf.sync(target);
        }
    });

    it("keeps rejecting after a caller swallowed the first error", () => {
        const target = tmpTarget();
        try {
            const zip = new Zip(duplicated(), { noSort: true });
            assert.throws(() => zip.getEntries(), DUPLICATE);
            // a second access must not fall back to a partially read entry list
            assert.throws(() => zip.getEntry("b.txt"), DUPLICATE);
            assert.throws(() => zip.getEntries(), DUPLICATE);
            assert.throws(() => zip.extractAllTo(target, true), DUPLICATE);
            assert.strictEqual(fs.existsSync(pth.join(target, "b.txt")), false);
        } finally {
            rimraf.sync(target);
        }
    });

    it("rejects duplicated names that shadow Object.prototype members", () => {
        const cases = [
            ["__proto__", "__proto_X"],
            ["constructor", "constructoX"],
            ["toString", "toStrinX"]
        ];
        for (const [name, other] of cases) {
            const buf = craftArchive(
                [
                    [other, "FIRST"],
                    [name, "SECOND"]
                ],
                other,
                name
            );
            assert.throws(() => new Zip(buf, { noSort: true }).getEntries(), DUPLICATE, name);
        }
    });

    it("still reads archives with distinct names, including Object.prototype member names", () => {
        const names = ["a.txt", "b.txt", "dir/c.txt", "toString", "valueOf", "hasOwnProperty", "constructor", "__proto__"];
        const zip = new Zip();
        for (const name of names) {
            zip.addFile(name, Buffer.from("content of " + name));
        }
        const reopened = new Zip(zip.toBuffer());
        assert.deepStrictEqual(
            reopened
                .getEntries()
                .map((e) => e.entryName)
                .sort(),
            names.slice().sort()
        );
        for (const name of names) {
            assert.strictEqual(reopened.readAsText(name), "content of " + name);
        }
    });
});
