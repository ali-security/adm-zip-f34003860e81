"use strict";

// CVE-2026-76845: extraction only sanitized the textual entry path. A symlink
// that already exists inside the target folder (e.g. "<target>/link" -> "/etc")
// was followed by makeDir()/open(), so an entry named "link/pwned.txt" was
// written outside the target folder. Extraction now refuses to write through a
// symlink found strictly below the target folder.

const assert = require("assert");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");
const Utils = require("../../util/utils");

const IN_THE_WAY = /There is a file in the way/;

function buildZip(entries) {
    const zip = new Zip();
    for (const [name, content] of entries) {
        zip.addFile(name, content === null ? null : Buffer.from(content));
    }
    return new Zip(zip.toBuffer());
}

// directory links use "junction" so they can be created on Windows without
// extra privileges; the type is ignored on other platforms
function linkDir(existingDir, linkPath) {
    fs.symlinkSync(existingDir, linkPath, "junction");
}

// file symlinks need a privilege on Windows: skip the test when it is missing
function linkFile(ctx, existingFile, linkPath) {
    try {
        fs.symlinkSync(existingFile, linkPath, "file");
    } catch (e) {
        if (e && (e.code === "EPERM" || e.code === "EACCES")) ctx.skip();
        throw e;
    }
}

describe("ADM-ZIP - symlink attack on extraction (CVE-2026-76845)", () => {
    let base, target, outside;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        target = pth.join(base, "target");
        outside = pth.join(base, "outside");
        fs.mkdirSync(target);
        fs.mkdirSync(outside);
    });

    afterEach(() => rimraf.sync(base));

    const outsideFiles = () => fs.readdirSync(outside);

    describe("pre-existing directory symlink inside the target", () => {
        beforeEach(() => linkDir(outside, pth.join(target, "link")));

        it("extractAllTo() does not write through it", () => {
            const zip = buildZip([["link/pwned.txt", "pwned"]]);
            assert.throws(() => zip.extractAllTo(target, true), IN_THE_WAY);
            assert.deepStrictEqual(outsideFiles(), []);
        });

        it("extractAllTo() does not write through it when the archive also has the directory entry", () => {
            const zip = buildZip([
                ["link/", null],
                ["link/pwned.txt", "pwned"]
            ]);
            assert.throws(() => zip.extractAllTo(target, true), IN_THE_WAY);
            assert.deepStrictEqual(outsideFiles(), []);
        });

        it("extractAllTo() does not write through a symlink nested deeper in the target", () => {
            fs.mkdirSync(pth.join(target, "a"));
            linkDir(outside, pth.join(target, "a", "nested"));
            const zip = buildZip([["a/nested/deep/pwned.txt", "pwned"]]);
            assert.throws(() => zip.extractAllTo(target, true), IN_THE_WAY);
            assert.deepStrictEqual(outsideFiles(), []);
        });

        it("extractEntryTo() does not write a file entry through it", () => {
            const zip = buildZip([["link/pwned.txt", "pwned"]]);
            assert.throws(() => zip.extractEntryTo("link/pwned.txt", target, true, true), IN_THE_WAY);
            assert.deepStrictEqual(outsideFiles(), []);
        });

        it("extractEntryTo() does not write the children of a directory entry through it", () => {
            const zip = buildZip([
                ["link/", null],
                ["link/pwned.txt", "pwned"]
            ]);
            assert.throws(() => zip.extractEntryTo("link/", target, true, true), IN_THE_WAY);
            assert.deepStrictEqual(outsideFiles(), []);
        });

        it("extractAllToAsync() does not write through it", () => {
            const zip = buildZip([["link/pwned.txt", "pwned"]]);
            return zip.extractAllToAsync(target, true, false).then(
                () => assert.fail("extraction through a symlink must fail"),
                (err) => {
                    assert.ok(IN_THE_WAY.test(err.message), err.message);
                    assert.deepStrictEqual(outsideFiles(), []);
                }
            );
        });

        it("extractAllToAsync() does not write through it when the archive also has the directory entry", () => {
            const zip = buildZip([
                ["link/", null],
                ["link/pwned.txt", "pwned"]
            ]);
            return zip.extractAllToAsync(target, true, false).then(
                () => assert.fail("extraction through a symlink must fail"),
                () => assert.deepStrictEqual(outsideFiles(), [])
            );
        });

        it("extractAllToAsync() with a callback reports the error", (done) => {
            const zip = buildZip([["link/pwned.txt", "pwned"]]);
            zip.extractAllToAsync(target, true, false, (err) => {
                try {
                    assert.ok(err, "an error must be reported");
                    assert.ok(IN_THE_WAY.test(err.message), err.message);
                    assert.deepStrictEqual(outsideFiles(), []);
                    done();
                } catch (e) {
                    done(e);
                }
            });
        });
    });

    describe("pre-existing file symlink inside the target", () => {
        it("extractAllTo() does not overwrite the file the symlink points to", function () {
            const secret = pth.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            linkFile(this, secret, pth.join(target, "victim.txt"));

            const zip = buildZip([["victim.txt", "pwned"]]);
            assert.throws(() => zip.extractAllTo(target, true), IN_THE_WAY);
            assert.strictEqual(fs.readFileSync(secret, "utf8"), "original");
        });

        it("extractAllTo() does not create the missing file a dangling symlink points to", function () {
            linkFile(this, pth.join(outside, "created.txt"), pth.join(target, "victim.txt"));

            const zip = buildZip([["victim.txt", "pwned"]]);
            assert.throws(() => zip.extractAllTo(target, false), IN_THE_WAY);
            assert.deepStrictEqual(outsideFiles(), []);
        });

        it("extractEntryTo() does not overwrite the file the symlink points to", function () {
            const secret = pth.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            linkFile(this, secret, pth.join(target, "victim.txt"));

            const zip = buildZip([["victim.txt", "pwned"]]);
            assert.throws(() => zip.extractEntryTo("victim.txt", target, true, true), IN_THE_WAY);
            assert.strictEqual(fs.readFileSync(secret, "utf8"), "original");
        });

        it("extractAllToAsync() does not overwrite the file the symlink points to", function () {
            const secret = pth.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            linkFile(this, secret, pth.join(target, "victim.txt"));

            const zip = buildZip([["victim.txt", "pwned"]]);
            return zip.extractAllToAsync(target, true, false).then(
                () => assert.fail("extraction through a symlink must fail"),
                (err) => {
                    assert.ok(IN_THE_WAY.test(err.message), err.message);
                    assert.strictEqual(fs.readFileSync(secret, "utf8"), "original");
                }
            );
        });
    });

    describe("legitimate extraction keeps working", () => {
        it("extracts into existing real sub-directories", () => {
            fs.mkdirSync(pth.join(target, "dir"));
            const zip = buildZip([
                ["dir/", null],
                ["dir/file.txt", "content"],
                ["top.txt", "top"]
            ]);
            zip.extractAllTo(target, true);
            assert.strictEqual(fs.readFileSync(pth.join(target, "dir", "file.txt"), "utf8"), "content");
            assert.strictEqual(fs.readFileSync(pth.join(target, "top.txt"), "utf8"), "top");
        });

        it("extracts into a target folder that is itself reached through a symlink", () => {
            const real = pth.join(base, "real");
            const alias = pth.join(base, "alias");
            fs.mkdirSync(real);
            linkDir(real, alias);

            const zip = buildZip([
                ["dir/", null],
                ["dir/file.txt", "content"]
            ]);
            zip.extractAllTo(alias, true);
            zip.extractEntryTo("dir/file.txt", pth.join(alias, "single"), true, true);
            assert.strictEqual(fs.readFileSync(pth.join(real, "dir", "file.txt"), "utf8"), "content");
            assert.strictEqual(fs.readFileSync(pth.join(real, "single", "dir", "file.txt"), "utf8"), "content");

            return zip.extractAllToAsync(pth.join(alias, "async"), true, false).then(() => {
                assert.strictEqual(fs.readFileSync(pth.join(real, "async", "dir", "file.txt"), "utf8"), "content");
            });
        });
    });

    describe("Utils.assertPathSafe()", () => {
        it("rejects a symlinked component below the root and accepts everything else", () => {
            const tools = new Utils();
            linkDir(outside, pth.join(target, "link"));
            fs.mkdirSync(pth.join(target, "real"));

            assert.throws(() => tools.assertPathSafe(target, pth.join(target, "link")), IN_THE_WAY);
            assert.throws(() => tools.assertPathSafe(target, pth.join(target, "link", "file.txt")), IN_THE_WAY);

            // the root itself, real directories, and not yet existing paths are fine
            tools.assertPathSafe(target, target);
            tools.assertPathSafe(target, pth.join(target, "real", "file.txt"));
            tools.assertPathSafe(target, pth.join(target, "missing", "file.txt"));
            // the root may itself live under a symlink chosen by the caller
            tools.assertPathSafe(pth.join(target, "link"), pth.join(target, "link", "file.txt"));
        });
    });
});
