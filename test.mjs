import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  encryptFile,
  decryptFile,
  encryptDirectory,
  decryptDirectory,
} from "./cryptor.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CRYPTOR_PATH = path.join(__dirname, "cryptor.mjs");
const WORKSPACE_DIR = path.join(__dirname, ".test-artifacts");

function runCli(args, extraEnv = {}) {
  const env = { ...process.env, ...extraEnv };
  if ("CRYPTOR_PASSWORD" in extraEnv && extraEnv.CRYPTOR_PASSWORD === undefined) {
    delete env.CRYPTOR_PASSWORD;
  }
  try {
    const stdout = execFileSync(process.execPath, [CRYPTOR_PATH, ...args], {
      encoding: "utf8",
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { code: 0, stdout, stderr: "" };
  } catch (err) {
    return {
      code: typeof err.status === "number" ? err.status : 1,
      stdout: err.stdout ? String(err.stdout) : "",
      stderr: err.stderr ? String(err.stderr) : "",
    };
  }
}

async function resetWorkspace(name) {
  const dir = path.join(WORKSPACE_DIR, name);
  await fs.promises.rm(dir, { recursive: true, force: true });
  await fs.promises.mkdir(dir, { recursive: true });
  return dir;
}

test.afterEach(() => {
  process.exitCode = 0;
});

test.after(async () => {
  process.exitCode = 0;
  await fs.promises.rm(WORKSPACE_DIR, { recursive: true, force: true });
});

test("????? ??? ???? ??? ?????? ?? ?????? ???????", async () => {
  const dir = await resetWorkspace("single-file");
  const inputFile = path.join(dir, "secret.txt");
  const encFile = path.join(dir, "secret.txt.enc");
  const restoredFile = path.join(dir, "secret.restored.txt");
  const expectedText = "?????? ???? - Secret Payload 2026\n??? ????";

  try {
    await fs.promises.writeFile(inputFile, expectedText, "utf8");

    const encRes = runCli(["encrypt", inputFile, encFile, "StrongPass#123"]);
    assert.equal(encRes.code, 0, `??? ???????: ${encRes.stderr}`);
    assert.equal(fs.existsSync(encFile), true);

    const headerBytes = await fs.promises.readFile(encFile);
    assert.equal(headerBytes.subarray(0, 6).toString("ascii"), "DVCR01");

    const decRes = runCli(["decrypt", encFile, restoredFile, "StrongPass#123"]);
    assert.equal(decRes.code, 0, `??? ?? ???????: ${decRes.stderr}`);

    const restoredText = await fs.promises.readFile(restoredFile, "utf8");
    assert.equal(restoredText, expectedText);
  } finally {
    await fs.promises.rm(dir, { recursive: true, force: true });
  }
});

test("????? ??? ????? ???? ?? ??????? ????? ?????? --progress", async () => {
  const dir = await resetWorkspace("dir-flow");
  const srcDir = path.join(dir, "src");
  const encDir = path.join(dir, "enc");
  const restoredDir = path.join(dir, "restored");

  try {
    await fs.promises.mkdir(path.join(srcDir, "sub"), { recursive: true });
    await fs.promises.mkdir(path.join(srcDir, "node_modules", "pkg"), {
      recursive: true,
    });
    await fs.promises.mkdir(path.join(srcDir, ".git"), { recursive: true });

    await fs.promises.writeFile(path.join(srcDir, "app.txt"), "??? ???", "utf8");
    await fs.promises.writeFile(
      path.join(srcDir, "sub", "config.json"),
      '{"env":"prod"}',
      "utf8"
    );
    await fs.promises.writeFile(path.join(srcDir, "debug.log"), "??? ????", "utf8");
    await fs.promises.writeFile(
      path.join(srcDir, "node_modules", "pkg", "index.js"),
      "console.log(1)",
      "utf8"
    );
    await fs.promises.writeFile(path.join(srcDir, ".git", "HEAD"), "ref: refs/heads/main", "utf8");

    const encRes = runCli([
      "encrypt-dir",
      srcDir,
      encDir,
      "DirPass#2026",
      "--ignore-dirs",
      "node_modules,.git",
      "--ignore-exts",
      ".log",
      "--progress",
    ]);
    assert.equal(encRes.code, 0, `??? encrypt-dir: ${encRes.stderr}`);
    assert.match(encRes.stdout, /\[100%\] \(2\/2\)/);
    assert.equal(fs.existsSync(path.join(encDir, "app.txt.enc")), true);
    assert.equal(fs.existsSync(path.join(encDir, "sub", "config.json.enc")), true);
    assert.equal(fs.existsSync(path.join(encDir, "debug.log.enc")), false);
    assert.equal(fs.existsSync(path.join(encDir, "node_modules")), false);
    assert.equal(fs.existsSync(path.join(encDir, ".git")), false);

    const decRes = runCli([
      "decrypt-dir",
      encDir,
      restoredDir,
      "DirPass#2026",
      "--progress",
    ]);
    assert.equal(decRes.code, 0, `??? decrypt-dir: ${decRes.stderr}`);
    assert.match(decRes.stdout, /\[100%\] \(2\/2\)/);

    const restoredApp = await fs.promises.readFile(
      path.join(restoredDir, "app.txt"),
      "utf8"
    );
    const restoredCfg = await fs.promises.readFile(
      path.join(restoredDir, "sub", "config.json"),
      "utf8"
    );
    assert.equal(restoredApp, "??? ???");
    assert.equal(restoredCfg, '{"env":"prod"}');
  } finally {
    await fs.promises.rm(dir, { recursive: true, force: true });
  }
});

test("??? ???? ?????? ??????? ???? ???? 1 ???? ????? ??????", async () => {
  const dir = await resetWorkspace("wrong-password");
  const inputFile = path.join(dir, "data.txt");
  const encFile = path.join(dir, "data.txt.enc");
  const badOutFile = path.join(dir, "bad.txt");

  try {
    await fs.promises.writeFile(inputFile, "????? ????", "utf8");
    const encRes = runCli(["encrypt", inputFile, encFile, "RightPassword"]);
    assert.equal(encRes.code, 0);

    const decRes = runCli(["decrypt", encFile, badOutFile, "WrongPassword"]);
    assert.equal(decRes.code, 1);
    assert.equal(fs.existsSync(badOutFile), false);
  } finally {
    await fs.promises.rm(dir, { recursive: true, force: true });
  }
});

test("??? ????? ??????? DVCR01 (AAD) ?authTag ???? ???? 1", async () => {
  const dir = await resetWorkspace("tamper");
  const inputFile = path.join(dir, "integrity.txt");
  const encFile = path.join(dir, "integrity.txt.enc");
  const tamperedHeaderFile = path.join(dir, "bad-header.enc");
  const tamperedTagFile = path.join(dir, "bad-tag.enc");
  const outHeaderFile = path.join(dir, "out-header.txt");
  const outTagFile = path.join(dir, "out-tag.txt");

  try {
    await fs.promises.writeFile(inputFile, "?????? ?????? ?? ???????", "utf8");
    const encRes = runCli(["encrypt", inputFile, encFile, "IntegrityPass#1"]);
    assert.equal(encRes.code, 0);

    const originalBytes = await fs.promises.readFile(encFile);

    const headerMutated = Buffer.from(originalBytes);
    headerMutated[6] ^= 0x01;
    await fs.promises.writeFile(tamperedHeaderFile, headerMutated);

    const headerDecRes = runCli([
      "decrypt",
      tamperedHeaderFile,
      outHeaderFile,
      "IntegrityPass#1",
    ]);
    assert.equal(headerDecRes.code, 1);
    assert.equal(fs.existsSync(outHeaderFile), false);

    const tagMutated = Buffer.from(originalBytes);
    tagMutated[tagMutated.length - 1] ^= 0x01;
    await fs.promises.writeFile(tamperedTagFile, tagMutated);

    const tagDecRes = runCli([
      "decrypt",
      tamperedTagFile,
      outTagFile,
      "IntegrityPass#1",
    ]);
    assert.equal(tagDecRes.code, 1);
    assert.equal(fs.existsSync(outTagFile), false);
  } finally {
    await fs.promises.rm(dir, { recursive: true, force: true });
  }
});

test("????? ???? ?????? ?? CRYPTOR_PASSWORD ???? ?????? ???? 1", async () => {
  const dir = await resetWorkspace("env-password");
  const inputFile = path.join(dir, "env.txt");
  const encFile = path.join(dir, "env.txt.enc");
  const restoredFile = path.join(dir, "env.restored.txt");
  const expectedText = "?????? ????? ??????";

  try {
    await fs.promises.writeFile(inputFile, expectedText, "utf8");

    const missingPassRes = runCli(["encrypt", inputFile, encFile], {
      CRYPTOR_PASSWORD: undefined,
    });
    assert.equal(missingPassRes.code, 1);

    const envPass = "EnvSecret#2026";
    const encRes = runCli(["encrypt", inputFile, encFile], {
      CRYPTOR_PASSWORD: envPass,
    });
    assert.equal(encRes.code, 0, `??? ??????? ??? CRYPTOR_PASSWORD: ${encRes.stderr}`);

    const decRes = runCli(["decrypt", encFile, restoredFile], {
      CRYPTOR_PASSWORD: envPass,
    });
    assert.equal(decRes.code, 0, `??? ?? ??????? ??? CRYPTOR_PASSWORD: ${decRes.stderr}`);

    const restoredText = await fs.promises.readFile(restoredFile, "utf8");
    assert.equal(restoredText, expectedText);
  } finally {
    await fs.promises.rm(dir, { recursive: true, force: true });
  }
});

test("??? ??????? ??? ??? ????? ???? --overwrite ??????? ??? ?? --overwrite", async () => {
  const dir = await resetWorkspace("overwrite-flag");
  const inputV1 = path.join(dir, "v1.txt");
  const inputV2 = path.join(dir, "v2.txt");
  const encFile = path.join(dir, "out.enc");
  const restoredFile = path.join(dir, "out.restored.txt");

  try {
    await fs.promises.writeFile(inputV1, "??????? ?????", "utf8");
    await fs.promises.writeFile(inputV2, "??????? ?????? ???????", "utf8");

    const firstEnc = runCli(["encrypt", inputV1, encFile, "Pass#2026"]);
    assert.equal(firstEnc.code, 0);

    const blockedEnc = runCli(["encrypt", inputV2, encFile, "Pass#2026"]);
    assert.equal(blockedEnc.code, 1);

    const forcedEnc = runCli(["encrypt", inputV2, encFile, "Pass#2026", "--overwrite"]);
    assert.equal(forcedEnc.code, 0, `??? --overwrite: ${forcedEnc.stderr}`);

    const decRes = runCli(["decrypt", encFile, restoredFile, "Pass#2026"]);
    assert.equal(decRes.code, 0);

    const restoredText = await fs.promises.readFile(restoredFile, "utf8");
    assert.equal(restoredText, "??????? ?????? ???????");
  } finally {
    await fs.promises.rm(dir, { recursive: true, force: true });
  }
});

test("??? ?? ??????? ??? ??? ????? ???? --overwrite ??????? ??? ?? --overwrite", async () => {
  const dir = await resetWorkspace("decrypt-overwrite");
  const inputFile = path.join(dir, "doc.txt");
  const encFile = path.join(dir, "doc.txt.enc");
  const outFile = path.join(dir, "doc.restored.txt");

  try {
    await fs.promises.writeFile(inputFile, "???? ??????", "utf8");
    await fs.promises.writeFile(outFile, "??? ????? ??????", "utf8");

    const encRes = runCli(["encrypt", inputFile, encFile, "DecPass#2026"]);
    assert.equal(encRes.code, 0);

    const blockedDec = runCli(["decrypt", encFile, outFile, "DecPass#2026"]);
    assert.equal(blockedDec.code, 1);
    assert.equal(await fs.promises.readFile(outFile, "utf8"), "??? ????? ??????");

    const forcedDec = runCli(["decrypt", encFile, outFile, "DecPass#2026", "--overwrite"]);
    assert.equal(forcedDec.code, 0, `??? --overwrite ?? decrypt: ${forcedDec.stderr}`);
    assert.equal(await fs.promises.readFile(outFile, "utf8"), "???? ??????");
  } finally {
    await fs.promises.rm(dir, { recursive: true, force: true });
  }
});

test("??????? ?????? ???????? ?????? ?? cryptor.mjs ?? ?????? ??????????", async () => {
  const dir = await resetWorkspace("api-direct");
  const srcDir = path.join(dir, "src");
  const encDir = path.join(dir, "enc");
  const decDir = path.join(dir, "dec");
  const fileA = path.join(dir, "a.txt");
  const encA = path.join(dir, "a.txt.enc");
  const decA = path.join(dir, "a.restored.txt");

  try {
    await fs.promises.writeFile(fileA, "????? ??? API ???????", "utf8");
    await encryptFile(fileA, encA, "ApiPass#2026");
    await assert.rejects(() => encryptFile(fileA, encA, "ApiPass#2026"));
    await encryptFile(fileA, encA, "ApiPass#2026", { overwrite: true });
    await decryptFile(encA, decA, "ApiPass#2026");
    assert.equal(
      await fs.promises.readFile(decA, "utf8"),
      "????? ??? API ???????"
    );

    await fs.promises.mkdir(srcDir, { recursive: true });
    await fs.promises.writeFile(path.join(srcDir, "one.txt"), "1", "utf8");
    await fs.promises.writeFile(path.join(srcDir, "skip.tmp"), "skip", "utf8");

    const progressEvents = [];
    const count = await encryptDirectory(srcDir, encDir, "ApiPass#2026", {
      ignoreExts: [".tmp"],
      onProgress: (ev) => progressEvents.push(ev),
    });
    assert.equal(count, 1);
    assert.equal(progressEvents.length, 1);
    assert.equal(progressEvents[0].percent, 100);

    const restoredCount = await decryptDirectory(encDir, decDir, "ApiPass#2026");
    assert.equal(restoredCount, 1);
    assert.equal(await fs.promises.readFile(path.join(decDir, "one.txt"), "utf8"), "1");
  } finally {
    await fs.promises.rm(dir, { recursive: true, force: true });
  }
});
