import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { pipeline } from "node:stream/promises";
import {
  MAGIC_HEADER,
  SALT_LENGTH,
  IV_LENGTH,
  AUTH_TAG_LENGTH,
  HEADER_LENGTH,
  deriveKey,
  buildAad,
  readHeaderAndTag,
} from "./crypto-core.mjs";

async function assertPathType(targetPath, expectedType, label = "??????") {
  let stat;
  try {
    stat = await fs.promises.stat(targetPath);
  } catch {
    throw new Error(`${label} ??? ?????: ${targetPath}`);
  }

  if (expectedType === "file" && !stat.isFile()) {
    throw new Error(`${label} ??? ?? ???? ????? ???? ??????: ${targetPath}`);
  }

  if (expectedType === "directory" && !stat.isDirectory()) {
    throw new Error(`${label} ??? ?? ???? ?????? ???? ?????: ${targetPath}`);
  }

  return stat;
}

async function assertOutputWritable(outputPath, overwrite = false) {
  if (overwrite) {
    return;
  }
  try {
    await fs.promises.access(outputPath, fs.constants.F_OK);
    throw new Error(
      `??? ??????? ????? ?????? (?????? --overwrite ?????????): ${outputPath}`
    );
  } catch (err) {
    if (err && err.code === "ENOENT") {
      return;
    }
    throw err;
  }
}

export async function encryptFile(inputPath, outputPath, password, options = {}) {
  await assertPathType(inputPath, "file", "??? ???????");
  await assertOutputWritable(outputPath, Boolean(options.overwrite));

  const salt = crypto.randomBytes(SALT_LENGTH);
  const iv = crypto.randomBytes(IV_LENGTH);
  const header = buildAad(MAGIC_HEADER, salt, iv);
  const key = deriveKey(password, salt);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(header, { plaintextLength: undefined });

  await fs.promises.mkdir(path.dirname(outputPath), { recursive: true });
  const outStream = fs.createWriteStream(outputPath);

  try {
    await new Promise((resolve, reject) => {
      outStream.write(header, (err) => (err ? reject(err) : resolve()));
    });

    await pipeline(fs.createReadStream(inputPath), cipher, outStream, {
      end: false,
    });

    const authTag = cipher.getAuthTag();
    await new Promise((resolve, reject) => {
      outStream.end(authTag, (err) => (err ? reject(err) : resolve()));
    });
  } catch (err) {
    outStream.destroy();
    await fs.promises.rm(outputPath, { force: true }).catch(() => {});
    throw err;
  }
}

export async function decryptFile(inputPath, outputPath, password, options = {}) {
  const stat = await assertPathType(inputPath, "file", "????? ??????");
  await assertOutputWritable(outputPath, Boolean(options.overwrite));

  const { header, salt, iv, authTag } = await readHeaderAndTag(
    fs.promises,
    inputPath,
    stat.size
  );

  const key = deriveKey(password, salt);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(header, { plaintextLength: undefined });
  decipher.setAuthTag(authTag);

  const cipherStart = HEADER_LENGTH;
  const cipherEndInclusive = stat.size - AUTH_TAG_LENGTH - 1;

  await fs.promises.mkdir(path.dirname(outputPath), { recursive: true });

  const encryptedStream = fs.createReadStream(inputPath, {
    start: cipherStart,
    end: cipherEndInclusive,
  });

  try {
    await pipeline(encryptedStream, decipher, fs.createWriteStream(outputPath));
  } catch (err) {
    await fs.promises.rm(outputPath, { force: true }).catch(() => {});
    throw err;
  }
}

function normalizeList(values = []) {
  return values
    .flatMap((item) => String(item).split(","))
    .map((s) => s.trim())
    .filter(Boolean);
}

function normalizeExtensions(values = []) {
  return new Set(
    normalizeList(values).map((ext) =>
      ext.startsWith(".") ? ext.toLowerCase() : `.${ext.toLowerCase()}`
    )
  );
}

async function collectFiles(currentDir, baseDir, options, outFiles) {
  const ignoredDirs = options.ignoredDirs ?? new Set();
  const ignoredExts = options.ignoredExts ?? new Set();
  const entries = await fs.promises.readdir(currentDir, { withFileTypes: true });

  for (const entry of entries) {
    const srcPath = path.join(currentDir, entry.name);
    const relPath = path.relative(baseDir, srcPath);

    if (entry.isDirectory()) {
      if (ignoredDirs.has(entry.name)) {
        continue;
      }
      await collectFiles(srcPath, baseDir, options, outFiles);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (ignoredExts.has(ext)) {
        continue;
      }
      outFiles.push({ srcPath, relPath });
    }
  }
}

export async function encryptDirectory(srcDir, destDir, password, options = {}) {
  await assertPathType(srcDir, "directory", "???? ???????");

  const normalizedOptions = {
    ignoredDirs: new Set(normalizeList(options.ignoreDirs ?? [])),
    ignoredExts: normalizeExtensions(options.ignoreExts ?? []),
    overwrite: Boolean(options.overwrite),
  };

  const files = [];
  await collectFiles(srcDir, srcDir, normalizedOptions, files);
  const total = files.length;

  let count = 0;
  for (const { srcPath, relPath } of files) {
    const targetFile = path.join(destDir, relPath);
    await encryptFile(srcPath, `${targetFile}.enc`, password, {
      overwrite: normalizedOptions.overwrite,
    });
    count += 1;
    if (typeof options.onProgress === "function") {
      options.onProgress({
        current: count,
        total,
        percent: total > 0 ? Math.round((count / total) * 100) : 100,
        relPath,
      });
    }
  }

  return count;
}

export async function decryptDirectory(srcDir, destDir, password, options = {}) {
  await assertPathType(srcDir, "directory", "???? ??????? ??????");

  const overwrite = Boolean(options.overwrite);
  const files = [];
  await collectFiles(srcDir, srcDir, {}, files);
  const total = files.length;

  let count = 0;
  for (const { srcPath, relPath } of files) {
    if (!srcPath.endsWith(".enc")) {
      throw new Error(`??? ?????? ??? ??? ????? ?? .enc: ${srcPath}`);
    }
    const targetFile = path.join(destDir, relPath);
    const restoredPath = targetFile.slice(0, -4);
    await decryptFile(srcPath, restoredPath, password, { overwrite });
    count += 1;
    if (typeof options.onProgress === "function") {
      options.onProgress({
        current: count,
        total,
        percent: total > 0 ? Math.round((count / total) * 100) : 100,
        relPath,
      });
    }
  }

  return count;
}
