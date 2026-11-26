import crypto from "node:crypto";

export const MAGIC_HEADER = Buffer.from("DVCR01", "ascii");
export const SALT_LENGTH = 16;
export const IV_LENGTH = 12;
export const AUTH_TAG_LENGTH = 16;
export const KEY_LENGTH = 32;
export const HEADER_LENGTH = MAGIC_HEADER.length + SALT_LENGTH + IV_LENGTH;

export const SCRYPT_OPTIONS = {
  N: 16384,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024,
};

export function deriveKey(password, salt) {
  return crypto.scryptSync(password, salt, KEY_LENGTH, SCRYPT_OPTIONS);
}

export function buildAad(magic, salt, iv) {
  return Buffer.concat([magic, salt, iv]);
}

export async function readHeaderAndTag(fsPromises, filePath, fileSize) {
  const minSize = HEADER_LENGTH + AUTH_TAG_LENGTH;
  if (fileSize < minSize) {
    throw new Error("????? ?????? ???? ?? ???? ???? ?? ???? ??????.");
  }

  const handle = await fsPromises.open(filePath, "r");
  try {
    const header = Buffer.alloc(HEADER_LENGTH);
    await handle.read(header, 0, header.length, 0);

    const magic = header.subarray(0, MAGIC_HEADER.length);
    if (!magic.equals(MAGIC_HEADER)) {
      throw new Error("????? ?? ?????? ????? ?????? ??? ????? ?? ?????.");
    }

    const saltOffset = MAGIC_HEADER.length;
    const ivOffset = saltOffset + SALT_LENGTH;
    const salt = header.subarray(saltOffset, ivOffset);
    const iv = header.subarray(ivOffset, HEADER_LENGTH);

    const authTag = Buffer.alloc(AUTH_TAG_LENGTH);
    await handle.read(authTag, 0, AUTH_TAG_LENGTH, fileSize - AUTH_TAG_LENGTH);

    return { header, salt, iv, authTag };
  } finally {
    await handle.close();
  }
}
