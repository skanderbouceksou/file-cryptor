import { runCli } from "./src/cli.mjs";

export {
  encryptFile,
  decryptFile,
  encryptDirectory,
  decryptDirectory,
} from "./src/file-ops.mjs";

await runCli(process.argv.slice(2));
