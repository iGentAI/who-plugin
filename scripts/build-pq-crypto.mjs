import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = fileURLToPath(new URL("..", import.meta.url));
const sdk = path.resolve(root, process.argv[2] || "../who-sdk/ts");
const exported = [
  "decryptE2eePayload",
  "decryptRecoveryBundle",
  "deriveRecoveryKeys",
  "deriveSigningPublicKey",
  "encryptE2eePayload",
  "encryptRecoveryBundle",
  "generateRecoveryCode",
  "generateSigningKeypair",
  "generateXWingKeypair",
  "isValidEncryptionPublicKey",
  "isValidSigningPublicKey",
  "openTunnelSecret",
  "sealTunnelSecret",
  "signAliasBinding",
  "signIdentity",
  "signKeyBundle",
  "verifyIdentity",
  "verifySignedAliasBinding",
  "verifySignedKeyBundle",
];

await build({
  stdin: {
    contents: `export { ${exported.join(", ")} } from "./dist/crypto.js";`,
    resolveDir: sdk,
  },
  banner: { js: "// Generated from who-sdk by scripts/build-pq-crypto.mjs." },
  bundle: true,
  format: "esm",
  legalComments: "inline",
  platform: "node",
  target: "node20",
  outfile: path.join(root, "mcp/lib/pq-runtime.mjs"),
});
