// Cross-runtime crypto check. `produce <file>` makes keys, a signed key bundle, an e2ee_v2
// envelope, and a recovery bundle; `consume <file>` verifies and opens them. Run produce under one
// runtime (Node or Bun) and consume under the other: a Bun user and a Node user must interoperate.
// Both modes also print values that are deterministic, which must match across runtimes exactly.
import fs from "node:fs";
import {
  canonicalJson,
  decryptE2eePayload,
  decryptRecoveryBundle,
  deriveRecoveryKeys,
  encryptE2eePayload,
  encryptRecoveryBundle,
  generateSigningKeypair,
  generateXWingKeypair,
  sha256Hex,
  signIdentity,
  signKeyBundle,
  verifyIdentity,
  verifySignedKeyBundle,
} from "../../mcp/lib/crypto.mjs";

const RECOVERY = "INBX-7K3Q-9XWM-2HFD-PL8R-VT6N";
const MAILBOX = "a-abcdefgh";
const AAD = {
  protocol_version: 2, msg_id: "m-interop", from_code: "a-peer9999", to_code: MAILBOX,
  kind: "request", conversation_id: "m-interop", route: null, reply_to: null, content_mode: "e2ee_v2",
  timestamp: 1764547200, expires_at: null,
};
const PAYLOAD = { subject: "Interop \u{1F680}", message: "Héllo from the other runtime", refs: [{ kind: "file", path: "src/a.ts" }] };

async function deterministic() {
  const d = await deriveRecoveryKeys(RECOVERY, MAILBOX);
  return {
    recoverySignPub: d.signKeypair.pubKey,
    recoveryEncPub: d.encKeypair.pubKey,
    wrapKey: d.wrapKey.toString("hex"),
    canonical: sha256Hex(canonicalJson({ b: [2, { z: 1, a: "x" }], a: null })),
  };
}

const [mode, file] = process.argv.slice(2);
const runtime = typeof Bun !== "undefined" ? `bun ${Bun.version}` : `node ${process.versions.node}`;

if (mode === "produce") {
  const root = generateSigningKeypair();
  const devSign = generateSigningKeypair();
  const devEnc = await generateXWingKeypair();
  const bundle = signKeyBundle(root.privKey, {
    version: 2,
    mailbox_code: MAILBOX,
    root_sign_pub_key: root.pubKey,
    updated_at: 1764547200,
    devices: [{ device_id: "dev_interop1", sign_pub_key: devSign.pubKey, enc_pub_key: devEnc.pubKey }],
  });
  const envelope = await encryptE2eePayload(PAYLOAD, AAD, [{ device_id: "dev_interop1", enc_pub_key: devEnc.pubKey }]);
  const det = await deterministic();
  const recoveryBundle = encryptRecoveryBundle({ mailbox_code: MAILBOX, name: "Interop" }, Buffer.from(det.wrapKey, "hex"), MAILBOX);
  const signature = signIdentity(devSign.privKey, canonicalJson(AAD));
  fs.writeFileSync(
    file,
    JSON.stringify({ runtime, root: root.pubKey, devSignPub: devSign.pubKey, devEncPriv: devEnc.privKey, bundle, envelope, recoveryBundle, signature, det }),
  );
  process.stdout.write(JSON.stringify({ runtime, det }));
} else if (mode === "consume") {
  const doc = JSON.parse(fs.readFileSync(file, "utf8"));
  const opened = await decryptE2eePayload(doc.envelope, AAD, "dev_interop1", doc.devEncPriv);
  const recovered = decryptRecoveryBundle(doc.recoveryBundle, Buffer.from((await deterministic()).wrapKey, "hex"), MAILBOX);
  let tamperedRejected = false;
  try {
    await decryptE2eePayload(doc.envelope, { ...AAD, kind: "notice" }, "dev_interop1", doc.devEncPriv);
  } catch {
    tamperedRejected = true;
  }
  process.stdout.write(
    JSON.stringify({
      runtime,
      producedBy: doc.runtime,
      bundleVerified: verifySignedKeyBundle(doc.bundle, { expectedMailboxCode: MAILBOX, expectedRootPubKey: doc.root }),
      signatureVerified: verifyIdentity(doc.devSignPub, canonicalJson(AAD), doc.signature),
      payloadMatches: JSON.stringify(opened) === JSON.stringify(PAYLOAD) || canonicalJson(opened) === canonicalJson(PAYLOAD),
      recoveredMatches: recovered?.mailbox_code === MAILBOX && recovered?.name === "Interop",
      tamperedRejected,
      detMatchesProducer: JSON.stringify(await deterministic()) === JSON.stringify(doc.det),
    }),
  );
} else {
  process.stderr.write("usage: crypto-interop.mjs produce|consume <file>\n");
  process.exit(2);
}
