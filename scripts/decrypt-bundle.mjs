import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const [mode, inputPath, outputPath] = process.argv.slice(2);
const hexKey = (process.env.RELEASE_KEY || "").trim();

if (!["encrypt", "decrypt"].includes(mode) || !inputPath || !outputPath) {
  console.error("Usage: node decrypt-bundle.mjs <encrypt|decrypt> <input> <output>");
  process.exit(1);
}

if (!/^[0-9a-fA-F]{64}$/.test(hexKey)) {
  console.error("RELEASE_KEY must be a 64-character hex string (32 bytes)");
  process.exit(1);
}

const key = Buffer.from(hexKey, "hex");

if (mode === "decrypt") {
  const envelope = JSON.parse(fs.readFileSync(inputPath, "utf8"));
  if (envelope.v !== 1 || envelope.alg !== "aes-256-gcm") {
    throw new Error("Unsupported encrypted bundle envelope");
  }
  const iv = Buffer.from(envelope.iv, "base64");
  const tag = Buffer.from(envelope.tag, "base64");
  const ciphertext = Buffer.from(envelope.data, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  const payload = JSON.parse(plaintext);
  fs.mkdirSync(outputPath, { recursive: true });
  for (const [name, content] of Object.entries(payload)) {
    if (name.includes("..") || name.includes("/") || name.includes("\\")) {
      throw new Error(`Invalid filename in payload: ${name}`);
    }
    fs.writeFileSync(path.join(outputPath, name), content, "utf8");
  }
  console.log(`Decrypted ${Object.keys(payload).length} files into ${outputPath}`);
} else {
  console.error("Only decrypt mode is supported in this repo.");
  process.exit(1);
}
