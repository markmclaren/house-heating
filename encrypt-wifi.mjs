import { readFileSync, writeFileSync } from "node:fs";
import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from "node:crypto";

const passphrase = readFileSync(".passphrase.local", "utf8").trim();
const manifest = JSON.parse(readFileSync("downloads/manifest.json", "utf8"));
const verifier = Buffer.from(manifest.verifier_b64, "base64");
const iterations = manifest.iterations;

if (!passphrase || !Number.isInteger(iterations) || iterations < 100000 || iterations > 5000000) {
  throw new Error("Missing passphrase or invalid manifest iteration count.");
}
if (verifier.length < 57 || verifier.subarray(0, 5).toString("hex") !== "5257454201") {
  throw new Error("Invalid manifest verifier envelope.");
}

const verifierIterations = verifier.readUInt32BE(8);
if (verifierIterations < 100000 || verifierIterations > 5000000) {
  throw new Error("Invalid verifier iteration count.");
}
const verifierKey = pbkdf2Sync(passphrase, verifier.subarray(12, 28), verifierIterations, 32, "sha256");
const decipher = createDecipheriv("aes-256-gcm", verifierKey, verifier.subarray(28, 40));
decipher.setAuthTag(verifier.subarray(-16));
const verified = Buffer.concat([decipher.update(verifier.subarray(40, -16)), decipher.final()]);
if (verified.toString("utf8") !== "HOUSE-HEATING-UNLOCK-OK-v1") {
  throw new Error("Passphrase does not match the portal verifier.");
}

const image = readFileSync("WiFi.jpeg");
const salt = randomBytes(16);
const iv = randomBytes(12);
const key = pbkdf2Sync(passphrase, salt, iterations, 32, "sha256");
const cipher = createCipheriv("aes-256-gcm", key, iv);
const header = Buffer.alloc(40);
header.write("RWEB");
header[4] = 1;
header.writeUInt32BE(iterations, 8);
salt.copy(header, 12);
iv.copy(header, 28);
const encrypted = Buffer.concat([header, cipher.update(image), cipher.final(), cipher.getAuthTag()]);
writeFileSync("downloads/wifi.jpeg.enc", encrypted);
console.log("Encrypted Wi-Fi image written to downloads/wifi.jpeg.enc.");
