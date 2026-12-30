import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { createVerifyCryptosuite } from "@digitalbazaar/eddsa-jcs-2022-cryptosuite";
import {
  createFetchReader,
  isSocialProfileCredential,
  socialAccountOf,
  verifyDomainLinkageResource,
  verifySocialCredentialEvidence,
} from "@gonz0/did-linkage";
import { createNodeCryptoEd25519JwsVerifier } from "@gonz0/did-linkage/node-crypto";
import { createOpenPgpClearsignedVerifier } from "@gonz0/did-linkage/openpgp";
import { resolveDIDFromLog } from "didwebvh-ts";
import jsigs from "jsonld-signatures";
import * as openpgp from "openpgp";

const ROOT_DIR = import.meta.dirname;
const NOW_MS = Date.now();
const NOW_DATE = new Date(NOW_MS);
const MULTIKEY_CTX = "https://w3id.org/security/multikey/v1";

const config = JSON.parse(
  await readFile(path.join(ROOT_DIR, "trust-root.json"), "utf8"),
);

function assertFutureIso(value, label) {
  assert.ok(
    Date.parse(value) > NOW_MS,
    `${label} is invalid or expired (${String(value)})`,
  );
}

function assertNotFutureIso(value, label) {
  assert.ok(
    Date.parse(value) <= NOW_MS,
    `${label} is invalid or in the future (${String(value)})`,
  );
}

function matchesValue(field, expected) {
  return Array.isArray(field) ? field.includes(expected) : field === expected;
}

function createDidDocumentLoader(didDoc) {
  return async (url) => {
    if (url === didDoc.id) {
      return { document: didDoc, documentUrl: url };
    }
    const method = didDoc.verificationMethod.find((m) => m.id === url);
    if (method) {
      return {
        document: { "@context": MULTIKEY_CTX, ...method },
        documentUrl: url,
      };
    }
    throw new Error(`Unexpected documentLoader URL: ${url}`);
  };
}

async function verifyEddsaJcs2022(doc, didDoc, label) {
  const { verified } = await jsigs.verify(structuredClone(doc), {
    suite: new DataIntegrityProof({ cryptosuite: createVerifyCryptosuite() }),
    purpose: new jsigs.purposes.AssertionProofPurpose(),
    documentLoader: createDidDocumentLoader(didDoc),
  });
  assert.equal(verified, true, `${label} eddsa-jcs-2022 verification failed`);
}

function assertUnrevoked(bitstring, rawIndex, label) {
  const index = Number.parseInt(rawIndex, 10);
  assert.ok(
    index >= 0 && index < bitstring.length * 8,
    `${label} index bounds`,
  );
  const revoked =
    (bitstring[Math.floor(index / 8)] & (1 << (7 - (index % 8)))) !== 0;
  assert.equal(revoked, false, `${label} credential is revoked`);
}

async function verifyClearsigned(raw, publicKey, label) {
  const message = await openpgp.readCleartextMessage({ cleartextMessage: raw });
  const result = await openpgp.verify({
    message,
    verificationKeys: publicKey,
    date: NOW_DATE,
  });
  assert.ok(result.signatures.length > 0, `${label} missing PGP signature`);
  for (const sig of result.signatures) {
    await sig.verified;
  }
  return message.getText();
}

function createMirrorEvidenceReader(armoredKey, rawSignatures, pgpKeyUrl) {
  const fetchReader = createFetchReader(fetch, { timeoutMs: 10_000 });
  const sigPrefix = `${config.trustBaseUrl}/signatures/`;
  return async (url) => {
    if (url === pgpKeyUrl) {
      return { kind: "ok", text: armoredKey };
    }
    if (url.startsWith(sigPrefix)) {
      const relPath = url.slice(sigPrefix.length);
      const raw = rawSignatures.get(relPath);
      if (raw === undefined) {
        return { kind: "failed", cause: `Missing local signature: ${relPath}` };
      }
      return { kind: "ok", text: raw };
    }
    return fetchReader(url);
  };
}

async function verifyDidLog() {
  const raw = (
    await readFile(path.join(ROOT_DIR, ".well-known", "did.jsonl"), "utf8")
  ).replace(/\r\n/g, "\n");
  const entries = raw
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  const { didDocument, didDocumentMetadata, didResolutionMetadata } =
    await resolveDIDFromLog(entries, { scid: config.didScid });
  assert.equal(didResolutionMetadata.error, undefined, "did:webvh failed");
  assert.notEqual(didDocumentMetadata.deactivated, true, "DID is deactivated");
  assert.equal(didDocumentMetadata.scid, config.didScid, "SCID mismatch");
  assert.equal(didDocument.id, config.didId, "DID mismatch");
  assert.ok(
    Array.isArray(didDocument.service) &&
      didDocument.service.some(
        (s) =>
          matchesValue(s.type, "LinkedDomains") &&
          matchesValue(s.serviceEndpoint, config.trustBaseUrl),
      ),
    `DID document missing LinkedDomains service for ${config.trustBaseUrl}`,
  );
  return didDocument;
}

async function verifyDidConfig(verifyJws) {
  const doc = JSON.parse(
    await readFile(
      path.join(ROOT_DIR, ".well-known", "did-configuration.json"),
      "utf8",
    ),
  );
  const outcome = await verifyDomainLinkageResource(doc, config.didId, {
    origin: config.trustBaseUrl,
    verifyJws,
    now: NOW_DATE,
  });
  assert.equal(
    outcome.kind,
    "linked",
    `did-configuration.json verification failed: ${JSON.stringify(outcome)}`,
  );
}

async function verifyStatusLists(didDoc) {
  const statusDir = path.join(ROOT_DIR, "status");
  const entries = (await readdir(statusDir, { withFileTypes: true }))
    .filter((e) => e.isFile() && /^[1-9][0-9]*$/.test(e.name))
    .sort((a, b) => Number(a.name) - Number(b.name));
  const statusMap = new Map();
  for (const entry of entries) {
    const label = `status/${entry.name}`;
    const doc = JSON.parse(
      await readFile(path.join(statusDir, entry.name), "utf8"),
    );
    const expectedId = `${config.trustBaseUrl}/${label}`;
    assert.equal(doc.id, expectedId, `${label} id`);
    assert.equal(doc.issuer, config.didId, `${label} issuer`);
    assert.equal(
      doc.credentialSubject.statusPurpose,
      "revocation",
      `${label} statusPurpose`,
    );
    assertFutureIso(doc.validUntil, `${label} validUntil`);
    const bitstring = gunzipSync(
      Buffer.from(doc.credentialSubject.encodedList.slice(1), "base64url"),
    );
    await verifyEddsaJcs2022(doc, didDoc, label);
    statusMap.set(expectedId, bitstring);
  }
  return statusMap;
}

async function verifyPgpArtifacts() {
  const armoredKey = await readFile(
    path.join(ROOT_DIR, ".well-known", "pgp-key.txt"),
    "utf8",
  );
  const publicKey = await openpgp.readKey({ armoredKey });
  assert.equal(
    publicKey.getFingerprint().trim().toUpperCase(),
    config.pgpPrimaryFingerprint,
    "pgp-key.txt fingerprint mismatch",
  );
  const exp = await publicKey.getExpirationTime();
  assert.ok(
    exp instanceof Date && exp.getTime() > NOW_MS,
    "PGP key is expired",
  );
  await publicKey.verifyPrimaryKey(NOW_DATE);
  await publicKey.getEncryptionKey(undefined, NOW_DATE);

  const secText = await verifyClearsigned(
    await readFile(path.join(ROOT_DIR, ".well-known", "security.txt"), "utf8"),
    publicKey,
    ".well-known/security.txt",
  );
  const secLines = secText
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim());
  const expiresLine = secLines.find((l) => l.startsWith("Expires:"));
  assert.notEqual(expiresLine, undefined, "security.txt missing Expires");
  assertFutureIso(
    expiresLine.slice("Expires:".length).trim(),
    "security.txt Expires",
  );
  assert.ok(
    secLines.includes(
      `Canonical: ${config.trustBaseUrl}/.well-known/security.txt`,
    ),
    "security.txt Canonical mismatch",
  );
  assert.ok(
    secLines.includes(
      `Encryption: ${config.trustBaseUrl}/.well-known/pgp-key.txt`,
    ),
    "security.txt Encryption mismatch",
  );

  const sigDir = path.join(ROOT_DIR, "signatures");
  const files = (await readdir(sigDir, { withFileTypes: true }))
    .filter((e) => e.isFile() && e.name.endsWith(".asc"))
    .map((e) => e.name)
    .sort((a, b) => a.localeCompare(b));
  const rawSignatures = new Map();
  for (const name of files) {
    const raw = await readFile(path.join(sigDir, name), "utf8");
    await verifyClearsigned(raw, publicKey, `signatures/${name}`);
    rawSignatures.set(name, raw);
  }
  return { armoredKey, rawSignatures };
}

async function verifyWhoisVp(didDoc, verifyJws, statusMap, pgpArtifacts) {
  const doc = JSON.parse(
    await readFile(path.join(ROOT_DIR, "whois.vp"), "utf8"),
  );
  assert.equal(doc.holder, config.didId, "whois.vp holder");
  assert.ok(doc.verifiableCredential.length > 0, "whois.vp credentials");
  await verifyEddsaJcs2022(doc, didDoc, "whois.vp");
  assertFutureIso(doc.proof.expires, "whois.vp proof.expires");

  const verifyClearsignedPgp = createOpenPgpClearsignedVerifier({
    date: NOW_DATE,
  });

  for (const [i, vc] of doc.verifiableCredential.entries()) {
    const label = `whois.vp verifiableCredential[${i}]`;
    assert.equal(vc.issuer, config.didId, `${label} issuer`);
    assertNotFutureIso(vc.validFrom, `${label} validFrom`);
    assertFutureIso(vc.validUntil, `${label} validUntil`);
    await verifyEddsaJcs2022(vc, didDoc, label);
    if (vc.proof.expires !== undefined) {
      assertFutureIso(vc.proof.expires, `${label} proof.expires`);
    }
    if (vc.credentialStatus !== undefined) {
      assert.equal(
        vc.credentialStatus.statusPurpose,
        "revocation",
        `${label} statusPurpose`,
      );
      const bitstring = statusMap.get(vc.credentialStatus.statusListCredential);
      assert.ok(bitstring, `${label} references unknown status list`);
      assertUnrevoked(bitstring, vc.credentialStatus.statusListIndex, label);
    }

    if (vc.type.includes("DomainLinkageCredential")) {
      assert.equal(vc.credentialSubject.id, config.didId, `${label} id`);
      assert.equal(
        vc.credentialSubject.origin,
        config.trustBaseUrl,
        `${label} origin`,
      );
    } else if (isSocialProfileCredential(vc)) {
      const result = await verifySocialCredentialEvidence(vc, config.didId, {
        read: createMirrorEvidenceReader(
          pgpArtifacts.armoredKey,
          pgpArtifacts.rawSignatures,
          socialAccountOf(vc.credentialSubject).url,
        ),
        verifyJws,
        verifyClearsigned: verifyClearsignedPgp,
      });
      assert.equal(
        result.kind,
        "verified",
        `${label} social proof verification failed: ${JSON.stringify(result)}`,
      );
    }
  }
  return doc.verifiableCredential.length;
}

console.log("1/5 Verifying did:webvh log (.well-known/did.jsonl)...");
const didDoc = await verifyDidLog();
const verifyJws = createNodeCryptoEd25519JwsVerifier(didDoc);

console.log(
  "2/5 Verifying domain linkage (.well-known/did-configuration.json)...",
);
await verifyDidConfig(verifyJws);

console.log("3/5 Verifying Bitstring Status Lists under status/...");
const statusMap = await verifyStatusLists(didDoc);

console.log("4/5 Verifying PGP public key, security.txt, and signatures/...");
const pgpArtifacts = await verifyPgpArtifacts();

console.log(
  "5/5 Verifying whois.vp proofs, revocation status, and social evidence...",
);
const credentialCount = await verifyWhoisVp(
  didDoc,
  verifyJws,
  statusMap,
  pgpArtifacts,
);

console.log(
  `Cryptography OK (${config.didId}, ${statusMap.size} status list(s), ${pgpArtifacts.rawSignatures.size} PGP signature(s), ${credentialCount} credential(s)).`,
);
