import test from "node:test";
import assert from "node:assert/strict";
import { VoxLink } from "../src/voxlink.js";

test("createIdentity returns an ID and username", () => {
  const identity = VoxLink.createIdentity({ username: "Hossein" });
  assert.match(identity.id, /^VL-[A-F0-9]{16}$/);
  assert.equal(identity.username, "Hossein");
});

test("createIdentity accepts a supplied ID", () => {
  const identity = VoxLink.createIdentity({ userId: "VL-CUSTOM", username: "Test" });
  assert.equal(identity.id, "VL-CUSTOM");
  assert.equal(identity.username, "Test");
});

test("parsePairingData rejects invalid JSON", () => {
  assert.throws(() => VoxLink.parsePairingData("not json"), /Invalid VoxLink pairing data/);
});

test("parsePairingData rejects unsupported payloads", () => {
  assert.throws(() => VoxLink.parsePairingData(JSON.stringify({ v: 9 })), /Unsupported or invalid/);
});

test("parsePairingData accepts a valid-shaped offer", () => {
  const payload = {
    v: 1, kind: "voxlink-pairing", createdAt: Date.now(),
    payload: { type: "chat", from: { id: "VL-1" }, description: { type: "offer", sdp: "v=0\\r\\n" } }
  };
  assert.equal(VoxLink.parsePairingData(JSON.stringify(payload)).payload.type, "chat");
});
