# VoxLink.js

A small, dependency-free browser library for peer-to-peer chat and audio/video calls using WebRTC. The first version focuses on **manual pairing with Non-Trickle ICE** and static hosting compatibility.

## Important architecture notes

- The library runs in the browser. It does not require Node.js, PHP, Python, or a backend on the cPanel website.
- The website must be served over HTTPS (or `localhost`) for microphone/camera access.
- Manual pairing exchanges SDP + gathered ICE candidates as JSON text. QR generation is included in the demo through an optional CDN script; the core library has no QR dependency.
- P2P text chat is available after the DataChannel is connected. In this version, "chat before a media call" means create a `chat` pairing first, then initiate an audio/video renegotiation.
- User IDs are local identities, not a global directory. To discover users by ID while they are not already connected, a signaling/directory service is required. That is a future optional adapter, not implemented as a fake serverless feature.
- STUN helps establish direct paths but cannot guarantee connectivity through every NAT/firewall. Configure TURN for reliable connectivity in restrictive networks. TURN relays media when direct P2P is impossible, so it is not strictly direct P2P in those cases.
- Mesh group calls are not implemented in this initial single-peer core. The planned Mesh extension creates one PeerConnection per remote participant and scales poorly as participant count grows.

## Files

```text
src/voxlink.js       Core library
demo/index.html      Static-hosting demo
demo/demo.js         Demo UI logic
tests/identity.test.js  Node built-in tests
```

## Quick start

```html
<script type="module">
  import VoxLink from "./src/voxlink.js";

  const vox = new VoxLink({
    username: "Hossein",
    iceGatheringTimeout: 30000
  });

  vox.on("message", ({ text, from }) => {
    console.log(from.username, text);
  });

  // Initiator: create a text-chat pairing offer.
  const offer = await vox.createInvite({ type: "chat" });
  const offerText = JSON.stringify(offer);
  console.log(offerText); // Send to the other user manually.
</script>
```

### Initiator flow

```js
const offer = await vox.createInvite({ type: "chat" });
// Send JSON.stringify(offer) to the recipient.
// Then paste the recipient's answer:
await vox.applyAnswer(answerObject);
```

### Recipient flow

```js
const answer = await vox.acceptInvite(offerObject);
// Send JSON.stringify(answer) back to the initiator.
```

### Send and receive messages

```js
vox.on("chatReady", () => console.log("P2P chat ready"));
vox.on("message", ({ text, from, timestamp }) => console.log(from, text));
vox.sendMessage("Hello!");
```

### Start media directly

Create an invite with `type: "audio"` or `type: "video"`. The recipient accepts the invite and grants the requested permissions.

### Upgrade an existing chat to a call

1. Initiator calls `const callOffer = await vox.call({ type: "audio" })`.
2. Send `callOffer` to the other peer.
3. Recipient calls `const callAnswer = await vox.acceptCallInvite(callOffer)`.
4. Send the answer back.
5. Initiator calls `await vox.applyCallAnswer(callAnswer)`.

This renegotiation flow is intentionally manual in v0.1.0.

## Events

- `inviteCreated`, `answerCreated`
- `chatReady`, `chatClosed`, `message`, `messageSent`
- `localStream`, `remoteStream`
- `connectionStateChange`, `iceStateChange`, `networkWarning`
- `callInviteCreated`, `callAnswerCreated`, `hangup`

## API

- `new VoxLink(options)`
- `vox.identity`
- `vox.on(name, callback)` → unsubscribe function
- `vox.off(name, callback)`
- `vox.createInvite({ type: "chat" | "audio" | "video" })`
- `vox.acceptInvite(invite, { mediaType? })`
- `vox.applyAnswer(answer)`
- `vox.call({ type: "audio" | "video" })`
- `vox.acceptCallInvite(invite, { mediaType? })`
- `vox.applyCallAnswer(answer)`
- `vox.sendMessage(text)`
- `vox.sendData(data)`
- `vox.setRemoteAudioElement(element)`
- `vox.setRemoteVideoElement(element)`
- `vox.getLocalStream()`, `vox.getRemoteStream()`
- `vox.hangup()`, `vox.destroy()`

## Run tests

Requires Node.js 18+:

```bash
npm test
```

The browser demo can be hosted as static files. For local testing, use any static HTTP server or open it through a localhost development server. Do not use `file://` because ES modules and media permissions may be blocked.

## Security and production checklist

This is an experimental v0.1.0 foundation, not a hardened production messenger. Before production use:
- Add authenticated identity and optional signaling/directory adapter.
- Add invite expiration, replay protection, and user confirmation UI.
- Consider encrypting/signing application-level invitation payloads and validate all incoming message sizes.
- Add rate limiting and abuse controls at any optional signaling service.
- Add TURN configuration and test on mobile carriers, symmetric NATs, and restrictive firewalls.
- Add reconnect/recovery state machine and robust renegotiation collision handling.
- Add QR scanning and a privacy-preserving QR payload format.
- Add multi-peer Mesh manager and group-call tests.
- Implement IndexedDB message history and explicit retention controls if persistence is desired.

## License

MIT
