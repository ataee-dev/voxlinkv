# VoxLink 2.1 — Unified Communication SDK

VoxLink uses one JavaScript SDK and two deployment modes.

## 1. Static mode (no backend)
Works on GitHub Pages, Cloudflare Pages, Netlify, ordinary static HTML and any HTTPS static host.
- No server-side account/password, global directory, persistent chat history or online presence.
- Each browser has a local VoxLink identity.
- Users connect by exchanging an invite JSON and answer JSON (copy/paste or your own QR/share UI).
- After connection, the WebRTC data channel supports text and file/image/video/audio transfer.
- Audio/video calls, microphone/camera toggles, screen sharing, and quality profiles are supported.
- A STUN server is configured by default. A TURN server is strongly recommended for reliable connections across strict NAT/firewalls.

### Static quick start
```html
<script type="module">
import VoxLink from "./voxlink.js";
const vox = new VoxLink({ mode: "static", quality: "balanced" });
const invite = await vox.createInvite({ type: "video", videoQuality: "high" });
// send JSON.stringify(invite) to the other person
// receiving side:
const answer = await vox.acceptInvite(inviteFromOtherSide);
// send JSON.stringify(answer) back
// caller:
await vox.applyAnswer(answerFromOtherSide);
vox.on("message", m => console.log(m.text));
vox.sendMessage(null, "سلام");
vox.sendFile(null, fileInput.files[0]);
</script>
```
For chat-only use `{type:"chat"}`. For audio use `{type:"audio"}`.

## 2. Server mode (accounts + directory)
The PHP API enables registration/login, username search, VoxID lookup, contact list, message persistence/history, event polling and file uploads.
1. Upload `server/` to PHP 8.1+ hosting with PDO SQLite and Fileinfo enabled.
2. Make `server/data/` writable by PHP.
3. Set the API URL in SDK:
```js
const vox = new VoxLink({mode:"server", apiUrl:"https://example.com/voxlink/server/api.php"});
await vox.register({username:"hossein",password:"use-a-long-password",displayName:"Hossein"});
await vox.start();
const users = await vox.searchUsers("ali");
await vox.addContact(users[0].id);
await vox.sendMessage(users[0].id,"سلام");
```
Static website can use Server mode too: the frontend remains static; only the API is hosted on PHP/another supported backend. Configure CORS to allow only your frontend domain.

## 3. Quality profiles
`low`, `balanced`, `high`, `ultra`. Configure initial quality with `quality`, change during call with `await vox.changeQuality("high")`. Video profiles request different camera resolutions and set sender bitrate/frame-rate caps. Actual quality depends on camera, browser, bandwidth and device. The browser may not honor every requested value.
- low: 320×240 target, ~250 kbps video cap, 15 fps
- balanced: 640×360 target, ~800 kbps, 24 fps
- high: 1280×720 target, ~1.8 Mbps, 30 fps
- ultra: 1920×1080 target, ~3.5 Mbps, 30 fps
Audio bitrate caps range from 24 to 96 kbps.

## 4. Events
`message`, `messageSent`, `fileIncoming`, `file`, `fileReceived`, `image`, `fileProgress`, `localStream`, `remoteStream`, `connectionStateChange`, `networkWarning`, `typing`, `qualityChanged`, `qualityApplied`, `hangup`, `error`.

## 5. Browser requirements
- Use HTTPS or localhost for microphone, camera and screen capture.
- Modern browser with WebRTC, MediaDevices, RTCPeerConnection, Blob, File, and ES modules.
- Some mobile browsers require a user gesture to start audio playback.
- Static invite exchange uses SDP with gathered ICE candidates. Very large SDP payloads can be inconvenient; QR is not ideal for large payloads, so use copy/share or a signaling service.
- Static mode transfers files over a data channel in chunks. Both users must stay connected while transfer completes.

## 6. Production requirements (important)
This package is a functional starter, not a security-audited public messaging platform:
- Configure a TURN server (coturn or managed TURN) and test on mobile networks and restrictive NATs.
- Restrict CORS to exact trusted origins. Use HTTPS only.
- Add rate limits, email verification, abuse controls, account recovery, privacy/retention policies, database backups and monitoring.
- The sample PHP server uses polling, not WebSocket push. Add WebSocket/SSE for production-scale realtime presence and signaling.
- The PHP demo currently implements persistent text/file messages and user directory. It does not yet provide production-grade server-mode call signaling/ringing, group chats, multi-device synchronization, or end-to-end encryption.
- Uploaded files are stored under `server/data/uploads`. Protect this directory from script execution and ideally serve files through an authenticated download endpoint; do not expose private files as public URLs.
- SQLite is suitable for demos/small deployments. For larger deployments use MySQL/PostgreSQL and a queue/cache layer.
- Static mode is peer-to-peer, not anonymous public matchmaking. It cannot provide global username search, server-stored history, account passwords or guaranteed delivery while the other browser is offline.

## 7. Files
- `voxlink.js` SDK
- `server/api.php` PHP API
- `examples/static.html` static P2P demo
- `examples/server.html` account/server demo
