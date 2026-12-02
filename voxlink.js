/*!
 * VoxLink v2.0.0 — Unified peer-to-peer communication library
 * Text chat + Voice/Video calls + File & Image transfer + Screen share
 * E2E optional encryption + Short pairing codes + Optional signaling server (PHP included)
 * Single file, zero dependencies. Works on static hosting (HTML/PHP) via <script src="voxlink.js">
 *
 * USAGE (static site / PHP):
 *   <script src="voxlink.js"></script>
 *   const vl = new VoxLink({ username: 'Ali' });
 *   vl.on('message', m => ...);
 *   await vl.createInvite({ type: 'video' });      // manual pairing (code exchange)
 *   // or with signaling server (voxlink-server.php):
 *   const vl = new VoxLink({ username: 'Ali', signaling: 'voxlink-server.php' });
 *   const users = await vl.searchUsers('sara'); await vl.callUser(users[0], { type: 'video' });
 *
 * EVENTS: message, messageSent, messageAck, messageSeen, peerTyping, peerProfile,
 *   fileProgress, fileReceived, fileSent, fileCancelled, fileError,
 *   chatReady, ready, chatClosed, data, protocolError, securityError,
 *   localStream, remoteStream, connectionStateChange, iceStateChange, networkWarning,
 *   latency, screenShareEnded, screenShareStopped, hangup, peerHangup,
 *   inviteCreated, answerCreated, answerApplied, callInviteCreated, callAnswerCreated,
 *   callStarted, callAnswered, incomingCall, callRejected,
 *   sigOnline, sigOffline, sigError, usersFound, roomCreated, peerJoined, peerLeft
 */
(function (global) {
  'use strict';

  const VERSION = '2.0.0';

  const DEFAULT_ICE_SERVERS = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' }
  ];

  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const te = new TextEncoder();
  const td = new TextDecoder();

  function makeId(prefix = 'VL', size = 8) {
    const bytes = new Uint8Array(size);
    globalThis.crypto.getRandomValues(bytes);
    return `${prefix}-${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase()}`;
  }

  function safeJsonParse(value) {
    try { return JSON.parse(value); } catch { return undefined; }
  }

  /* ---------- base64url (binary-safe) ---------- */
  function bytesToB64(bytes) {
    let bin = '';
    const CH = 0x8000;
    for (let i = 0; i < bytes.length; i += CH) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64ToBytes(str) {
    let s = str.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
    while (s.length % 4) s += '=';
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  /* ---------- gzip helpers (CompressionStream, browser 2022+) ---------- */
  async function gzipBytes(bytes) {
    const cs = new CompressionStream('gzip');
    const writer = cs.writable.getWriter();
    writer.write(bytes);
    writer.close();
    return new Uint8Array(await new Response(cs.readable).arrayBuffer());
  }

  async function gunzipBytes(bytes) {
    const ds = new DecompressionStream('gzip');
    const writer = ds.writable.getWriter();
    writer.write(bytes);
    writer.close();
    return new Uint8Array(await new Response(ds.readable).arrayBuffer());
  }

  /* ---------- pairing validation (v1-compatible) ---------- */
  async function normalizePairingAsync(value, expectedType) {
    let data = value;
    if (typeof value === 'string') {
      const text = value.trim();
      if (text.startsWith('vx2.')) {
        data = safeJsonParse(td.decode(await gunzipBytes(b64ToBytes(text.slice(4)))));
      } else if (text.startsWith('vx1.')) {
        data = safeJsonParse(td.decode(b64ToBytes(text.slice(4))));
      } else {
        data = safeJsonParse(text);
      }
    }
    if (!data || data.v !== 1 || data.kind !== 'voxlink-pairing') {
      throw new Error('Invalid VoxLink pairing data. Make sure the full code was copied.');
    }
    if (expectedType && data.payload?.description?.type !== expectedType) {
      throw new Error(`Expected a ${expectedType} description.`);
    }
    if (!data.payload?.description?.type || !data.payload?.description?.sdp) {
      throw new Error('Pairing payload does not contain a valid WebRTC description.');
    }
    return data;
  }

  function waitForIceGathering(pc, timeoutMs) {
    if (pc.iceGatheringState === 'complete') return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        cleanup();
        reject(new Error('ICE gathering timed out. Try again or configure a TURN server.'));
      }, timeoutMs);
      const onState = () => {
        if (pc.iceGatheringState === 'complete') { cleanup(); resolve(); }
      };
      const cleanup = () => {
        clearTimeout(timer);
        pc.removeEventListener('icegatheringstatechange', onState);
      };
      pc.addEventListener('icegatheringstatechange', onState);
      onState();
    });
  }

  /* ---------- E2E encryption (AES-GCM + PBKDF2) ---------- */
  async function deriveKey(passphrase) {
    const material = await crypto.subtle.importKey('raw', te.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: te.encode('voxlink-e2ee-v2'), iterations: 60000, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptJson(key, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(obj))));
    const out = new Uint8Array(iv.length + cipher.length);
    out.set(iv, 0);
    out.set(cipher, iv.length);
    return bytesToB64(out);
  }

  async function decryptJson(key, b64) {
    const buf = b64ToBytes(b64);
    const iv = buf.subarray(0, 12);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, buf.subarray(12));
    return JSON.parse(td.decode(plain));
  }

  /* =========================================================================
   * VoxLink
   * =======================================================================*/
  class VoxLink {
    #cryptoKeyPromise = null;
    #sendQueue = [];
    #incoming = new Map();
    #outgoing = new Map();
    #pendingIce = [];
    #pingTimer = null;
    #typingSentAt = 0;
    #sig = { url: null, online: false, since: 0, timer: null, polling: false, room: null, peerId: null, pendingIncoming: null };

    constructor(options = {}) {
      if (typeof RTCPeerConnection === 'undefined') {
        throw new Error('VoxLink requires a browser with WebRTC support.');
      }
      this.options = {
        iceServers: options.iceServers ?? DEFAULT_ICE_SERVERS,
        iceGatheringTimeout: options.iceGatheringTimeout ?? 20000,
        dataChannelLabel: options.dataChannelLabel ?? 'voxlink',
        maxMessageLength: options.maxMessageLength ?? 16000,
        chunkSize: options.chunkSize ?? 64 * 1024,
        sendBufferLimit: options.sendBufferLimit ?? 2 * 1024 * 1024,
        lowBufferThreshold: options.lowBufferThreshold ?? 256 * 1024,
        pollInterval: options.pollInterval ?? 2000,
        autoPing: options.autoPing ?? true,
        storage: options.storage ?? true,
        identityStorageKey: options.identityStorageKey ?? 'voxlink.identity.v2',
        passphrase: options.passphrase ?? null,
        signaling: options.signaling ?? null
      };
      this.user = this.#loadIdentity(options);
      this.#cryptoKeyPromise = this.options.passphrase ? deriveKey(this.options.passphrase) : null;

      // connection state
      this.pc = null;
      this.channel = null;
      this.localStream = null;
      this.screenStream = null;
      this.remoteStream = new MediaStream();
      this.role = null;
      this.pendingInvite = null;
      this.pendingMediaType = 'chat';
      this.closed = false;
      this.peerProfile = null;
      this.lastLatency = null;
      this.events = new Map();

      // protocol state
      this.#sendQueue = [];
      this.#incoming = new Map();
      this.#outgoing = new Map();
      this.#pendingIce = [];
      this.#pingTimer = null;
      this.#typingSentAt = 0;

      // signaling state
      this.#sig = { url: null, online: false, since: 0, timer: null, polling: false, room: null, peerId: null, pendingIncoming: null };

      if (this.options.signaling) {
        this.connectSignaling(this.options.signaling).catch(() => {});
      }
    }

    /* ---------------- identity / profile ---------------- */

    #loadIdentity(options) {
      let saved = null;
      if (this.options.storage !== false) {
        saved = safeJsonParse(localStorage.getItem(this.options.identityStorageKey) || 'null');
      }
      const id = options.userId || saved?.id || makeId('VX', 6);
      const username = options.username || saved?.username || `User-${id.slice(-4)}`;
      const avatar = options.avatar ?? saved?.avatar ?? null;
      const identity = { id, username, avatar };
      this.#saveIdentity(identity);
      return identity;
    }

    #saveIdentity(identity) {
      if (this.options.storage === false) return;
      try { localStorage.setItem(this.options.identityStorageKey, JSON.stringify(identity)); } catch {}
    }

    get identity() { return { ...this.user }; }

    get profile() {
      return {
        ...this.user,
        client: 'voxlink',
        version: VERSION,
        enc: !!this.options.passphrase
      };
    }

    setProfile({ username, avatar } = {}) {
      if (username !== undefined) {
        const name = String(username).trim().slice(0, 40);
        if (name) this.user.username = name;
      }
      if (avatar !== undefined) {
        if (avatar === null || avatar === '' || String(avatar).length <= 100000) this.user.avatar = avatar || null;
      }
      this.#saveIdentity(this.user);
      this.#sendFrame({ kind: 'vl-profile', profile: this.profile });
      this.emit('profileUpdated', { identity: this.identity });
      return this.identity;
    }

    setPassphrase(passphrase) {
      this.options.passphrase = passphrase || null;
      this.#cryptoKeyPromise = this.options.passphrase ? deriveKey(this.options.passphrase) : null;
      const ready = this.#cryptoKeyPromise ? this.#cryptoKeyPromise : Promise.resolve();
      return ready.then(() => {
        if (this.channel?.readyState === 'open') this.#sendFrame({ kind: 'vl-profile', profile: this.profile });
      });
    }

    /* ---------------- events ---------------- */

    on(eventName, callback) {
      if (typeof callback !== 'function') throw new TypeError('Event callback must be a function.');
      if (!this.events.has(eventName)) this.events.set(eventName, new Set());
      this.events.get(eventName).add(callback);
      return () => this.off(eventName, callback);
    }

    off(eventName, callback) {
      this.events.get(eventName)?.delete(callback);
    }

    emit(eventName, detail = {}) {
      for (const callback of this.events.get(eventName) || []) {
        try { callback(detail); } catch (error) { queueMicrotask(() => { throw error; }); }
      }
    }

    /* ---------------- state getters ---------------- */

    get connectionState() { return this.pc?.connectionState ?? 'new'; }
    get dataChannelState() { return this.channel?.readyState ?? 'closed'; }
    get isConnected() { return this.channel?.readyState === 'open'; }
    get isSignalingOnline() { return this.#sig.online; }
    get roomCode() { return this.#sig.room; }
    get isEncrypted() { return !!this.options.passphrase; }
    getLocalStream() { return this.localStream; }
    getRemoteStream() { return this.remoteStream; }

    /* ---------------- peer connection ---------------- */

    #createPeer() {
      this.#disposePeer();
      this.closed = false;
      this.remoteStream = new MediaStream();
      const pc = new RTCPeerConnection({ iceServers: this.options.iceServers });
      this.pc = pc;

      pc.addEventListener('icecandidate', (event) => {
        if (event.candidate && this.#sig.online && this.#sig.peerId) {
          this.#sigSend({ to: this.#sig.peerId, kind: 'ice', data: { candidate: event.candidate.toJSON() } }).catch(() => {});
        }
      });

      pc.addEventListener('iceconnectionstatechange', () => {
        this.emit('iceStateChange', { state: pc.iceConnectionState });
        if (['failed', 'disconnected'].includes(pc.iceConnectionState)) {
          this.emit('networkWarning', { state: pc.iceConnectionState });
        }
      });

      pc.addEventListener('connectionstatechange', () => {
        this.emit('connectionStateChange', { state: pc.connectionState });
      });

      pc.addEventListener('track', (event) => {
        const stream = event.streams?.[0];
        if (stream) this.remoteStream = stream;
        else this.remoteStream.addTrack(event.track);
        this.emit('remoteStream', { stream: this.remoteStream, track: event.track });
      });

      pc.addEventListener('datachannel', (event) => this.#attachChannel(event.channel));
      return pc;
    }

    #attachChannel(channel) {
      this.channel = channel;
      channel.binaryType = 'arraybuffer';
      channel.bufferedAmountLowThreshold = this.options.lowBufferThreshold;
      channel.addEventListener('open', () => {
        this.#sendFrame({ kind: 'vl-hello', profile: this.profile });
        this.#flushQueue();
        this.emit('chatReady', { channel });
        this.emit('ready', { identity: this.identity });
        this.#startPing();
      });
      channel.addEventListener('close', () => {
        this.#stopPing();
        this.emit('chatClosed', {});
      });
      channel.addEventListener('bufferedamountlow', () => this.#flushQueue());
      channel.addEventListener('message', (event) => this.#handleFrame(event.data));
    }

    #disposePeer() {
      this.#stopPing();
      if (this.channel) { try { this.channel.close(); } catch {} }
      for (const item of this.#sendQueue) item.resolve?.();
      this.#sendQueue = [];
      for (const [, state] of this.#outgoing) state.cancelled = true;
      this.#outgoing.clear();
      this.#incoming.clear();
      if (this.pc) { try { this.pc.close(); } catch {} }
      this.channel = null;
      this.pc = null;
      this.peerProfile = null;
      this.#pendingIce = [];
    }

    async #getMedia(type) {
      if (type === 'chat') return null;
      if (!navigator.mediaDevices?.getUserMedia) {
        throw new Error('Microphone/camera access is unavailable. Use HTTPS or localhost.');
      }
      const constraints = type === 'video'
        ? { audio: true, video: { width: { ideal: 1280 }, height: { ideal: 720 } } }
        : { audio: true, video: false };
      this.localStream = await navigator.mediaDevices.getUserMedia(constraints);
      for (const track of this.localStream.getTracks()) {
        this.pc.addTrack(track, this.localStream);
      }
      this.emit('localStream', { stream: this.localStream, type });
      return this.localStream;
    }

    #makePayload(type, description, extra = {}) {
      return {
        v: 1,
        kind: 'voxlink-pairing',
        createdAt: Date.now(),
        payload: {
          type,
          from: this.profile,
          description: { type: description.type, sdp: description.sdp },
          ...extra
        }
      };
    }

    async #gatherAndDescribe(description) {
      await this.pc.setLocalDescription(description);
      await waitForIceGathering(this.pc, this.options.iceGatheringTimeout);
      return { type: this.pc.localDescription.type, sdp: this.pc.localDescription.sdp };
    }

    /* ---------------- manual pairing (code exchange, works on pure static sites) ---------------- */

    async createInvite({ type = 'chat' } = {}) {
      if (!['chat', 'audio', 'video'].includes(type)) throw new Error('type must be chat, audio, or video.');
      const pc = this.#createPeer();
      this.role = 'offerer';
      this.pendingMediaType = type;
      this.#attachChannel(pc.createDataChannel(this.options.dataChannelLabel, { ordered: true }));
      await this.#getMedia(type);
      const offer = await pc.createOffer();
      const description = await this.#gatherAndDescribe(offer);
      const payload = this.#makePayload(type, description);
      this.pendingInvite = payload;
      this.emit('inviteCreated', { payload, text: JSON.stringify(payload) });
      return payload;
    }

    async acceptInvite(inviteInput, { mediaType } = {}) {
      const invite = await normalizePairingAsync(inviteInput);
      const type = mediaType || invite.payload.type || 'chat';
      if (!['chat', 'audio', 'video'].includes(type)) throw new Error('Unsupported media type.');
      const pc = this.#createPeer();
      this.role = 'answerer';
      this.pendingMediaType = type;
      await pc.setRemoteDescription(invite.payload.description);
      await this.#getMedia(type);
      const answer = await pc.createAnswer();
      const description = await this.#gatherAndDescribe(answer);
      const payload = this.#makePayload(type, description, { replyTo: invite.payload.from?.id });
      this.pendingInvite = payload;
      this.emit('answerCreated', { payload, text: JSON.stringify(payload) });
      return payload;
    }

    async applyAnswer(answerInput) {
      if (!this.pc || this.role !== 'offerer') throw new Error('Create an invite before applying an answer.');
      const answer = await normalizePairingAsync(answerInput, 'answer');
      await this.pc.setRemoteDescription(answer.payload.description);
      await this.#flushPendingIce();
      this.emit('answerApplied', { from: answer.payload.from });
      return true;
    }

    async encodePairingCode(payload) {
      const bytes = te.encode(JSON.stringify(payload));
      if (typeof CompressionStream === 'function') {
        try { return 'vx2.' + bytesToB64(await gzipBytes(bytes)); } catch {}
      }
      return 'vx1.' + bytesToB64(bytes);
    }

    async decodePairingCode(code) {
      return normalizePairingAsync(code);
    }

    /* ---------------- renegotiation / calls ---------------- */

    async call({ type = 'audio' } = {}) {
      if (!this.pc || this.pc.connectionState === 'closed') {
        return this.createInvite({ type });
      }
      if (!['audio', 'video'].includes(type)) throw new Error('A call must be audio or video.');
      if (this.localStream) {
        const hasVideo = this.localStream.getVideoTracks().length > 0;
        const hasAudio = this.localStream.getAudioTracks().length > 0;
        if ((type === 'video' && hasVideo) || (type === 'audio' && hasAudio)) {
          this.emit('callAlreadyHasMedia', { type });
          return null;
        }
      }
      await this.#getMedia(type);
      return this.#renegotiate(type);
    }

    async acceptCallInvite(inviteInput, { mediaType } = {}) {
      const invite = await normalizePairingAsync(inviteInput);
      if (!this.pc || this.pc.connectionState === 'closed') {
        return this.acceptInvite(invite, { mediaType: mediaType || invite.payload.type });
      }
      await this.pc.setRemoteDescription(invite.payload.description);
      await this.#getMedia(mediaType || invite.payload.type || 'audio');
      const answer = await this.pc.createAnswer();
      const description = await this.#gatherAndDescribe(answer);
      const payload = this.#makePayload(mediaType || invite.payload.type || 'audio', description, {
        replyTo: invite.payload.from?.id,
        renegotiation: true
      });
      this.emit('callAnswerCreated', { payload, text: JSON.stringify(payload) });
      return payload;
    }

    async applyCallAnswer(answerInput) {
      return this.applyAnswer(answerInput);
    }

    async #renegotiate(tag = '') {
      const offer = await this.pc.createOffer();
      if (this.#sig.online && this.#sig.peerId) {
        await this.pc.setLocalDescription(offer);
        const payload = this.#makePayload(this.pendingMediaType, { type: this.pc.localDescription.type, sdp: this.pc.localDescription.sdp }, { renegotiation: true, tag });
        await this.#sigSend({ to: this.#sig.peerId, kind: 'offer', data: payload });
        return payload;
      }
      const description = await this.#gatherAndDescribe(offer);
      const payload = this.#makePayload(this.pendingMediaType, description, { renegotiation: true, tag });
      this.pendingInvite = payload;
      this.emit('callInviteCreated', { payload, text: JSON.stringify(payload), tag });
      return payload;
    }

    async restartIce() {
      if (!this.pc || this.pc.connectionState === 'closed') throw new Error('No active connection.');
      const offer = await this.pc.createOffer({ iceRestart: true });
      if (this.#sig.online && this.#sig.peerId) {
        await this.pc.setLocalDescription(offer);
        const payload = this.#makePayload(this.pendingMediaType, { type: this.pc.localDescription.type, sdp: this.pc.localDescription.sdp }, { iceRestart: true });
        await this.#sigSend({ to: this.#sig.peerId, kind: 'offer', data: payload });
        return payload;
      }
      const description = await this.#gatherAndDescribe(offer);
      const payload = this.#makePayload(this.pendingMediaType, description, { iceRestart: true });
      this.emit('callInviteCreated', { payload, text: JSON.stringify(payload), tag: 'restart' });
      return payload;
    }

    /* ---------------- media controls ---------------- */

    setMicEnabled(enabled) { return this.#setTrackEnabled('audio', enabled); }
    setCameraEnabled(enabled) { return this.#setTrackEnabled('video', enabled); }

    #setTrackEnabled(kind, enabled) {
      const tracks = this.localStream?.getTracks().filter((t) => t.kind === kind) || [];
      tracks.forEach((t) => { t.enabled = !!enabled; });
      return tracks.length > 0;
    }

    async startScreenShare() {
      if (!this.pc || this.pc.connectionState !== 'connected') throw new Error('Connect to a peer first.');
      if (!navigator.mediaDevices?.getDisplayMedia) throw new Error('Screen capture is unavailable in this browser.');
      this.screenStream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
      for (const track of this.screenStream.getTracks()) this.pc.addTrack(track, this.screenStream);
      this.screenStream.getVideoTracks()[0]?.addEventListener('ended', () => this.emit('screenShareEnded', {}));
      this.emit('localStream', { stream: this.screenStream, type: 'screen' });
      return this.#renegotiate('screen');
    }

    stopScreenShare() {
      if (!this.screenStream) return;
      this.screenStream.getTracks().forEach((t) => t.stop());
      this.screenStream = null;
      this.emit('screenShareStopped', {});
    }

    setRemoteAudioElement(element) {
      if (!element) throw new TypeError('An audio element is required.');
      element.autoplay = true;
      element.playsInline = true;
      element.srcObject = this.remoteStream;
      return element.play?.().catch(() => {});
    }

    setRemoteVideoElement(element) {
      if (!element) throw new TypeError('A video element is required.');
      element.autoplay = true;
      element.playsInline = true;
      element.srcObject = this.remoteStream;
      return element.play?.().catch(() => {});
    }

    /* ---------------- data channel protocol ---------------- */

    #sendFrame(obj) {
      this.#enqueueRaw(JSON.stringify(obj));
    }

    #enqueueRaw(data) {
      return new Promise((resolve) => {
        this.#sendQueue.push({ data, resolve });
        this.#flushQueue();
      });
    }

    #flushQueue() {
      const ch = this.channel;
      if (!ch || ch.readyState !== 'open') return;
      while (this.#sendQueue.length) {
        const item = this.#sendQueue[0];
        if (ch.bufferedAmount > this.options.sendBufferLimit) return;
        try {
          ch.send(item.data);
        } catch {
          return;
        }
        this.#sendQueue.shift();
        item.resolve?.();
      }
    }

    #handleFrame(data) {
      if (typeof data === 'string') {
        const msg = safeJsonParse(data);
        if (!msg) { this.emit('protocolError', { data }); return; }
        this.#handleJson(msg).catch((error) => this.emit('protocolError', { error }));
      } else {
        this.#handleBinary(data);
      }
    }

    async #handleJson(msg) {
      switch (msg.kind) {
        case 'vl-hello':
        case 'vl-profile': {
          this.peerProfile = msg.profile || null;
          this.emit('peerProfile', { profile: this.peerProfile });
          if (msg.profile?.enc && !this.options.passphrase) {
            this.emit('securityWarning', { message: 'Peer uses encryption but no passphrase is set.' });
          }
          return;
        }
        case 'vl-msg': {
          let text = msg.text ?? null;
          if (msg.sec) {
            if (!this.#cryptoKeyPromise) {
              this.emit('securityError', { id: msg.id, error: 'Encrypted message received but no passphrase is set.' });
              return;
            }
            try { text = (await decryptJson(await this.#cryptoKeyPromise, msg.sec)).text; }
            catch {
              this.emit('securityError', { id: msg.id, error: 'Decryption failed. Passphrase mismatch?' });
              return;
            }
          }
          const entry = { id: msg.id, cid: msg.cid, text, from: msg.from, timestamp: msg.ts, encrypted: !!msg.sec };
          this.emit('message', entry);
          this.#sendFrame({ kind: 'vl-ack', cid: msg.cid, id: msg.id, status: 'delivered' });
          return;
        }
        case 'vl-ack': {
          this.emit('messageAck', { cid: msg.cid, id: msg.id, status: msg.status || 'delivered' });
          return;
        }
        case 'vl-seen': {
          this.emit('messageSeen', { id: msg.id, cid: msg.cid });
          return;
        }
        case 'vl-typing': {
          this.emit('peerTyping', { until: Date.now() + 2500 });
          return;
        }
        case 'vl-ping': {
          this.#sendFrame({ kind: 'vl-pong', ts: msg.ts });
          return;
        }
        case 'vl-pong': {
          this.lastLatency = Math.max(0, Date.now() - msg.ts);
          this.emit('latency', { ms: this.lastLatency });
          return;
        }
        case 'vl-file': {
          if (msg.t === 'meta') {
            if (!msg.info?.fid || !Number.isFinite(msg.info.size)) return;
            this.#incoming.set(msg.info.fid, { meta: msg.info, chunks: [], received: 0, startedAt: performance.now() });
            this.emit('fileOffered', { fid: msg.info.fid, meta: msg.info });
          } else if (msg.t === 'done') {
            const state = this.#incoming.get(msg.fid);
            if (!state) return;
            this.#incoming.delete(msg.fid);
            const blob = new Blob(state.chunks, { type: state.meta.mime || 'application/octet-stream' });
            this.emit('fileReceived', { fid: msg.fid, blob, url: URL.createObjectURL(blob), ...state.meta, sender: this.peerProfile });
          } else if (msg.t === 'cancel') {
            const state = this.#incoming.get(msg.fid);
            if (state) {
              this.#incoming.delete(msg.fid);
              this.emit('fileCancelled', { fid: msg.fid });
            }
          }
          return;
        }
        case 'voxlink-message': { // v1 compatibility
          this.emit('message', { id: msg.id, text: msg.text, from: msg.from, timestamp: msg.timestamp });
          return;
        }
        default: {
          this.emit('data', { data: msg });
        }
      }
    }

    #handleBinary(buffer) {
      const view = new Uint8Array(buffer);
      if (view.length < 2) return;
      const idLen = view[0];
      if (idLen <= 0 || 1 + idLen > view.length) return;
      const fid = td.decode(view.subarray(1, 1 + idLen));
      const payload = view.subarray(1 + idLen);
      const state = this.#incoming.get(fid);
      if (!state) return;
      state.chunks.push(payload);
      state.received += payload.length;
      const elapsed = (performance.now() - state.startedAt) / 1000;
      this.emit('fileProgress', {
        fid,
        direction: 'in',
        name: state.meta.name,
        bytes: state.received,
        total: state.meta.size,
        percent: Math.min(100, Math.round((state.received / Math.max(state.meta.size, 1)) * 100)),
        speed: state.received / Math.max(elapsed, 0.001)
      });
    }

    /* ---------------- messaging ---------------- */

    sendMessage(text) {
      if (typeof text !== 'string' || !text.trim()) throw new Error('Message cannot be empty.');
      if (text.length > this.options.maxMessageLength) throw new Error('Message is too long.');
      if (!this.channel || this.channel.readyState !== 'open') {
        throw new Error('P2P chat is not connected. Establish a pairing connection first.');
      }
      const base = {
        kind: 'vl-msg',
        id: makeId('MSG', 6),
        cid: makeId('CID', 6),
        from: this.identity,
        ts: Date.now()
      };
      const keyPromise = this.#cryptoKeyPromise;
      if (keyPromise) {
        keyPromise
          .then((key) => encryptJson(key, { text: text.trim() }))
          .then((sec) => this.#sendFrame({ ...base, sec }))
          .catch((error) => this.emit('securityError', { error }));
      } else {
        this.#sendFrame({ ...base, text: text.trim() });
      }
      const message = { id: base.id, cid: base.cid, text: text.trim(), timestamp: base.ts, encrypted: !!keyPromise };
      this.emit('messageSent', message);
      return message.cid;
    }

    sendText(text) { return this.sendMessage(text); }

    markSeen(id, cid) {
      this.#sendFrame({ kind: 'vl-seen', id, cid });
    }

    sendTyping() {
      const now = Date.now();
      if (now - this.#typingSentAt < 1500) return;
      this.#typingSentAt = now;
      this.#sendFrame({ kind: 'vl-typing' });
    }

    sendData(data) {
      if (!this.channel || this.channel.readyState !== 'open') throw new Error('P2P data channel is not open.');
      this.#sendFrame({ kind: 'voxlink-data', data });
    }

    #startPing() {
      if (!this.options.autoPing || this.#pingTimer) return;
      this.#pingTimer = setInterval(() => {
        this.#sendFrame({ kind: 'vl-ping', ts: Date.now() });
      }, 5000);
    }

    #stopPing() {
      if (this.#pingTimer) { clearInterval(this.#pingTimer); this.#pingTimer = null; }
    }

    /* ---------------- file & image transfer ---------------- */

    async sendFile(file, meta = {}) {
      if (!file) throw new TypeError('A File or Blob is required.');
      if (!this.channel || this.channel.readyState !== 'open') {
        throw new Error('P2P connection is not open. Pair first.');
      }
      const fid = makeId('TR', 6);
      const isImage = (file.type || '').startsWith('image/');
      const info = {
        fid,
        name: meta.name || file.name || `file-${fid}`,
        size: file.size,
        mime: meta.mime || file.type || 'application/octet-stream',
        isImage: isImage || !!meta.isImage
      };
      this.#sendFrame({ kind: 'vl-file', t: 'meta', info });
      const state = { info, sent: 0, startedAt: performance.now(), cancelled: false };
      this.#outgoing.set(fid, state);
      const CHUNK = this.options.chunkSize;
      try {
        for (let offset = 0; offset < file.size; offset += CHUNK) {
          if (state.cancelled) throw new Error('Transfer cancelled.');
          if (!this.channel || this.channel.readyState !== 'open') throw new Error('Connection lost.');
          const buf = await file.slice(offset, offset + CHUNK).arrayBuffer();
          await this.#enqueueRaw(this.#frameFileChunk(fid, new Uint8Array(buf)));
          state.sent = Math.min(offset + CHUNK, file.size);
          const elapsed = (performance.now() - state.startedAt) / 1000;
          this.emit('fileProgress', {
            fid,
            direction: 'out',
            name: info.name,
            bytes: state.sent,
            total: info.size,
            percent: Math.min(100, Math.round((state.sent / Math.max(info.size, 1)) * 100)),
            speed: state.sent / Math.max(elapsed, 0.001)
          });
        }
        this.#sendFrame({ kind: 'vl-file', t: 'done', fid });
        this.emit('fileSent', { fid, info });
      } catch (error) {
        this.#sendFrame({ kind: 'vl-file', t: 'cancel', fid });
        this.emit('fileError', { fid, info, error: error.message });
      } finally {
        this.#outgoing.delete(fid);
      }
      return fid;
    }

    sendImage(file) {
      return this.sendFile(file, { isImage: true });
    }

    cancelTransfer(fid) {
      const state = this.#outgoing.get(fid);
      if (state) {
        state.cancelled = true;
        this.#outgoing.delete(fid);
        this.#sendFrame({ kind: 'vl-file', t: 'cancel', fid });
        this.emit('fileCancelled', { fid });
        return true;
      }
      return false;
    }

    #frameFileChunk(fid, bytes) {
      const idBytes = te.encode(fid);
      const frame = new Uint8Array(1 + idBytes.length + bytes.length);
      frame[0] = idBytes.length;
      frame.set(idBytes, 1);
      frame.set(bytes, 1 + idBytes.length);
      return frame;
    }

    revokeUrl(url) {
      try { URL.revokeObjectURL(url); } catch {}
    }

    /* ---------------- signaling server (presence, search, rooms, relay) ---------------- */

    async connectSignaling(signaling) {
      const cfg = typeof signaling === 'string' ? { url: signaling } : (signaling || {});
      const url = cfg.url || this.#sig.url;
      if (!url) throw new Error('Signaling URL is required.');
      if (this.#sig.online && this.#sig.url === url) return true;
      this.#sig.url = url;
      if (cfg.pollInterval) this.options.pollInterval = cfg.pollInterval;
      const res = await this.#sigPost('register', { user: { id: this.user.id, username: this.user.username, avatar: this.user.avatar } });
      if (!res.ok) throw new Error(res.error || 'Signaling register failed.');
      this.#sig.online = true;
      this.#sig.since = 0;
      this.emit('sigOnline', { url });
      this.#sigPollLoop();
      return true;
    }

    async disconnectSignaling() {
      if (!this.#sig.online) return;
      this.#sig.online = false;
      if (this.#sig.timer) { clearTimeout(this.#sig.timer); this.#sig.timer = null; }
      const room = this.#sig.room;
      this.#sig.room = null;
      this.#sigPost('room_leave', { code: room }).catch(() => {});
      this.#sigPost('unregister', {}).catch(() => {});
      this.emit('sigOffline', {});
    }

    async searchUsers(query = '') {
      if (!this.#sig.online) throw new Error('Signaling is offline.');
      const res = await this.#sigPost('search', { q: String(query || '').trim() });
      if (!res.ok) throw new Error(res.error || 'Search failed.');
      const users = res.users || [];
      this.emit('usersFound', { users, query });
      return users;
    }

    listOnlineUsers() { return this.searchUsers(''); }

    async createRoom({ type = 'chat' } = {}) {
      if (!this.#sig.online) throw new Error('Signaling is offline.');
      if (!['chat', 'audio', 'video'].includes(type)) throw new Error('Room type must be chat, audio, or video.');
      const res = await this.#sigPost('room_create', { type });
      if (!res.ok) throw new Error(res.error || 'Room creation failed.');
      this.#sig.room = res.code;
      this.emit('roomCreated', { code: res.code, type });
      return res.code;
    }

    async joinRoom(code) {
      if (!this.#sig.online) throw new Error('Signaling is offline.');
      const clean = String(code || '').trim().toUpperCase();
      if (!clean) throw new Error('Room code is required.');
      const res = await this.#sigPost('room_join', { code: clean });
      if (!res.ok) throw new Error(res.error || 'Room not found.');
      this.#sig.room = res.code;
      this.emit('roomJoined', { code: res.code, type: res.type, peers: res.peers || [] });
      for (const peer of res.peers || []) this.emit('peerJoined', { user: peer, room: res.code });
      return res;
    }

    async leaveRoom() {
      if (!this.#sig.room) return;
      const room = this.#sig.room;
      this.#sig.room = null;
      await this.#sigPost('room_leave', { code: room }).catch(() => {});
      this.emit('roomLeft', { code: room });
    }

    async callUser(userOrId, { type = 'audio' } = {}) {
      if (!this.#sig.online) throw new Error('Signaling is offline.');
      const to = typeof userOrId === 'string' ? userOrId : userOrId?.id;
      if (!to) throw new Error('Target user is required.');
      if (!['chat', 'audio', 'video'].includes(type)) throw new Error('type must be chat, audio, or video.');
      this.#sig.peerId = to;
      this.role = 'offerer';
      this.pendingMediaType = type;
      const pc = this.#createPeer();
      this.#attachChannel(pc.createDataChannel(this.options.dataChannelLabel, { ordered: true }));
      await this.#getMedia(type);
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer); // trickle ICE via signaling
      const payload = this.#makePayload(type, { type: pc.localDescription.type, sdp: pc.localDescription.sdp });
      this.pendingInvite = payload;
      await this.#sigSend({ to, kind: 'offer', data: payload });
      this.emit('callStarted', { to, type, payload });
      return payload;
    }

    async acceptIncomingCall({ mediaType } = {}) {
      const pending = this.#sig.pendingIncoming;
      if (!pending) throw new Error('No incoming call to accept.');
      this.#sig.pendingIncoming = null;
      this.#sig.peerId = pending.from;
      const type = mediaType || pending.payload?.payload?.type || 'audio';
      if (!['chat', 'audio', 'video'].includes(type)) throw new Error('Unsupported media type.');
      const pc = this.#createPeer();
      this.role = 'answerer';
      this.pendingMediaType = type;
      await pc.setRemoteDescription(pending.payload.payload.description);
      await this.#flushPendingIce();
      await this.#getMedia(type);
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      const payload = this.#makePayload(type, { type: pc.localDescription.type, sdp: pc.localDescription.sdp }, { replyTo: pending.from });
      await this.#sigSend({ to: pending.from, kind: 'answer', data: payload });
      this.emit('answerCreated', { payload, text: JSON.stringify(payload) });
      this.emit('callAccepted', { from: pending.from, type });
      return payload;
    }

    async rejectIncomingCall() {
      const pending = this.#sig.pendingIncoming;
      if (!pending) return false;
      this.#sig.pendingIncoming = null;
      await this.#sigSend({ to: pending.from, kind: 'reject', data: {} }).catch(() => {});
      this.emit('callRejected', { from: pending.from, outgoing: false });
      return true;
    }

    async #sigPost(action, body = {}) {
      if (!this.#sig.url) throw new Error('Signaling URL is not configured.');
      const res = await fetch(this.#sig.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, id: this.user.id, ...body })
      });
      if (!res.ok) throw new Error(`Signaling HTTP ${res.status}`);
      return res.json();
    }

    async #sigSend(message) {
      return this.#sigPost('send', message);
    }

    #sigPollLoop() {
      if (this.#sig.polling || !this.#sig.online) return;
      this.#sig.polling = true;
      const tick = async () => {
        if (!this.#sig.online) { this.#sig.polling = false; return; }
        try {
          const res = await this.#sigPost('poll', { since: this.#sig.since });
          if (!this.#sig.online) { this.#sig.polling = false; return; }
          if (!res.ok) throw new Error(res.error || 'poll failed');
          for (const ev of res.events || []) {
            this.#sig.since = Math.max(this.#sig.since, ev.eid || 0);
            try { await this.#handleSigEvent(ev); }
            catch (error) { this.emit('protocolError', { error }); }
          }
          if (res.room) this.#sig.room = res.room.code;
          this.#sig.timer = setTimeout(tick, this.options.pollInterval);
        } catch (error) {
          if (!this.#sig.online) { this.#sig.polling = false; return; }
          this.emit('sigError', { error: error.message });
          this.#sig.timer = setTimeout(tick, Math.max(this.options.pollInterval * 3, 6000));
        }
      };
      tick();
    }

    async #handleSigEvent(ev) {
      switch (ev.kind) {
        case 'offer': {
          const samePeer = this.pc && this.pc.connectionState !== 'closed' && this.#sig.peerId === ev.from;
          if (samePeer) {
            // renegotiation (screen share / ice restart / media upgrade)
            await this.pc.setRemoteDescription(ev.data.payload.description);
            await this.#flushPendingIce();
            const answer = await this.pc.createAnswer();
            await this.pc.setLocalDescription(answer);
            const payload = this.#makePayload(this.pendingMediaType, { type: this.pc.localDescription.type, sdp: this.pc.localDescription.sdp }, { renegotiation: true });
            await this.#sigSend({ to: ev.from, kind: 'answer', data: payload });
            this.emit('callAnswerCreated', { payload, text: JSON.stringify(payload) });
            return;
          }
          this.#sig.pendingIncoming = { from: ev.from, payload: ev.data, user: ev.fromUser };
          this.emit('incomingCall', { from: ev.from, user: ev.fromUser, type: ev.data?.payload?.type, payload: ev.data });
          return;
        }
        case 'answer': {
          if (!this.pc || this.pc.connectionState === 'closed') return;
          await this.pc.setRemoteDescription(ev.data.payload.description);
          await this.#flushPendingIce();
          this.emit('answerApplied', { from: ev.data.payload?.from });
          this.emit('callAnswered', { from: ev.from });
          return;
        }
        case 'ice': {
          if (ev.data?.candidate) await this.#addRemoteIce(ev.data.candidate);
          return;
        }
        case 'reject': {
          this.emit('callRejected', { from: ev.from, outgoing: true });
          return;
        }
        case 'hangup': {
          this.emit('peerHangup', { from: ev.from });
          await this.hangup();
          return;
        }
        case 'peer-joined': {
          this.emit('peerJoined', { user: ev.fromUser, room: (ev.data && ev.data.code) || this.#sig.room });
          return;
        }
        case 'peer-left': {
          this.emit('peerLeft', { id: ev.from });
          return;
        }
        default: {
          this.emit('data', { data: ev });
        }
      }
    }

    async #addRemoteIce(candidate) {
      if (this.pc?.remoteDescription) {
        try { await this.pc.addIceCandidate(candidate); } catch {}
      } else {
        this.#pendingIce.push(candidate);
      }
    }

    async #flushPendingIce() {
      const list = this.#pendingIce;
      this.#pendingIce = [];
      for (const c of list) {
        try { await this.pc?.addIceCandidate(c); } catch {}
      }
    }

    /* ---------------- hangup / destroy ---------------- */

    async hangup() {
      if (this.#sig.online && this.#sig.peerId) {
        await this.#sigSend({ to: this.#sig.peerId, kind: 'hangup', data: {} }).catch(() => {});
      }
      this.localStream?.getTracks().forEach((track) => track.stop());
      this.localStream = null;
      this.screenStream?.getTracks().forEach((track) => track.stop());
      this.screenStream = null;
      this.#disposePeer();
      this.remoteStream = new MediaStream();
      this.role = null;
      this.pendingInvite = null;
      this.#sig.peerId = null;
      this.#sig.pendingIncoming = null;
      this.emit('hangup', {});
    }

    async destroy() {
      await this.disconnectSignaling().catch(() => {});
      await this.hangup().catch(() => {});
      this.events.clear();
      this.closed = true;
    }

    /* ---------------- static helpers ---------------- */

    static async parsePairingData(value) { return normalizePairingAsync(value); }
    static async decodePairingCode(code) { return normalizePairingAsync(code); }
    static createIdentity({ username, userId } = {}) {
      return { id: userId || makeId('VX', 6), username: username || 'Guest' };
    }
    static get version() { return VERSION; }
  }

  VoxLink.VoxLink = VoxLink;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = VoxLink;
  }
  global.VoxLink = VoxLink;
})(typeof globalThis !== 'undefined' ? globalThis : this);
