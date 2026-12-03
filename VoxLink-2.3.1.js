/*!
 * VoxLink v2.2.1 — Pre-negotiated media channels + ICE hardening
 * Text chat + optional mic/camera + standalone screen share + adaptive media controls
 * Optional passphrase encryption + compressed pairing codes + optional signaling server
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
 *   callStarted, callAnswered, incomingCall, callRejected, screenShareStarted, remoteScreenShareStarted,
 *   sigOnline, sigOffline, sigError, usersFound, roomCreated, peerJoined, peerLeft
 */
(function (global) {
  'use strict';

  const VERSION = '2.3.1';

  const DEFAULT_ICE_SERVERS = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' }
  ];

  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const QUALITY_PRESETS = Object.freeze({
    auto:     { width: 1280, height: 720, frameRate: 30, maxBitrate: 1800000 },
    low:      { width: 426,  height: 240, frameRate: 15, maxBitrate: 180000 },
    balanced: { width: 640,  height: 360, frameRate: 24, maxBitrate: 500000 },
    high:     { width: 1280, height: 720, frameRate: 30, maxBitrate: 1500000 },
    ultra:    { width: 1920, height: 1080, frameRate: 30, maxBitrate: 3500000 }
  });

  function assertBrowserFeature(condition, message) {
    if (!condition) throw new Error(message);
  }

  function isSecureMediaContext() {
    return typeof window === 'undefined' || window.isSecureContext || location.hostname === 'localhost' || location.hostname === '127.0.0.1';
  }

  function mediaErrorMessage(error, kind = 'media') {
    const name = error?.name || '';
    if (name === 'NotAllowedError' || name === 'PermissionDeniedError') return `Permission to access ${kind} was denied. Allow access in browser settings and try again.`;
    if (name === 'NotFoundError' || name === 'DevicesNotFoundError') return `No compatible ${kind} device was found.`;
    if (name === 'NotReadableError' || name === 'TrackStartError') return `${kind} is busy or cannot be started. Close other apps using it and retry.`;
    if (name === 'OverconstrainedError') return `The requested ${kind} settings are not supported by this device.`;
    if (name === 'AbortError') return `Access to ${kind} was interrupted. Try again.`;
    return error?.message || `Unable to access ${kind}.`;
  }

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
        reject(new Error('ICE gathering پس از پایان مهلت کامل نشد. بررسی کنید هر دو دستگاه TURN معتبر داشته باشند، دامنه Metered و API Key درست باشد و شبکه پورت‌های TURN را مسدود نکرده باشد. در شبکه‌های مختلف لازم نیست Wi-Fi یکسان باشد. پس از ساخت Credential جدید، تا حدود ۲ دقیقه برای انتشار آن در شبکه Metered صبر کنید و دوباره کد دعوت بسازید.'));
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
    #messageSends = new Map();
    #pendingIce = [];
    #pingTimer = null;
    #typingSentAt = 0;
    #negotiationQueue = Promise.resolve();
    #mediaRoles = new WeakMap();
    #mediaSenders = new Map();
    #remoteScreenStreamIds = new Set();
    #remoteTrackStreams = new Map();
    #statsTimer = null;
    #lastStatsSample = null;
    #sig = { url: null, online: false, since: 0, timer: null, polling: false, room: null, peerId: null, pendingIncoming: null };

    constructor(options = {}) {
      if (typeof RTCPeerConnection === 'undefined') {
        throw new Error('VoxLink requires a browser with WebRTC support.');
      }
      this.options = {
        iceServers: options.iceServers ?? DEFAULT_ICE_SERVERS,
        // 'all' gathers direct and relay candidates. ICE normally selects a direct
        // host/srflx path when viable and uses TURN relay only as a fallback.
        iceTransportPolicy: options.iceTransportPolicy ?? 'all',
        iceCandidatePoolSize: options.iceCandidatePoolSize ?? 0,
        iceGatheringTimeout: options.iceGatheringTimeout ?? 45000,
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
        signaling: options.signaling ?? null,
        media: options.media ?? {},
        quality: options.quality ?? 'auto',
        statsInterval: options.statsInterval ?? 3000,
        connectionTimeout: options.connectionTimeout ?? 30000,
        maxFileSize: options.maxFileSize ?? 1024 * 1024 * 1024,
        maxIncomingTransfers: options.maxIncomingTransfers ?? 8,
        maxIncomingMessageSize: options.maxIncomingMessageSize ?? 1024 * 1024
      };
      this.user = this.#loadIdentity(options);
      this.#cryptoKeyPromise = this.options.passphrase ? deriveKey(this.options.passphrase) : null;

      // connection state
      this.pc = null;
      this.channel = null;
      this.localStream = null;
      this.screenStream = null;
      this._screenSenders = [];
      this.remoteStream = new MediaStream();
      this.remoteVideoStream = new MediaStream();
      this.remoteScreenStream = new MediaStream();
      this.remoteAudioStream = new MediaStream();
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
      this.#messageSends = new Map();
      this.#pendingIce = [];
      this.#pingTimer = null;
      this.#typingSentAt = 0;
      this.#negotiationQueue = Promise.resolve();
      this.#mediaRoles = new WeakMap();
      this.#mediaSenders = new Map();
      this.#remoteScreenStreamIds = new Set();
      this.#remoteTrackStreams = new Map();
      this.#statsTimer = null;
      this.#lastStatsSample = null;

      // signaling state
      this.#sig = { url: null, online: false, since: 0, timer: null, polling: false, room: null, peerId: null, pendingIncoming: null };

      if (this.options.signaling) {
        this.connectSignaling(this.options.signaling).catch(() => {});
      }
    }

    /* ---------------- identity / profile ---------------- */

    #loadIdentity(options) {
      let saved = null;
      if (this.options.storage !== false && typeof localStorage !== 'undefined') {
        try { saved = safeJsonParse(localStorage.getItem(this.options.identityStorageKey) || 'null'); } catch {}
      }
      const id = options.userId || saved?.id || makeId('VX', 6);
      const username = options.username || saved?.username || `User-${id.slice(-4)}`;
      const avatar = options.avatar ?? saved?.avatar ?? null;
      const identity = { id, username, avatar };
      this.#saveIdentity(identity);
      return identity;
    }

    #saveIdentity(identity) {
      if (this.options.storage === false || typeof localStorage === 'undefined') return;
      try { localStorage.setItem(this.options.identityStorageKey, JSON.stringify(identity)); } catch {}
    }

    get identity() { return { ...this.user }; }

    get profile() {
      return {
        ...this.user,
        client: 'voxlink',
        version: VERSION,
        enc: !!this.options.passphrase,
        encryptionMode: this.options.passphrase ? 'shared-passphrase-aes-gcm' : 'none'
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
    get hasMicrophone() { return !!this.localStream?.getAudioTracks().some((t) => t.readyState === 'live'); }
    get hasCamera() { return !!this.localStream?.getVideoTracks().some((t) => t.readyState === 'live'); }
    get isScreenSharing() { return !!this.screenStream?.getVideoTracks().some((t) => t.readyState === 'live'); }
    get mediaState() {
      return { microphone: !!this.localStream?.getAudioTracks().some((t) => t.readyState === 'live' && t.enabled), camera: !!this.localStream?.getVideoTracks().some((t) => t.readyState === 'live' && t.enabled), screen: this.isScreenSharing,
        remoteAudio: this.remoteAudioStream.getAudioTracks().length > 0,
        remoteVideo: this.remoteVideoStream.getVideoTracks().length > 0,
        remoteScreen: this.remoteScreenStream.getVideoTracks().length > 0 };
    }
    getLocalStream() { return this.localStream; }
    getRemoteStream() { return this.remoteStream; }
    getRemoteVideoStream() { return this.remoteVideoStream; }
    getRemoteScreenStream() { return this.remoteScreenStream; }
    getRemoteAudioStream() { return this.remoteAudioStream; }

    /* ---------------- peer connection ---------------- */

    #createPeer() {
      const previousLocal = this.localStream;
      const previousScreen = this.screenStream;
      this.localStream = null;
      this.screenStream = null;
      previousLocal?.getTracks().forEach((track) => track.stop());
      previousScreen?.getTracks().forEach((track) => track.stop());
      this._screenSender = null;
      this._screenSenders = [];
      this.#mediaRoles = new WeakMap();
      this.#mediaSenders = new Map();
      this.#disposePeer();
      this.closed = false;
      this.remoteStream = new MediaStream();
      this.remoteVideoStream = new MediaStream();
      this.remoteScreenStream = new MediaStream();
      this.remoteAudioStream = new MediaStream();
      this.#remoteScreenStreamIds.clear();
      this.#remoteTrackStreams.clear();
      const pc = new RTCPeerConnection({
        iceServers: this.options.iceServers,
        iceTransportPolicy: this.options.iceTransportPolicy,
        iceCandidatePoolSize: this.options.iceCandidatePoolSize,
        bundlePolicy: 'max-bundle'
      });
      this.pc = pc;

      pc.addEventListener('icecandidate', (event) => {
        if (event.candidate && this.#sig.online && this.#sig.peerId) {
          this.#sigSend({ to: this.#sig.peerId, kind: 'ice', data: { candidate: event.candidate.toJSON() } }).catch((error) => this.emit('sigError', { error: error.message }));
        }
      });
      pc.addEventListener('icecandidateerror', (event) => this.emit('iceCandidateError', {
        url: event.url, code: event.errorCode, text: event.errorText, address: event.address || null
      }));
      pc.addEventListener('iceconnectionstatechange', () => {
        this.emit('iceStateChange', { state: pc.iceConnectionState });
        if (['failed', 'disconnected'].includes(pc.iceConnectionState)) {
          this.emit('networkWarning', { state: pc.iceConnectionState });
          if (pc.iceConnectionState === 'failed') this.emit('iceRestartNeeded', {});
        }
      });
      pc.addEventListener('connectionstatechange', () => {
        this.emit('connectionStateChange', { state: pc.connectionState });
        if (pc.connectionState === 'connected') {
          this.emit('connectionReady', { state: pc.connectionState });
          this.#startStats();
        } else if (['failed', 'closed'].includes(pc.connectionState)) {
          this.#stopStats();
        }
      });
      pc.addEventListener('signalingstatechange', () => this.emit('signalingStateChange', { state: pc.signalingState }));
      pc.addEventListener('track', (event) => {
        const track = event.track;
        const stream = event.streams?.[0] || this.remoteStream;
        const tx = event.transceiver;
        const txIndex = tx ? this.pc?.getTransceivers().indexOf(tx) : -1;
        const orderedRoles = ['microphone', 'camera', 'screen', 'screenAudio'];
        const role = this.#mediaRoles.get(tx) || orderedRoles[txIndex] || (track.kind === 'audio' ? 'microphone' : 'camera');
        this.#remoteTrackStreams.set(track.id, stream.id);
        if (!this.remoteStream.getTracks().some((t) => t.id === track.id)) this.remoteStream.addTrack(track);
        if (track.kind === 'audio') {
          if (!this.remoteAudioStream.getTracks().some((t) => t.id === track.id)) this.remoteAudioStream.addTrack(track);
        } else {
          const target = role === 'screen' ? this.remoteScreenStream : this.remoteVideoStream;
          const other = role === 'screen' ? this.remoteVideoStream : this.remoteScreenStream;
          if (!target.getTracks().some((t) => t.id === track.id)) target.addTrack(track);
          if (other.getTracks().some((t) => t.id === track.id)) other.removeTrack(track);
        }
        const payload = { stream, track, streams: event.streams || [], role };
        this.emit('remoteStream', payload);
        if (track.kind === 'audio') this.emit('remoteAudioStream', payload);
        else this.emit(role === 'screen' ? 'remoteScreenTrack' : 'remoteVideoTrack', payload);
        track.addEventListener('ended', () => {
          this.remoteStream.removeTrack(track);
          this.remoteAudioStream.removeTrack(track);
          this.remoteVideoStream.removeTrack(track);
          this.remoteScreenStream.removeTrack(track);
          this.emit('remoteTrackEnded', { track, role });
        });
      });
      pc.addEventListener('datachannel', (event) => this.#attachChannel(event.channel));
      return pc;
    }

    /* Reserve all media m-lines in the FIRST offer. This is the key to changing
       camera/microphone/screen later without another SDP exchange. The order is
       part of the v2.2 pairing protocol and must remain identical on both peers. */
    #reserveMediaSlots() {
      if (!this.pc) throw new Error('Peer connection is not initialized.');
      const specs = [['microphone', 'audio'], ['camera', 'video'], ['screen', 'video'], ['screenAudio', 'audio']];
      for (const [role, kind] of specs) {
        // Always append in the canonical order when constructing a fresh offer.
        const transceiver = this.pc.addTransceiver(kind, { direction: 'sendrecv' });
        this.#mediaRoles.set(transceiver, role);
        this.#mediaSenders.set(role, transceiver.sender);
      }
      this._mediaSlotsReserved = true;
      this.emit('mediaSlotsReserved', { roles: specs.map(([role]) => role) });
    }

    #mapRemoteMediaSlots() {
      if (!this.pc) throw new Error('Peer connection is not initialized.');
      const specs = [['microphone', 'audio'], ['camera', 'video'], ['screen', 'video'], ['screenAudio', 'audio']];
      const transceivers = this.pc.getTransceivers();
      if (transceivers.length < specs.length) {
        throw new Error('This invitation does not contain VoxLink 2.2 reserved media channels. Recreate the invitation with the updated library on both devices.');
      }
      specs.forEach(([role, kind], index) => {
        const transceiver = transceivers[index];
        if (transceiver.receiver?.track?.kind !== kind) throw new Error(`Reserved media slot ${index + 1} has the wrong media kind. Recreate the invitation with VoxLink 2.2.0.`);
        this.#mediaRoles.set(transceiver, role);
        this.#mediaSenders.set(role, transceiver.sender);
        // The offer reserved these slots as sendrecv. Keep them available for
        // later track replacement, even if no local device is currently active.
        if (transceiver.direction !== 'sendrecv') transceiver.direction = 'sendrecv';
      });
      this._mediaSlotsReserved = true;
    }

    #senderForRole(role) {
      let sender = this.#mediaSenders.get(role);
      if (!sender && this.pc) {
        const specs = { microphone: 'audio', camera: 'video', screen: 'video', screenAudio: 'audio' };
        const transceiver = this.pc.getTransceivers().find((item) => !this.#mediaRoles.has(item) && item.sender.track == null && item.receiver.track?.kind === specs[role]);
        if (transceiver) { this.#mediaRoles.set(transceiver, role); this.#mediaSenders.set(role, transceiver.sender); sender = transceiver.sender; }
      }
      if (!sender) throw new Error(`The reserved ${role} media channel is unavailable. Recreate the connection using VoxLink 2.2 on both devices.`);
      return sender;
    }

    async #attachTrack(role, track) {
      const sender = this.#senderForRole(role);
      await sender.replaceTrack(track || null);
      return sender;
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
      channel.addEventListener('error', (event) => this.emit('dataChannelError', { event }));
      channel.addEventListener('bufferedamountlow', () => this.#flushQueue());
      channel.addEventListener('message', (event) => this.#handleFrame(event.data));
    }

    #disposePeer() {
      this.#stopPing();
      this.#stopStats();
      this.#lastStatsSample = null;
      if (this.channel) { try { this.channel.close(); } catch {} }
      for (const item of this.#sendQueue) item.reject?.(new Error('Connection closed before queued data was sent.'));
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

    async #getMedia(type, mediaOptions = {}) {
      if (type === 'chat' || type === 'screen') return null;
      const defaults = type === 'video' ? { audio: true, video: true } : { audio: true, video: false };
      const requested = { ...defaults, ...(this.options.media || {}), ...(mediaOptions || {}) };
      const audio = requested.audio === false ? false : (requested.audio === true || requested.audio == null ? true : requested.audio);
      let video = requested.video === false ? false : requested.video;
      if (video === true || video == null) {
        const preset = QUALITY_PRESETS[mediaOptions.quality || this.options.quality] || QUALITY_PRESETS.auto;
        video = { width: { ideal: preset.width }, height: { ideal: preset.height }, frameRate: { ideal: preset.frameRate, max: preset.frameRate } };
      }
      if (!audio && !video) return null;
      if (!isSecureMediaContext()) throw new Error('Camera and microphone require HTTPS or localhost.');
      if (!navigator.mediaDevices?.getUserMedia) throw new Error('This browser does not support microphone/camera capture.');
      let stream = null;
      let captureError = null;
      const attempts = [{ audio, video }];
      if (audio && video) {
        attempts.push({ audio, video: false }, { audio: false, video });
      }
      for (let index = 0; index < attempts.length; index++) {
        try {
          stream = await navigator.mediaDevices.getUserMedia(attempts[index]);
          if (index > 0) this.emit('mediaFallback', {
            requested: { audio: !!audio, video: !!video },
            acquired: { audio: stream.getAudioTracks().length > 0, video: stream.getVideoTracks().length > 0 },
            reason: captureError?.name || 'device-unavailable'
          });
          break;
        } catch (error) { captureError = error; }
      }
      if (!stream) {
        if (mediaOptions.allowReceiveOnly === false) {
          const requestedKinds = [audio && 'microphone', video && 'camera'].filter(Boolean).join(' and ');
          throw new Error(mediaErrorMessage(captureError, requestedKinds || 'media'));
        }
        // A missing/denied local device must not prevent a receive-only call.
        for (const [kind, wanted] of [['audio', !!audio], ['video', !!video]]) {
          if (!wanted) continue;
          const already = this.pc?.getTransceivers().some((t) => t.sender.track?.kind === kind || t.receiver.track?.kind === kind);
          if (!already) this.pc.addTransceiver(kind, { direction: 'recvonly' });
        }
        this.emit('mediaUnavailable', { error: captureError ? mediaErrorMessage(captureError, 'microphone/camera') : 'No local media device was acquired.', receiveOnly: true });
        this.emit('mediaStateChange', this.mediaState);
        return null;
      }
      if (!this.pc) {
        stream.getTracks().forEach((track) => track.stop());
        throw new Error('Peer connection is not initialized.');
      }
      this.localStream = this.localStream || new MediaStream();
      for (const track of stream.getTracks()) {
        const role = track.kind === 'audio' ? 'microphone' : 'camera';
        const existing = this.localStream.getTracks().find((t) => t.kind === track.kind && t.readyState === 'live');
        await this.#attachTrack(role, track);
        if (existing && existing !== track) { existing.stop(); this.localStream.removeTrack(existing); }
        if (!this.localStream.getTracks().some((t) => t.id === track.id)) this.localStream.addTrack(track);
      }
      this.emit('localStream', { stream: this.localStream, type, media: { audio: !!audio, video: !!video } });
      this.emit('mediaStateChange', this.mediaState);
      return this.localStream;
    }

    async #getScreen(options = {}) {
      if (!isSecureMediaContext()) throw new Error('Screen sharing requires HTTPS or localhost.');
      if (!navigator.mediaDevices?.getDisplayMedia) throw new Error('Screen sharing is not supported in this browser.');
      if (this.screenStream) throw new Error('Screen sharing is already active. Stop it before starting another share.');
      const quality = QUALITY_PRESETS[options.quality || this.options.quality] || QUALITY_PRESETS.auto;
      let stream;
      try {
        stream = await navigator.mediaDevices.getDisplayMedia({
          video: { frameRate: { ideal: quality.frameRate, max: quality.frameRate }, width: { ideal: quality.width }, height: { ideal: quality.height } },
          audio: !!options.systemAudio
        });
      } catch (error) {
        throw new Error(mediaErrorMessage(error, 'screen capture'));
      }
      const track = stream.getVideoTracks()[0];
      if (!track) { stream.getTracks().forEach((t) => t.stop()); throw new Error('The browser did not provide a screen video track.'); }
      this.screenStream = stream;
      track.addEventListener('ended', () => {
        if (this.screenStream === stream) this.stopScreenShare().catch(() => {});
      }, { once: true });
      this.emit('screenShareStartedLocal', { stream, track, settings: track.getSettings?.() || {} });
      return stream;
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

    async #gatherAndDescribe(description, { timeout = this.options.iceGatheringTimeout, allowPartial = false } = {}) {
      await this.pc.setLocalDescription(description);
      try {
        await waitForIceGathering(this.pc, timeout);
      } catch (error) {
        if (!allowPartial) throw error;
        this.emit('iceGatheringIncomplete', { state: this.pc.iceGatheringState, timeout, warning: error.message });
      }
      return { type: this.pc.localDescription.type, sdp: this.pc.localDescription.sdp };
    }

    /* ---------------- manual pairing (code exchange, works on pure static sites) ---------------- */

    async createInvite({ type = 'chat', media, quality, dataChannel = true, systemAudio = false, fast = false } = {}) {
      if (!['chat', 'audio', 'video', 'screen', 'video-only', 'audio-only'].includes(type)) throw new Error('Unsupported connection type.');
      if (type === 'video-only') { type = 'video'; media = { ...(media || {}), audio: false }; }
      if (type === 'audio-only') { type = 'audio'; media = { ...(media || {}), video: false }; }
      const pc = this.#createPeer();
      this.role = 'offerer';
      this.pendingMediaType = type;
      try {
        if (dataChannel) this.#attachChannel(pc.createDataChannel(this.options.dataChannelLabel, { ordered: true }));
        this.#reserveMediaSlots();
        if (type === 'screen') {
          const screen = await this.#getScreen({ quality, systemAudio });
          const screenVideo = screen.getVideoTracks()[0];
          const screenAudio = screen.getAudioTracks()[0];
          if (screenVideo) await this.#attachTrack('screen', screenVideo);
          if (screenAudio) await this.#attachTrack('screenAudio', screenAudio);
          this._screenSenders = [this.#mediaSenders.get('screen'), this.#mediaSenders.get('screenAudio')].filter(Boolean);
          this._screenSender = this.#mediaSenders.get('screen') || null;
        } else await this.#getMedia(type, { ...(media || {}), quality });
        if (type === 'screen') this.#sendFrame({ kind: 'vl-screen-start', streamId: this.screenStream?.id, audio: !!this.screenStream?.getAudioTracks().length });
        const offer = await pc.createOffer();
        const description = await this.#gatherAndDescribe(offer, fast ? { timeout: Math.min(7000, this.options.iceGatheringTimeout), allowPartial: true } : {});
        const payload = this.#makePayload(type, description, { protocol: 'voxlink-2.2-reserved-media', mediaSlots: ['microphone','camera','screen','screenAudio'], media: { audio: this.hasMicrophone, video: this.hasCamera, screen: this.isScreenSharing } });
        this.pendingInvite = payload;
        this.emit(type === 'screen' ? 'screenShareInviteCreated' : 'inviteCreated', { payload, text: JSON.stringify(payload), type });
        return payload;
      } catch (error) {
        this.localStream?.getTracks().forEach((track) => track.stop());
        this.screenStream?.getTracks().forEach((track) => track.stop());
        this.localStream = null; this.screenStream = null;
        this.#disposePeer(); this.role = null; this.pendingInvite = null;
        throw error;
      }
    }

    async acceptInvite(inviteInput, { mediaType, media } = {}) {
      const invite = await normalizePairingAsync(inviteInput);
      const type = mediaType || invite.payload.type || 'chat';
      if (invite.payload.protocol !== 'voxlink-2.2-reserved-media') throw new Error('This invitation was created by an older or incompatible VoxLink version. Recreate it with VoxLink 2.2.0 on the inviting device.');
      if (!['chat', 'audio', 'video', 'screen'].includes(type)) throw new Error('Unsupported media type.');
      const pc = this.#createPeer();
      this.role = 'answerer';
      this.pendingMediaType = type;
      try {
        await pc.setRemoteDescription(invite.payload.description);
        this.#mapRemoteMediaSlots();
        if (type !== 'screen') await this.#getMedia(type, media || {});
        const answer = await pc.createAnswer();
        const description = await this.#gatherAndDescribe(answer);
        const payload = this.#makePayload(type, description, { replyTo: invite.payload.from?.id });
        this.pendingInvite = payload;
        this.emit('answerCreated', { payload, text: JSON.stringify(payload) });
        return payload;
      } catch (error) {
        this.localStream?.getTracks().forEach((track) => track.stop());
        this.localStream = null; this.#disposePeer(); this.role = null;
        throw error;
      }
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

    getNetworkDiagnostics() {
      const pc = this.pc;
      return {
        version: VERSION,
        connectionState: pc?.connectionState || 'none',
        iceConnectionState: pc?.iceConnectionState || 'none',
        iceGatheringState: pc?.iceGatheringState || 'none',
        signalingState: pc?.signalingState || 'none',
        iceTransportPolicy: this.options.iceTransportPolicy,
        p2pPreferred: this.options.iceTransportPolicy === 'all',
        configuredIceServers: this.options.iceServers.map((server) => ({ urls: server.urls, hasUsername: !!server.username, hasCredential: !!server.credential })),
        secureContext: typeof window === 'undefined' ? true : !!window.isSecureContext,
        userAgent: typeof navigator === 'undefined' ? '' : navigator.userAgent
      };
    }

    async decodePairingCode(code) {
      return normalizePairingAsync(code);
    }

    async createPairingCode(options = {}) {
      const payload = await this.createInvite({ ...options, fast: options.fast === true });
      const code = await this.encodePairingCode(payload);
      this.emit('pairingCodeCreated', { code, payload, type: options.type || 'chat' });
      return code;
    }

    async acceptPairingCode(code, options = {}) {
      const payload = await this.decodePairingCode(code);
      return this.acceptInvite(payload, options);
    }

    async createChatInvite() { return this.createInvite({ type: 'chat' }); }
    async createAudioInvite(options = {}) { return this.createInvite({ ...options, type: 'audio' }); }
    async createVideoInvite(options = {}) { return this.createInvite({ ...options, type: 'video' }); }
    async createAudioOnlyInvite(options = {}) { return this.createInvite({ ...options, type: 'audio-only' }); }
    async createVideoOnlyInvite(options = {}) { return this.createInvite({ ...options, type: 'video-only' }); }
    async createScreenShareInvite(options = {}) { return this.createInvite({ ...options, type: 'screen' }); }
    async startAudioCall(options = {}) { return this.call({ ...options, type: 'audio' }); }
    async startVideoCall(options = {}) { return this.call({ ...options, type: 'video' }); }
    async createScreenShareCode(options = {}) { return this.createPairingCode({ ...options, type: 'screen' }); }


    /* ---------------- renegotiation / calls ---------------- */

    async call({ type = 'audio', media, quality } = {}) {
      if (!this.pc || this.pc.connectionState === 'closed') {
        return this.createInvite({ type, media, quality });
      }
      if (!['audio', 'video'].includes(type)) throw new Error('A call must be audio or video.');
      if (this.pc.signalingState !== 'stable') throw new Error('A negotiation is already in progress. Finish the pending invite/answer first.');
      if (this.localStream) {
        const hasVideo = this.localStream.getVideoTracks().length > 0;
        const hasAudio = this.localStream.getAudioTracks().length > 0;
        if ((type === 'video' && hasVideo) || (type === 'audio' && hasAudio)) {
          this.emit('callAlreadyHasMedia', { type });
          return null;
        }
      }
      const mediaOptions = { ...(media || {}) };
      if (type === 'video' && this.hasMicrophone && mediaOptions.audio === undefined) mediaOptions.audio = false;
      if (type === 'video' && this.hasCamera && mediaOptions.video === undefined) mediaOptions.video = false;
      await this.#getMedia(type, { ...mediaOptions, quality });
      return this.#renegotiate(type);
    }

    async acceptCallInvite(inviteInput, { mediaType, media } = {}) {
      const invite = await normalizePairingAsync(inviteInput);
      if (!this.pc || this.pc.connectionState === 'closed') {
        return this.acceptInvite(invite, { mediaType: mediaType || invite.payload.type });
      }
      if (this.pc.signalingState !== 'stable') throw new Error('Another negotiation is already in progress.');
      await this.pc.setRemoteDescription(invite.payload.description);
      await this.#flushPendingIce();
      const acceptedType = mediaType || invite.payload.type || 'audio';
      if (acceptedType !== 'screen') await this.#getMedia(acceptedType, media || {});
      const answer = await this.pc.createAnswer();
      const description = await this.#gatherAndDescribe(answer);
      const payload = this.#makePayload(acceptedType, description, {
        replyTo: invite.payload.from?.id,
        renegotiation: true
      });
      this.emit('callAnswerCreated', { payload, text: JSON.stringify(payload) });
      return payload;
    }

    async applyCallAnswer(answerInput) {
      return this.applyAnswer(answerInput);
    }

    async #waitForStable(timeout = 20000) {
      const pc = this.pc;
      if (!pc || pc.connectionState === 'closed') throw new Error('No active peer connection.');
      if (pc.signalingState === 'stable') return true;
      this.emit('negotiationWaiting', { state: pc.signalingState });
      await new Promise((resolve, reject) => {
        let timer;
        const cleanup = () => {
          pc.removeEventListener?.('signalingstatechange', check);
          if (timer) clearTimeout(timer);
        };
        const check = () => {
          if (this.pc !== pc || pc.connectionState === 'closed') {
            cleanup();
            reject(new Error('The peer connection closed while waiting for negotiation.'));
          } else if (pc.signalingState === 'stable') {
            cleanup();
            resolve();
          }
        };
        pc.addEventListener?.('signalingstatechange', check);
        timer = setTimeout(() => {
          cleanup();
          reject(new Error('The previous connection negotiation is still pending. Apply the latest answer on both peers, then try enabling the camera again.'));
        }, timeout);
        check();
      });
      return true;
    }

    async #renegotiate(tag = '') {
      const run = async () => {
        if (!this.pc || this.pc.connectionState === 'closed') throw new Error('No active peer connection.');
        if (this.pc.signalingState !== 'stable') await this.#waitForStable();
        if (!this.pc || this.pc.connectionState === 'closed') throw new Error('No active peer connection.');
        if (this.pc.signalingState !== 'stable') throw new Error(`Cannot renegotiate while signaling state is ${this.pc.signalingState}.`);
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
      };
      const result = this.#negotiationQueue.then(run, run);
      this.#negotiationQueue = result.catch(() => {});
      return result;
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
    setMicrophoneEnabled(enabled) { return this.setMicEnabled(enabled); }

    #setTrackEnabled(kind, enabled) {
      const tracks = this.localStream?.getTracks().filter((t) => t.kind === kind && t.readyState === 'live') || [];
      tracks.forEach((track) => { track.enabled = !!enabled; });
      this.emit(kind === 'audio' ? 'microphoneStateChange' : 'cameraStateChange', { enabled: !!enabled, available: tracks.length > 0 });
      return tracks.length > 0;
    }

    async enableMicrophone(options = {}) {
      if (!this.pc || this.pc.connectionState === 'closed') throw new Error('Create or accept a connection before enabling the microphone.');
      await this.#getMedia('audio', { audio: options.deviceId ? { deviceId: { exact: options.deviceId } } : true, video: false });
      const track = this.localStream?.getAudioTracks().find((t) => t.readyState === 'live');
      if (track) track.enabled = true;
      this.emit('microphoneEnabled', { stream: this.localStream, renegotiation: false });
      this.emit('mediaStateChange', this.mediaState);
      return track || null;
    }

    async enableCamera(options = {}) {
      if (!this.pc || this.pc.connectionState === 'closed') throw new Error('Create or accept a connection before enabling the camera.');
      await this.#getMedia('video', { audio: false, video: options.deviceId ? { deviceId: { exact: options.deviceId } } : true, quality: options.quality });
      const track = this.localStream?.getVideoTracks().find((t) => t.readyState === 'live');
      if (track) track.enabled = true;
      this.emit('cameraEnabled', { stream: this.localStream, renegotiation: false });
      this.emit('mediaStateChange', this.mediaState);
      return track || null;
    }

    async disableMicrophone() {
      const tracks = this.localStream?.getAudioTracks() || [];
      const sender = this.#mediaSenders.get('microphone');
      if (sender) await sender.replaceTrack(null);
      tracks.forEach((track) => { track.stop(); this.localStream.removeTrack(track); });
      this.emit('microphoneDisabled', { renegotiation: false });
      this.emit('mediaStateChange', this.mediaState);
      return tracks.length > 0;
    }

    async disableCamera() {
      const tracks = this.localStream?.getVideoTracks() || [];
      const sender = this.#mediaSenders.get('camera');
      if (sender) await sender.replaceTrack(null);
      tracks.forEach((track) => { track.stop(); this.localStream.removeTrack(track); });
      this.emit('cameraDisabled', { renegotiation: false });
      this.emit('mediaStateChange', this.mediaState);
      return tracks.length > 0;
    }

    async getDevices() {
      if (!navigator.mediaDevices?.enumerateDevices) throw new Error('Device enumeration is not supported.');
      const devices = await navigator.mediaDevices.enumerateDevices();
      return {
        microphones: devices.filter((d) => d.kind === 'audioinput').map((d) => ({ deviceId: d.deviceId, label: d.label, groupId: d.groupId })),
        cameras: devices.filter((d) => d.kind === 'videoinput').map((d) => ({ deviceId: d.deviceId, label: d.label, groupId: d.groupId })),
        speakers: devices.filter((d) => d.kind === 'audiooutput').map((d) => ({ deviceId: d.deviceId, label: d.label, groupId: d.groupId }))
      };
    }

    async setMicrophoneDevice(deviceId) {
      if (!deviceId) throw new TypeError('A microphone deviceId is required.');
      if (!this.pc || this.pc.connectionState === 'closed') throw new Error('No active peer connection.');
      const stream = await navigator.mediaDevices.getUserMedia({ audio: { deviceId: { exact: deviceId } }, video: false });
      const next = stream.getAudioTracks()[0];
      if (!next) throw new Error('The selected device did not provide an audio track.');
      this.localStream = this.localStream || new MediaStream();
      const old = this.localStream.getAudioTracks();
      const sender = this.#senderForRole('microphone');
      try { await sender.replaceTrack(next); } catch (error) { next.stop(); throw error; }
      old.forEach((track) => { track.stop(); this.localStream.removeTrack(track); });
      this.localStream.addTrack(next);
      const negotiation = null;
      this.emit('microphoneDeviceChanged', { deviceId, track: next, payload: negotiation, renegotiation: false });
      this.emit('localStream', { stream: this.localStream, type: 'audio' });
      return { track: next, payload: negotiation };
    }

    async setCameraDevice(deviceId, options = {}) {
      if (!deviceId) throw new TypeError('A camera deviceId is required.');
      if (!this.pc || this.pc.connectionState === 'closed') throw new Error('No active peer connection.');
      const quality = QUALITY_PRESETS[options.quality || this.options.quality] || QUALITY_PRESETS.auto;
      const stream = await navigator.mediaDevices.getUserMedia({ audio: false, video: { deviceId: { exact: deviceId }, width: { ideal: quality.width }, height: { ideal: quality.height }, frameRate: { ideal: quality.frameRate } } });
      const next = stream.getVideoTracks()[0];
      if (!next) throw new Error('The selected device did not provide a video track.');
      this.localStream = this.localStream || new MediaStream();
      const old = this.localStream.getVideoTracks();
      const sender = this.#senderForRole('camera');
      try { await sender.replaceTrack(next); } catch (error) { next.stop(); throw error; }
      old.forEach((track) => { track.stop(); this.localStream.removeTrack(track); });
      this.localStream.addTrack(next);
      const negotiation = null;
      this.emit('cameraDeviceChanged', { deviceId, track: next, payload: negotiation, renegotiation: false });
      this.emit('localStream', { stream: this.localStream, type: 'video' });
      return { track: next, payload: negotiation };
    }

    async setAudioOutput(element, deviceId) {
      if (!element || typeof element.setSinkId !== 'function') throw new Error('Selecting an audio output is not supported by this browser.');
      await element.setSinkId(deviceId);
      this.emit('audioOutputChanged', { deviceId });
      return true;
    }

    async setVideoQuality(quality) {
      const preset = QUALITY_PRESETS[quality];
      if (!preset) throw new Error(`Unknown quality preset: ${quality}`);
      this.options.quality = quality;
      const track = this.localStream?.getVideoTracks()[0];
      if (track) {
        await track.applyConstraints({ width: { ideal: preset.width }, height: { ideal: preset.height }, frameRate: { ideal: preset.frameRate, max: preset.frameRate } }).catch((error) => this.emit('mediaWarning', { error: error.message }));
      }
      for (const role of ['camera', 'screen']) {
        const sender = this.#mediaSenders.get(role);
        if (sender?.track?.kind === 'video' && sender.getParameters && sender.setParameters) {
          const params = sender.getParameters();
          params.encodings = params.encodings?.length ? params.encodings : [{}];
          params.encodings[0].maxBitrate = preset.maxBitrate;
          await sender.setParameters(params).catch((error) => this.emit('mediaWarning', { error: error.message }));
        }
      }
      this.emit('qualityChanged', { quality, preset });
      return preset;
    }

    async startScreenShare(options = {}) {
      // A pre-negotiated dedicated video m-line (and optional audio m-line) is
      // used; this does not create an SDP offer or interrupt the data channel.
      if (!this.pc || this.pc.connectionState === 'closed') {
        return this.createInvite({ type: 'screen', dataChannel: options.dataChannel !== false, quality: options.quality, systemAudio: options.systemAudio, fast: options.fast !== false });
      }
      const stream = await this.#getScreen(options);
      try {
        const videoTrack = stream.getVideoTracks()[0];
        const audioTrack = stream.getAudioTracks()[0];
        await this.#attachTrack('screen', videoTrack);
        const audioSender = this.#senderForRole('screenAudio');
        await audioSender.replaceTrack(audioTrack || null);
        this._screenSenders = [this.#mediaSenders.get('screen'), audioSender];
        this._screenSender = this.#mediaSenders.get('screen');
        this.#sendFrame({ kind: 'vl-screen-start', streamId: stream.id, audio: !!audioTrack });
        this.emit('screenShareStarted', { stream, payload: null, renegotiation: false, standalone: !this.hasMicrophone && !this.hasCamera });
        this.emit('mediaStateChange', this.mediaState);
        return null;
      } catch (error) {
        stream.getTracks().forEach((track) => track.stop());
        this.screenStream = null;
        throw error;
      }
    }

    async stopScreenShare() {
      if (!this.screenStream) return false;
      const stream = this.screenStream;
      await Promise.all(['screen', 'screenAudio'].map(async (role) => {
        const sender = this.#mediaSenders.get(role);
        if (sender) await sender.replaceTrack(null).catch(() => {});
      }));
      this.screenStream = null;
      stream.getTracks().forEach((track) => track.stop());
      this._screenSender = null;
      this._screenSenders = [];
      this.#sendFrame({ kind: 'vl-screen-stop', streamId: stream.id });
      this.emit('screenShareStopped', { streamId: stream.id, payload: null, renegotiation: false });
      this.emit('mediaStateChange', this.mediaState);
      return true;
    }

    async waitForConnection(timeout = this.options.connectionTimeout) {
      if (!this.pc) throw new Error('No peer connection has been created.');
      if (this.pc.connectionState === 'connected') return true;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => { cleanup(); reject(new Error('Connection timed out. Check the pairing code, network, and TURN configuration.')); }, timeout);
        const onChange = () => {
          if (this.pc?.connectionState === 'connected') { cleanup(); resolve(true); }
          else if (['failed', 'closed'].includes(this.pc?.connectionState)) { cleanup(); reject(new Error(`Connection ${this.pc?.connectionState || 'closed'}.`)); }
        };
        const cleanup = () => { clearTimeout(timer); this.pc?.removeEventListener('connectionstatechange', onChange); };
        this.pc.addEventListener('connectionstatechange', onChange);
        onChange();
      });
    }

    async getConnectionStats() {
      if (!this.pc) throw new Error('No peer connection is available.');
      const report = await this.pc.getStats();
      const result = { rtt: null, bitrate: null, packetLoss: null, jitter: null, framesPerSecond: null, resolution: null, connectionType: null, bytesSent: 0, bytesReceived: 0, quality: 'unknown' };
      let sent = 0;
      let received = 0;
      for (const stat of report.values()) {
        if (stat.type === 'candidate-pair' && (stat.selected || (stat.nominated && stat.state === 'succeeded'))) {
          result.rtt = stat.currentRoundTripTime != null ? Math.round(stat.currentRoundTripTime * 1000) : null;
          const local = report.get(stat.localCandidateId);
          const remote = report.get(stat.remoteCandidateId);
          result.localCandidateType = local?.candidateType || null;
          result.remoteCandidateType = remote?.candidateType || null;
          result.connectionType = (local?.candidateType === 'relay' || remote?.candidateType === 'relay')
            ? 'relay' : (local?.candidateType || remote?.candidateType || null);
          result.transport = local?.protocol || remote?.protocol || null;
          result.usesTurn = local?.candidateType === 'relay' || remote?.candidateType === 'relay';
        }
        if (stat.type === 'inbound-rtp' && !stat.isRemote) {
          received += stat.bytesReceived || 0;
          result.packetLoss = stat.packetsLost != null && stat.packetsReceived != null ? Math.max(0, stat.packetsLost) / Math.max(1, stat.packetsLost + stat.packetsReceived) : result.packetLoss;
          result.jitter = stat.jitter != null ? Math.round(stat.jitter * 1000) : result.jitter;
          result.framesPerSecond = stat.framesPerSecond ?? result.framesPerSecond;
          if (stat.frameWidth && stat.frameHeight) result.resolution = `${stat.frameWidth}x${stat.frameHeight}`;
        }
        if (stat.type === 'outbound-rtp' && !stat.isRemote) sent += stat.bytesSent || 0;
      }
      const now = Date.now();
      if (this.#lastStatsSample) {
        const elapsed = Math.max(0.001, (now - this.#lastStatsSample.time) / 1000);
        result.bitrate = Math.max(0, Math.round(((sent - this.#lastStatsSample.sent) * 8) / elapsed));
      }
      this.#lastStatsSample = { time: now, sent };
      result.bytesSent = sent;
      result.bytesReceived = received;
      if (result.rtt != null || result.packetLoss != null) {
        const loss = result.packetLoss ?? 0;
        result.quality = (result.rtt <= 150 && loss <= 0.02) ? 'good' : (result.rtt <= 350 && loss <= 0.08) ? 'fair' : 'poor';
      }
      this.emit('connectionStats', result);
      return result;
    }

    #startStats() {
      if (this.#statsTimer || !this.options.statsInterval) return;
      this.#statsTimer = setInterval(() => this.getConnectionStats().catch((error) => this.emit('statsError', { error })), this.options.statsInterval);
    }

    #stopStats() { if (this.#statsTimer) { clearInterval(this.#statsTimer); this.#statsTimer = null; } }

    setRemoteAudioElement(element) {
      if (!element) throw new TypeError('An audio element is required.');
      element.autoplay = true;
      element.playsInline = true;
      element.srcObject = this.remoteAudioStream.getAudioTracks().length ? this.remoteAudioStream : this.remoteStream;
      return element.play?.().catch(() => {});
    }

    setRemoteVideoElement(element) {
      if (!element) throw new TypeError('A video element is required.');
      element.autoplay = true;
      element.playsInline = true;
      element.srcObject = this.remoteVideoStream;
      return element.play?.().catch(() => {});
    }

    setRemoteScreenElement(element) {
      if (!element) throw new TypeError('A screen video element is required.');
      element.autoplay = true;
      element.playsInline = true;
      element.muted = true;
      element.srcObject = this.remoteScreenStream;
      return element.play?.().catch(() => {});
    }

    /* ---------------- data channel protocol ---------------- */

    #sendFrame(obj) {
      const pending = this.#enqueueRaw(JSON.stringify(obj));
      pending.catch((error) => this.emit('sendError', { error }));
      return pending;
    }

    #enqueueRaw(data) {
      if (this.#sendQueue.length > 10000) return Promise.reject(new Error('Send queue is full. Wait for the connection to recover.'));
      return new Promise((resolve, reject) => {
        this.#sendQueue.push({ data, resolve, reject });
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
        } catch (error) {
          item.reject?.(error);
          this.#sendQueue.shift();
          this.emit('sendError', { error });
          continue;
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
        case 'vl-screen-start': {
          if (msg.streamId) {
            this.#remoteScreenStreamIds.add(msg.streamId);
            const stream = this.remoteStream.getTracks().length ? null : null;
            // Track streams may arrive before the metadata frame; classify any matching stream now.
            for (const track of this.pc?.getReceivers().map((receiver) => receiver.track).filter(Boolean) || []) {
              if (track.kind === 'video' && this.#remoteTrackStreams.get(track.id) === msg.streamId) {
                if (!this.remoteScreenStream.getTracks().some((item) => item.id === track.id)) this.remoteScreenStream.addTrack(track);
                if (this.remoteVideoStream.getTracks().some((item) => item.id === track.id)) this.remoteVideoStream.removeTrack(track);
              }
            }
          }
          this.emit('remoteScreenShareStarted', { streamId: msg.streamId, audio: !!msg.audio });
          return;
        }
        case 'vl-screen-stop': {
          if (msg.streamId) this.#remoteScreenStreamIds.delete(msg.streamId);
          for (const track of this.remoteScreenStream.getTracks()) {
            try { this.remoteScreenStream.removeTrack(track); } catch {}
          }
          this.emit('remoteScreenShareStopped', { streamId: msg.streamId });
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
            if (!msg.info?.fid || !Number.isFinite(msg.info.size) || msg.info.size < 0 || msg.info.size > this.options.maxFileSize) { this.emit('fileError', { fid: msg.info?.fid, error: 'Invalid or oversized incoming file.' }); return; }
            if (this.#incoming.size >= this.options.maxIncomingTransfers) { this.#sendFrame({ kind: 'vl-file', t: 'cancel', fid: msg.info.fid }); this.emit('fileError', { fid: msg.info.fid, error: 'Too many simultaneous incoming transfers.' }); return; }
            this.#incoming.set(msg.info.fid, { meta: msg.info, chunks: [], received: 0, startedAt: performance.now() });
            this.emit('fileOffered', { fid: msg.info.fid, meta: msg.info });
          } else if (msg.t === 'done') {
            const state = this.#incoming.get(msg.fid);
            if (!state) return;
            this.#incoming.delete(msg.fid);
            if (state.received !== state.meta.size) { this.emit('fileError', { fid: msg.fid, error: 'File transfer ended before all bytes arrived.' }); return; }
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
      if (state.received + payload.length > state.meta.size) { this.#incoming.delete(fid); this.emit('fileError', { fid, error: 'Incoming file size does not match its metadata.' }); return; }
      state.chunks.push(payload.slice());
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
      if (!this.channel || this.channel.readyState !== 'open') throw new Error('P2P chat is not connected. Establish a pairing connection first.');
      const base = { kind: 'vl-msg', id: makeId('MSG', 6), cid: makeId('CID', 6), from: this.identity, ts: Date.now() };
      const keyPromise = this.#cryptoKeyPromise;
      const task = (async () => {
        let frame;
        if (keyPromise) {
          const sec = await encryptJson(await keyPromise, { text: text.trim() });
          frame = { ...base, sec };
        } else frame = { ...base, text: text.trim() };
        await this.#enqueueRaw(JSON.stringify(frame));
        const message = { id: base.id, cid: base.cid, text: text.trim(), timestamp: base.ts, encrypted: !!keyPromise };
        this.emit('messageSent', message);
        return base.cid;
      })();
      this.#messageSends.set(base.cid, task);
      task.catch((error) => this.emit(keyPromise ? 'securityError' : 'sendError', { cid: base.cid, error }));
      task.finally(() => this.#messageSends.delete(base.cid)).catch(() => {});
      return base.cid;
    }

    async sendMessageAsync(text) {
      const cid = this.sendMessage(text);
      const task = this.#messageSends.get(cid);
      if (task) await task;
      return cid;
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
      if (!file || typeof file.slice !== 'function' || !Number.isFinite(file.size)) throw new TypeError('A File or Blob is required.');
      if (file.size > this.options.maxFileSize) throw new Error(`File exceeds the configured limit of ${this.options.maxFileSize} bytes.`);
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

    async callUser(userOrId, { type = 'audio', media, quality, systemAudio = false } = {}) {
      if (!this.#sig.online) throw new Error('Signaling is offline.');
      const to = typeof userOrId === 'string' ? userOrId : userOrId?.id;
      if (!to) throw new Error('Target user is required.');
      if (!['chat', 'audio', 'video', 'screen', 'video-only', 'audio-only'].includes(type)) throw new Error('Unsupported connection type.');
      if (type === 'video-only') { type = 'video'; media = { ...(media || {}), audio: false }; }
      if (type === 'audio-only') { type = 'audio'; media = { ...(media || {}), video: false }; }
      this.#sig.peerId = to;
      this.role = 'offerer';
      this.pendingMediaType = type;
      const pc = this.#createPeer();
      this.#attachChannel(pc.createDataChannel(this.options.dataChannelLabel, { ordered: true }));
      this.#reserveMediaSlots();
      if (type === 'screen') {
        const screen = await this.#getScreen({ quality, systemAudio });
        const screenVideo = screen.getVideoTracks()[0];
        const screenAudio = screen.getAudioTracks()[0];
        if (screenVideo) await this.#attachTrack('screen', screenVideo);
        if (screenAudio) await this.#attachTrack('screenAudio', screenAudio);
        this._screenSenders = [this.#mediaSenders.get('screen'), this.#mediaSenders.get('screenAudio')].filter(Boolean);
        this._screenSender = this.#mediaSenders.get('screen') || null;
        this.#sendFrame({ kind: 'vl-screen-start', streamId: screen.id, audio: !!screenAudio });
      } else await this.#getMedia(type, { ...(media || {}), quality });
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer); // trickle ICE via signaling
      const payload = this.#makePayload(type, { type: pc.localDescription.type, sdp: pc.localDescription.sdp }, { protocol: 'voxlink-2.2-reserved-media', mediaSlots: ['microphone','camera','screen','screenAudio'] });
      this.pendingInvite = payload;
      await this.#sigSend({ to, kind: 'offer', data: payload });
      this.emit('callStarted', { to, type, payload });
      return payload;
    }

    async acceptIncomingCall({ mediaType, media } = {}) {
      const pending = this.#sig.pendingIncoming;
      if (!pending) throw new Error('No incoming call to accept.');
      this.#sig.pendingIncoming = null;
      this.#sig.peerId = pending.from;
      const type = mediaType || pending.payload?.payload?.type || 'audio';
      if (pending.payload?.payload?.protocol !== 'voxlink-2.2-reserved-media') throw new Error('This incoming invitation does not reserve VoxLink 2.2 media channels.');
      if (!['chat', 'audio', 'video', 'screen'].includes(type)) throw new Error('Unsupported media type.');
      const pc = this.#createPeer();
      this.role = 'answerer';
      this.pendingMediaType = type;
      await pc.setRemoteDescription(pending.payload.payload.description);
      await this.#flushPendingIce();
      this.#mapRemoteMediaSlots();
      if (type !== 'screen') await this.#getMedia(type, media || {});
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
      const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const timeout = setTimeout(() => controller?.abort(), this.options.signalingTimeout || 15000);
      let res;
      try {
        res = await fetch(this.#sig.url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: this.options.signalingCredentials || 'same-origin',
          signal: controller?.signal,
          body: JSON.stringify({ action, id: this.user.id, ...body })
        });
      } catch (error) {
        if (error?.name === 'AbortError') throw new Error(`Signaling request timed out (${action}).`);
        throw error;
      } finally { clearTimeout(timeout); }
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

    /* ---------------- diagnostics / helpers ---------------- */

    async testMediaPermissions() {
      const result = { secureContext: isSecureMediaContext(), mediaDevices: !!navigator.mediaDevices,
        getUserMedia: !!navigator.mediaDevices?.getUserMedia, getDisplayMedia: !!navigator.mediaDevices?.getDisplayMedia,
        microphone: 'unknown', camera: 'unknown', screen: 'requires-user-action' };
      if (navigator.permissions?.query) {
        for (const kind of ['microphone', 'camera']) {
          try { result[kind] = (await navigator.permissions.query({ name: kind })).state; } catch {}
        }
      }
      this.emit('mediaCapabilities', result);
      return result;
    }

    async getNetworkInformation() {
      const connection = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      return { online: navigator.onLine, effectiveType: connection?.effectiveType || null,
        downlink: connection?.downlink ?? null, rtt: connection?.rtt ?? null, saveData: !!connection?.saveData,
        peerConnection: this.pc?.connectionState || 'new', ice: this.pc?.iceConnectionState || 'new', latency: this.lastLatency };
    }

    async waitForDataChannel(timeout = 15000) {
      if (this.channel?.readyState === 'open') return this.channel;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => { cleanup(); reject(new Error('Timed out waiting for the data channel.')); }, timeout);
        const cleanup = () => { clearTimeout(timer); offOpen(); offClose(); };
        const offOpen = this.on('chatReady', ({ channel }) => { cleanup(); resolve(channel); });
        const offClose = this.on('chatClosed', () => { cleanup(); reject(new Error('Data channel closed before opening.')); });
      });
    }

    /* ---------------- hangup / destroy ---------------- */

    async hangup() {
      if (this.#sig.online && this.#sig.peerId) {
        await this.#sigSend({ to: this.#sig.peerId, kind: 'hangup', data: {} }).catch(() => {});
      }
      const local = this.localStream;
      const screen = this.screenStream;
      this.localStream = null;
      this.screenStream = null;
      local?.getTracks().forEach((track) => track.stop());
      screen?.getTracks().forEach((track) => track.stop());
      this._screenSender = null;
      this._screenSenders = [];
      this.#disposePeer();
      this.remoteStream = new MediaStream();
      this.remoteVideoStream = new MediaStream();
      this.remoteScreenStream = new MediaStream();
      this.remoteAudioStream = new MediaStream();
      this.#remoteScreenStreamIds.clear();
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
    static get qualityPresets() { return { ...QUALITY_PRESETS }; }
  }

  VoxLink.VoxLink = VoxLink;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = VoxLink;
  }
  global.VoxLink = VoxLink;
})(typeof globalThis !== 'undefined' ? globalThis : this);
