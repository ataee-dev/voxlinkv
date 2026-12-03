/*!
 * VoxLink v2.2.0 — Pre-negotiated media channels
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

  const VERSION = '2.2.0';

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
        iceGatheringTimeout: options.iceGatheringTimeout ?? 12000,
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
      const pc = new RTCPeerConnection({ iceServers: this.options.iceServers, bundlePolicy: 'max-bundle' });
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
      }