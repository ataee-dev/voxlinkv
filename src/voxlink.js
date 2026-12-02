const DEFAULT_ICE_SERVERS = [
  { urls: "stun:stun.l.google.com:19302" },
  { urls: "stun:stun.cloudflare.com:3478" }
];

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function makeId(prefix = "VL") {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  return `${prefix}-${Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("").toUpperCase()}`;
}

function safeJsonParse(value) {
  if (typeof value !== "string") throw new TypeError("Pairing data must be a string.");
  try { return JSON.parse(value); }
  catch { throw new Error("Invalid VoxLink pairing data. Make sure the full code was copied."); }
}

function normalizeDescription(value, expectedType) {
  const data = typeof value === "string" ? safeJsonParse(value) : value;
  if (!data || data.v !== 1 || data.kind !== "voxlink-pairing") {
    throw new Error("Unsupported or invalid VoxLink pairing payload.");
  }
  if (expectedType && data.payload?.type !== expectedType) {
    throw new Error(`Expected a ${expectedType} payload.`);
  }
  if (!data.payload?.description?.type || !data.payload?.description?.sdp) {
    throw new Error("Pairing payload does not contain a valid WebRTC description.");
  }
  return data;
}

function waitForIceGathering(pc, timeoutMs) {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("ICE gathering timed out. Try again or configure a TURN server."));
    }, timeoutMs);
    const onState = () => {
      if (pc.iceGatheringState === "complete") {
        cleanup();
        resolve();
      }
    };
    const cleanup = () => {
      clearTimeout(timer);
      pc.removeEventListener("icegatheringstatechange", onState);
    };
    pc.addEventListener("icegatheringstatechange", onState);
    onState();
  });
}

export class VoxLink {
  constructor(options = {}) {
    if (typeof RTCPeerConnection === "undefined") {
      throw new Error("VoxLink requires a browser with WebRTC support.");
    }
    this.options = {
      iceServers: options.iceServers ?? DEFAULT_ICE_SERVERS,
      iceGatheringTimeout: options.iceGatheringTimeout ?? 20000,
      dataChannelLabel: options.dataChannelLabel ?? "voxlink-chat",
      maxMessageLength: options.maxMessageLength ?? 16000,
      storage: options.storage ?? true,
      ...options
    };
    this.user = this.#loadIdentity(options);
    this.pc = null;
    this.channel = null;
    this.localStream = null;
    this.remoteStream = new MediaStream();
    this.role = null;
    this.pendingInvite = null;
    this.pendingMediaType = "chat";
    this.closed = false;
    this.events = new Map();
    this._makingOffer = false;
    this._ignoreOffer = false;
  }

  #loadIdentity(options) {
    const storageKey = options.identityStorageKey ?? "voxlink.identity.v1";
    let saved = null;
    if (this.options?.storage !== false && options.storage !== false) {
      try { saved = JSON.parse(localStorage.getItem(storageKey) || "null"); } catch {}
    }
    const id = options.userId || saved?.id || makeId();
    const username = options.username || saved?.username || `User-${id.slice(-4)}`;
    const identity = { id, username };
    if (options.storage !== false) {
      try { localStorage.setItem(storageKey, JSON.stringify(identity)); } catch {}
    }
    return identity;
  }

  on(eventName, callback) {
    if (typeof callback !== "function") throw new TypeError("Event callback must be a function.");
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

  get identity() {
    return { ...this.user };
  }

  get connectionState() {
    return this.pc?.connectionState ?? "new";
  }

  get dataChannelState() {
    return this.channel?.readyState ?? "closed";
  }

  #createPeer() {
    this.#disposePeer();
    this.closed = false;
    this.remoteStream = new MediaStream();
    const pc = new RTCPeerConnection({ iceServers: this.options.iceServers });
    this.pc = pc;

    pc.addEventListener("iceconnectionstatechange", () => {
      this.emit("iceStateChange", { state: pc.iceConnectionState });
      if (["failed", "disconnected"].includes(pc.iceConnectionState)) {
        this.emit("networkWarning", { state: pc.iceConnectionState });
      }
    });
    pc.addEventListener("connectionstatechange", () => {
      this.emit("connectionStateChange", { state: pc.connectionState });
    });
    pc.addEventListener("track", (event) => {
      const stream = event.streams?.[0];
      if (stream) {
        this.remoteStream = stream;
      } else {
        this.remoteStream.addTrack(event.track);
      }
      this.emit("remoteStream", { stream: this.remoteStream, track: event.track });
    });
    pc.addEventListener("datachannel", (event) => this.#attachChannel(event.channel));

    return pc;
  }

  #attachChannel(channel) {
    this.channel = channel;
    channel.addEventListener("open", () => {
      this.emit("chatReady", { channel });
      this.emit("ready", { identity: this.identity });
    });
    channel.addEventListener("close", () => this.emit("chatClosed", {}));
    channel.addEventListener("message", (event) => {
      let message;
      try { message = JSON.parse(event.data); }
      catch { this.emit("protocolError", { data: event.data }); return; }
      if (message?.kind === "voxlink-message") {
        this.emit("message", {
          id: message.id,
          text: message.text,
          from: message.from,
          timestamp: message.timestamp
        });
      } else {
        this.emit("data", { data: message });
      }
    });
    channel.addEventListener("bufferedamountlow", () => this.emit("bufferedAmountLow", {}));
  }

  #disposePeer() {
    if (this.channel) {
      try { this.channel.close(); } catch {}
    }
    if (this.pc) {
      try { this.pc.close(); } catch {}
    }
    this.channel = null;
    this.pc = null;
  }

  async #getMedia(type) {
    if (type === "chat") return null;
    if (!navigator.mediaDevices?.getUserMedia) {
      throw new Error("Microphone/camera access is unavailable. Use HTTPS or localhost.");
    }
    const constraints = type === "video"
      ? { audio: true, video: true }
      : { audio: true, video: false };
    this.localStream = await navigator.mediaDevices.getUserMedia(constraints);
    for (const track of this.localStream.getTracks()) {
      this.pc.addTrack(track, this.localStream);
    }
    this.emit("localStream", { stream: this.localStream, type });
    return this.localStream;
  }

  #makePayload(type, description, extra = {}) {
    return {
      v: 1,
      kind: "voxlink-pairing",
      createdAt: Date.now(),
      payload: {
        type,
        from: this.identity,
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

  async createInvite({ type = "chat" } = {}) {
    if (!["chat", "audio", "video"].includes(type)) throw new Error("type must be chat, audio, or video.");
    const pc = this.#createPeer();
    this.role = "offerer";
    this.pendingMediaType = type;
    this.#attachChannel(pc.createDataChannel(this.options.dataChannelLabel, { ordered: true }));
    await this.#getMedia(type);
    const offer = await pc.createOffer();
    const description = await this.#gatherAndDescribe(offer);
    const payload = this.#makePayload(type, description);
    this.pendingInvite = payload;
    this.emit("inviteCreated", { payload, text: JSON.stringify(payload) });
    return payload;
  }

  async acceptInvite(inviteInput, { mediaType } = {}) {
    const invite = normalizeDescription(inviteInput);
    const type = mediaType || invite.payload.type || "chat";
    if (!["chat", "audio", "video"].includes(type)) throw new Error("Unsupported media type.");
    const pc = this.#createPeer();
    this.role = "answerer";
    this.pendingMediaType = type;
    await pc.setRemoteDescription(invite.payload.description);
    await this.#getMedia(type);
    const answer = await pc.createAnswer();
    const description = await this.#gatherAndDescribe(answer);
    const payload = this.#makePayload(type, description, { replyTo: invite.payload.from?.id });
    this.pendingInvite = payload;
    this.emit("answerCreated", { payload, text: JSON.stringify(payload) });
    return payload;
  }

  async applyAnswer(answerInput) {
    if (!this.pc || this.role !== "offerer") throw new Error("Create an invite before applying an answer.");
    const answer = normalizeDescription(answerInput);
    if (answer.payload.description.type !== "answer") throw new Error("Expected an SDP answer.");
    await this.pc.setRemoteDescription(answer.payload.description);
    this.emit("answerApplied", { from: answer.payload.from });
    return true;
  }

  async call({ type = "audio" } = {}) {
    if (!this.pc || this.pc.connectionState === "closed") {
      return this.createInvite({ type });
    }
    if (!["audio", "video"].includes(type)) throw new Error("A call must be audio or video.");
    if (this.localStream) {
      const hasVideo = this.localStream.getVideoTracks().length > 0;
      const hasAudio = this.localStream.getAudioTracks().length > 0;
      if ((type === "video" && hasVideo) || (type === "audio" && hasAudio)) {
        this.emit("callAlreadyHasMedia", { type });
        return null;
      }
    }
    await this.#getMedia(type);
    const offer = await this.pc.createOffer();
    const description = await this.#gatherAndDescribe(offer);
    const payload = this.#makePayload(type, description, { renegotiation: true });
    this.pendingInvite = payload;
    this.emit("callInviteCreated", { payload, text: JSON.stringify(payload), type });
    return payload;
  }

  async acceptCallInvite(inviteInput, { mediaType } = {}) {
    const invite = normalizeDescription(inviteInput);
    if (!this.pc || this.pc.connectionState === "closed") {
      return this.acceptInvite(invite, { mediaType: mediaType || invite.payload.type });
    }
    await this.pc.setRemoteDescription(invite.payload.description);
    await this.#getMedia(mediaType || invite.payload.type || "audio");
    const answer = await this.pc.createAnswer();
    const description = await this.#gatherAndDescribe(answer);
    const payload = this.#makePayload(mediaType || invite.payload.type, description, {
      replyTo: invite.payload.from?.id,
      renegotiation: true
    });
    this.emit("callAnswerCreated", { payload, text: JSON.stringify(payload) });
    return payload;
  }

  async applyCallAnswer(answerInput) {
    return this.applyAnswer(answerInput);
  }

  sendMessage(text) {
    if (typeof text !== "string" || !text.trim()) throw new Error("Message cannot be empty.");
    if (text.length > this.options.maxMessageLength) throw new Error("Message is too long.");
    if (!this.channel || this.channel.readyState !== "open") {
      throw new Error("P2P chat is not connected. Establish a pairing connection first.");
    }
    const message = {
      kind: "voxlink-message",
      id: makeId("MSG"),
      text: text.trim(),
      from: this.identity,
      timestamp: Date.now()
    };
    this.channel.send(JSON.stringify(message));
    this.emit("messageSent", message);
    return message.id;
  }

  sendData(data) {
    if (!this.channel || this.channel.readyState !== "open") throw new Error("P2P data channel is not open.");
    this.channel.send(JSON.stringify({ kind: "voxlink-data", data }));
  }

  setRemoteAudioElement(element) {
    if (!element) throw new TypeError("An audio element is required.");
    element.autoplay = true;
    element.playsInline = true;
    element.srcObject = this.remoteStream;
    return element.play?.().catch(() => {});
  }

  setRemoteVideoElement(element) {
    if (!element) throw new TypeError("A video element is required.");
    element.autoplay = true;
    element.playsInline = true;
    element.srcObject = this.remoteStream;
    return element.play?.().catch(() => {});
  }

  getLocalStream() { return this.localStream; }
  getRemoteStream() { return this.remoteStream; }

  async hangup() {
    this.localStream?.getTracks().forEach(track => track.stop());
    this.localStream = null;
    this.#disposePeer();
    this.remoteStream = new MediaStream();
    this.role = null;
    this.pendingInvite = null;
    this.emit("hangup", {});
  }

  destroy() {
    this.hangup();
    this.events.clear();
    this.closed = true;
  }

  static parsePairingData(value) {
    return normalizeDescription(value);
  }

  static createIdentity({ username, userId } = {}) {
    return { id: userId || makeId(), username: username || "Guest" };
  }
}

export default VoxLink;
