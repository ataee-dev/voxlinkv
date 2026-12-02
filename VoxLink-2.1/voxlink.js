/**
 * VoxLink 2.1 — Unified Browser Communication SDK
 * Static P2P mode + optional account/server mode.
 * No framework dependency. ES module.
 */
const VERSION = "2.1.0";
const DEFAULT_ICE = [{ urls: "stun:stun.l.google.com:19302" }];
const CHUNK = 16 * 1024;
const FILE_LIMIT = 100 * 1024 * 1024;
const DEFAULTS = {
  mode: "static", apiUrl: null, storage: true,
  iceServers: DEFAULT_ICE, iceTimeout: 25000,
  maxMessageLength: 20000, maxFileSize: FILE_LIMIT,
  quality: "balanced", fileChunkSize: CHUNK,
  pollInterval: 2200, autoReconnect: false
};

function makeId(prefix="VL") {
  const b = new Uint8Array(16); crypto.getRandomValues(b);
  return prefix + "_" + [...b].map(x=>x.toString(16).padStart(2,"0")).join("");
}
function wait(ms) { return new Promise(r=>setTimeout(r,ms)); }
function parseJSON(v) {
  if (typeof v !== "string") return v;
  try { return JSON.parse(v); } catch { throw new Error("کد اتصال معتبر نیست یا ناقص کپی شده است."); }
}
function bytesToBase64(bytes) {
  let s=""; for(let i=0;i<bytes.length;i+=0x8000) s+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
  return btoa(s);
}
function base64ToBytes(s) {
  const raw=atob(s), out=new Uint8Array(raw.length);
  for(let i=0;i<raw.length;i++) out[i]=raw.charCodeAt(i);
  return out;
}
async function waitIce(pc, timeout) {
  if(pc.iceGatheringState==="complete") return;
  await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{clean();reject(new Error("مهلت آماده‌سازی اتصال تمام شد؛ شبکه یا TURN را بررسی کنید."));},timeout);
    const changed=()=>{if(pc.iceGatheringState==="complete"){clean();resolve();}};
    const clean=()=>{clearTimeout(timer);pc.removeEventListener("icegatheringstatechange",changed);};
    pc.addEventListener("icegatheringstatechange",changed); changed();
  });
}
const QUALITY = {
  low:      { audio:{echoCancellation:true,noiseSuppression:true,autoGainControl:true}, video:{width:{ideal:320},height:{ideal:240},frameRate:{ideal:15,max:20}, bitrate:250000,fps:15 },
              audioBitrate:24000 },
  balanced: { audio:{echoCancellation:true,noiseSuppression:true,autoGainControl:true}, video:{width:{ideal:640},height:{ideal:360},frameRate:{ideal:24,max:30}, bitrate:800000,fps:24 },
              audioBitrate:48000 },
  high:     { audio:{echoCancellation:true,noiseSuppression:true,autoGainControl:true}, video:{width:{ideal:1280},height:{ideal:720},frameRate:{ideal:30,max:30}, bitrate:1800000,fps:30 },
              audioBitrate:64000 },
  ultra:    { audio:{echoCancellation:true,noiseSuppression:true,autoGainControl:true}, video:{width:{ideal:1920},height:{ideal:1080},frameRate:{ideal:30,max:60}, bitrate:3500000,fps:30 },
              audioBitrate:96000 }
};

export class VoxLink {
  constructor(options={}) {
    this.options={...DEFAULTS,...options};
    if(!["static","server"].includes(this.options.mode)) throw new Error("mode must be static or server");
    this.events=new Map(); this.pc=null; this.channel=null; this.localStream=null;
    this.remoteStream=new MediaStream(); this.user=null; this.token=options.token||"";
    this.role=null; this.pendingInvite=null; this.pendingMedia="chat";
    this.fileBuffers=new Map(); this.fileMeta=new Map(); this.pollTimer=null;
    this.cursor=0; this.polling=false; this.closed=false;
    this.user=this._loadIdentity();
  }
  _loadIdentity() {
    const key=this.options.identityStorageKey||"voxlink.identity.v2";
    let saved=null;
    if(this.options.storage) try{saved=JSON.parse(localStorage.getItem(key)||"null")}catch{}
    const identity={id:this.options.userId||saved?.id||makeId("VX"),
      username:this.options.username||saved?.username||("guest_"+Math.random().toString(36).slice(2,8)),
      displayName:this.options.displayName||saved?.displayName||"مهمان",
      mode:this.options.mode};
    if(this.options.storage) try{localStorage.setItem(key,JSON.stringify(identity))}catch{}
    return identity;
  }
  on(name,fn){if(typeof fn!=="function")throw new TypeError("callback must be a function");if(!this.events.has(name))this.events.set(name,new Set());this.events.get(name).add(fn);return()=>this.off(name,fn)}
  off(name,fn){this.events.get(name)?.delete(fn)}
  emit(name,data={}){for(const fn of this.events.get(name)||[])try{fn(data)}catch(e){console.error("[VoxLink event]",e)}}
  get identity(){return {...this.user}}
  get connectionState(){return this.pc?.connectionState||"new"}
  get dataChannelState(){return this.channel?.readyState||"closed"}
  get capabilities(){return {text:true,files:true,images:true,audio:true,video:true,accounts:this.options.mode==="server",userSearch:this.options.mode==="server",persistentHistory:this.options.mode==="server",groups:false,screenShare:!!navigator.mediaDevices?.getDisplayMedia}}
  setQuality(level){if(!QUALITY[level])throw new Error("quality must be low, balanced, high, or ultra");this.options.quality=level;this.emit("qualityChanged",{quality:level});return QUALITY[level]}
  getQuality(){return this.options.quality}
  async _api(action,data={},method="POST"){
    if(this.options.mode!=="server"||!this.options.apiUrl)throw new Error("این قابلیت به حالت server و apiUrl نیاز دارد.");
    const url=new URL(this.options.apiUrl,location.href);
    if(method==="GET")Object.entries({action,...data}).forEach(([k,v])=>url.searchParams.set(k,String(v)));
    const res=await fetch(url,{method,headers:{...(method==="GET"?{}:{"Content-Type":"application/json"}),...(this.token?{Authorization:`Bearer ${this.token}`}:{})},...(method==="GET"?{}:{body:JSON.stringify({action,...data})})});
    const raw=await res.text();let out;try{out=JSON.parse(raw)}catch{throw new Error("پاسخ API معتبر نیست.");}
    if(!res.ok||out.ok===false)throw new Error(out.error||`HTTP ${res.status}`);return out;
  }
  async register({username,password,displayName=""}){const r=await this._api("register",{username,password,displayName});this._session(r);return r.user}
  async login({username,password}){const r=await this._api("login",{username,password});this._session(r);return r.user}
  _session(r){this.token=r.token;this.user={...r.user,mode:"server"};try{localStorage.setItem("voxlink.token",r.token)}catch{}this.emit("authenticated",{user:this.identity})}
  async me(){const r=await this._api("me",{},"GET");this.user={...r.user,mode:"server"};return this.identity}
  async logout(){this.stop();if(this.options.mode==="server"&&this.token)try{await this._api("logout")}catch{}this.token="";try{localStorage.removeItem("voxlink.token")}catch{}this.emit("logout")}
  async updateProfile(data){const r=await this._api("profile",data);this.user={...r.user,mode:"server"};return this.identity}
  async searchUsers(q,limit=20){return (await this._api("users",{q,limit},"GET")).users}
  async getUser(id){return (await this._api("user",{id},"GET")).user}
  async addContact(userId){return this._api("contact_add",{userId})}
  async contacts(){return (await this._api("contacts",{},"GET")).contacts}
  async conversations(){return (await this._api("conversations",{},"GET")).conversations}
  async history(peerId,opts={}){return (await this._api("history",{peerId,...opts},"GET")).messages}
  async markRead(peerId){return this._api("read",{peerId})}
  async deleteMessage(messageId){return this._api("message_delete",{messageId})}
  async sendMessage(peerId,text,opts={}){
    if(!String(text).trim())throw new Error("پیام خالی است.");
    if(this.options.mode==="server"){const r=await this._api("message_send",{peerId,text:String(text),replyTo:opts.replyTo||null});this.emit("messageSent",{message:r.message});return r.message}
    return this._sendP2P({type:"text",text:String(text),replyTo:opts.replyTo||null});
  }
  async sendFile(peerId,file,opts={}){
    if(!(file instanceof Blob))throw new TypeError("file must be a File or Blob");
    if(file.size>this.options.maxFileSize)throw new Error(`حداکثر حجم مجاز ${Math.round(this.options.maxFileSize/1048576)} مگابایت است.`);
    if(this.options.mode==="server"){
      const form=new FormData();form.append("action","upload");form.append("peerId",peerId);form.append("caption",opts.caption||"");form.append("file",file,file.name||"file");
      const res=await fetch(this.options.apiUrl,{method:"POST",headers:{Authorization:`Bearer ${this.token}`},body:form});
      const r=await res.json();if(!res.ok||r.ok===false)throw new Error(r.error||"ارسال فایل ناموفق بود");this.emit("fileSent",{file:r.file});return r.file;
    }
    if(!this.channel||this.channel.readyState!=="open")throw new Error("ابتدا اتصال P2P را برقرار کنید.");
    const id=makeId("FILE"),meta={id,name:file.name||"file",type:file.type||"application/octet-stream",size:file.size,caption:opts.caption||"",lastModified:file.lastModified||Date.now()};
    this.channel.send(JSON.stringify({vx:1,type:"file-start",meta}));
    const reader=file.stream().getReader();let sent=0;
    while(true){const {done,value}=await reader.read();if(done)break;
      for(let i=0;i<value.length;i+=this.options.fileChunkSize){
        const chunk=value.subarray(i,Math.min(i+this.options.fileChunkSize,value.length));
        while(this.channel.bufferedAmount>2*1024*1024)await new Promise(resolve=>{const f=()=>{this.channel.removeEventListener("bufferedamountlow",f);resolve()};this.channel.addEventListener("bufferedamountlow",f,{once:true});});
        this.channel.send(JSON.stringify({vx:1,type:"file-chunk",id,data:bytesToBase64(chunk)}));sent+=chunk.length;
        this.emit("fileProgress",{id,loaded:sent,total:file.size,percent:file.size?Math.round(sent/file.size*100):100});
      }
    }
    this.channel.send(JSON.stringify({vx:1,type:"file-end",id}));this.emit("fileSent",{file:meta});return meta;
  }
  async sendVoice(peerId,blob,opts={}){const ext=blob.type.includes("ogg")?"ogg":"webm";return this.sendFile(peerId,new File([blob],`voice-${Date.now()}.${ext}`,{type:blob.type||"audio/webm"}),{...opts,caption:opts.caption||"پیام صوتی"})}
  async sendImage(peerId,file,opts={}){if(!file.type?.startsWith("image/"))throw new Error("فایل انتخاب‌شده تصویر نیست.");return this.sendFile(peerId,file,opts)}
  async createInvite({type="chat",videoQuality=this.options.quality,audio=true,video=type==="video"}={}){
    if(!["chat","audio","video"].includes(type))throw new Error("type must be chat, audio, or video");
    this._resetPeer();this.role="offerer";this.pendingMedia=type;this.setQuality(videoQuality);
    const pc=this._newPeer();this.channel=pc.createDataChannel("voxlink-unified",{ordered:true});this._attachChannel(this.channel);
    if(type!=="chat")await this._acquireMedia({audio,video});
    const offer=await pc.createOffer();await pc.setLocalDescription(offer);await waitIce(pc,this.options.iceTimeout);
    const payload={v:2,kind:"voxlink-invite",createdAt:Date.now(),from:this.identity,media:{type,quality:videoQuality},description:{type:pc.localDescription.type,sdp:pc.localDescription.sdp}};
    this.pendingInvite=payload;this.emit("inviteCreated",{payload,text:JSON.stringify(payload)});return payload;
  }
  async acceptInvite(input,{quality=this.options.quality}={}){
    const invite=parseJSON(input);
    if(invite?.v!==2||invite.kind!=="voxlink-invite"||!invite.description?.sdp)throw new Error("کد دعوت VoxLink 2 معتبر نیست.");
    this._resetPeer();this.role="answerer";this.pendingMedia=invite.media?.type||"chat";this.setQuality(quality);
    const pc=this._newPeer();await pc.setRemoteDescription(invite.description);
    if(this.pendingMedia!=="chat")await this._acquireMedia({audio:true,video:this.pendingMedia==="video"});
    const answer=await pc.createAnswer();await pc.setLocalDescription(answer);await waitIce(pc,this.options.iceTimeout);
    const payload={v:2,kind:"voxlink-answer",createdAt:Date.now(),from:this.identity,to:invite.from?.id,description:{type:pc.localDescription.type,sdp:pc.localDescription.sdp}};
    this.pendingInvite=payload;this.emit("answerCreated",{payload,text:JSON.stringify(payload)});return payload;
  }
  async applyAnswer(input){
    const answer=parseJSON(input);if(!this.pc||this.role!=="offerer")throw new Error("ابتدا دعوت اتصال بسازید.");
    if(answer?.v!==2||answer.kind!=="voxlink-answer"||!answer.description?.sdp)throw new Error("پاسخ اتصال معتبر نیست.");
    await this.pc.setRemoteDescription(answer.description);this.emit("answerApplied",{from:answer.from});return true;
  }
  async connect(peerId,{type="chat",videoQuality=this.options.quality}={}){
    if(this.options.mode!=="server")throw new Error("اتصال خودکار فقط در server mode فعال است؛ در static mode از createInvite استفاده کنید.");
    const invite=await this._api("signal",{peerId,kind:"offer-request",payload:{type,videoQuality}});
    return invite;
  }
  _newPeer(){
    const pc=new RTCPeerConnection({iceServers:this.options.iceServers});this.pc=pc;this.remoteStream=new MediaStream();
    pc.ontrack=e=>{const s=e.streams?.[0];if(s)s.getTracks().forEach(t=>{if(!this.remoteStream.getTracks().some(x=>x.id===t.id))this.remoteStream.addTrack(t)});else this.remoteStream.addTrack(e.track);this.emit("remoteStream",{stream:this.remoteStream,track:e.track})};
    pc.onconnectionstatechange=()=>{this.emit("connectionStateChange",{state:pc.connectionState});if(["failed","disconnected"].includes(pc.connectionState))this.emit("networkWarning",{state:pc.connectionState})};
    pc.ondatachannel=e=>this._attachChannel(e.channel);
    return pc;
  }
  _attachChannel(ch){
    this.channel=ch;ch.binaryType="arraybuffer";ch.bufferedAmountLowThreshold=512*1024;
    ch.onopen=()=>{this.emit("ready",{identity:this.identity});this.emit("chatReady",{channel:ch})};
    ch.onclose=()=>this.emit("chatClosed");
    ch.onmessage=e=>this._receiveData(e.data);
    ch.onerror=e=>this.emit("error",{error:new Error("خطای کانال ارتباطی"),detail:e});
  }
  _receiveData(raw){
    let m;try{m=JSON.parse(raw)}catch{this.emit("data",{data:raw});return}
    if(m.vx!==1){this.emit("data",{data:m});return}
    if(m.type==="text"){this.emit("message",{id:m.id,text:m.text,from:m.from,timestamp:m.timestamp,replyTo:m.replyTo});return}
    if(m.type==="file-start"){this.fileBuffers.set(m.meta.id,[]);this.fileMeta.set(m.meta.id,m.meta);this.emit("fileIncoming",{file:m.meta});return}
    if(m.type==="file-chunk"){const b=this.fileBuffers.get(m.id);if(b)b.push(base64ToBytes(m.data));const meta=this.fileMeta.get(m.id);if(meta)this.emit("fileProgress",{id:m.id,loaded:b.reduce((n,x)=>n+x.length,0),total:meta.size});return}
    if(m.type==="file-end"){const meta=this.fileMeta.get(m.id),parts=this.fileBuffers.get(m.id)||[];if(meta){const blob=new Blob(parts,{type:meta.type});const file={...meta,blob,url:URL.createObjectURL(blob)};this.emit("file",{file});this.emit(meta.type.startsWith("image/")?"image":"fileReceived",{file});}this.fileBuffers.delete(m.id);this.fileMeta.delete(m.id);return}
    if(m.type==="typing"){this.emit("typing",{from:m.from,active:m.active});return}
    if(m.type==="read"){this.emit("messageRead",{id:m.id,from:m.from});return}
    this.emit("data",{data:m});
  }
  _sendP2P(payload){
    if(!this.channel||this.channel.readyState!=="open")throw new Error("اتصال P2P برقرار نیست.");
    const message={vx:1,type:"text",id:makeId("MSG"),text:payload.text,replyTo:payload.replyTo,from:this.identity,timestamp:Date.now()};
    this.channel.send(JSON.stringify(message));this.emit("messageSent",{message});return message;
  }
  sendTyping(active=true){if(this.channel?.readyState==="open")this.channel.send(JSON.stringify({vx:1,type:"typing",active,from:this.identity}))}
  async _acquireMedia({audio=true,video=false}={}){
    if(!navigator.mediaDevices?.getUserMedia)throw new Error("دسترسی به میکروفون/دوربین ممکن نیست؛ از HTTPS یا localhost استفاده کنید.");
    const q=QUALITY[this.options.quality];
    this.localStream=await navigator.mediaDevices.getUserMedia({audio:audio?q.audio:false,video:video?q.video:false});
    for(const track of this.localStream.getTracks())this.pc.addTrack(track,this.localStream);
    this.emit("localStream",{stream:this.localStream});
    for(const sender of this.pc.getSenders()){
      const p=sender.getParameters();p.encodings=p.encodings?.length?p.encodings:[{}];
      if(sender.track?.kind==="video"){p.encodings[0].maxBitrate=q.video.bitrate;p.encodings[0].maxFramerate=q.video.fps}
      if(sender.track?.kind==="audio")p.encodings[0].maxBitrate=q.audioBitrate;
      try{await sender.setParameters(p)}catch{}
    }
    return this.localStream;
  }
  async setMicrophoneEnabled(enabled){const tracks=this.localStream?.getAudioTracks()||[];tracks.forEach(t=>t.enabled=!!enabled);this.emit("microphoneChanged",{enabled:!!enabled});return !!tracks.length}
  async setCameraEnabled(enabled){const tracks=this.localStream?.getVideoTracks()||[];tracks.forEach(t=>t.enabled=!!enabled);this.emit("cameraChanged",{enabled:!!enabled});return !!tracks.length}
  async changeQuality(level){
    this.setQuality(level);const q=QUALITY[level];
    for(const sender of this.pc?.getSenders()||[]){if(!sender.track)continue;const p=sender.getParameters();p.encodings=p.encodings?.length?p.encodings:[{}];if(sender.track.kind==="video"){p.encodings[0].maxBitrate=q.video.bitrate;p.encodings[0].maxFramerate=q.video.fps}else if(sender.track.kind==="audio")p.encodings[0].maxBitrate=q.audioBitrate;try{await sender.setParameters(p)}catch{}}
    this.emit("qualityApplied",{quality:level});return level;
  }
  async shareScreen(){
    if(!navigator.mediaDevices?.getDisplayMedia)throw new Error("اشتراک‌گذاری صفحه در این مرورگر پشتیبانی نمی‌شود.");
    if(!this.pc)throw new Error("ابتدا تماس برقرار کنید.");
    const stream=await navigator.mediaDevices.getDisplayMedia({video:true,audio:false});
    const track=stream.getVideoTracks()[0],sender=this.pc.getSenders().find(s=>s.track?.kind==="video");
    if(sender)await sender.replaceTrack(track);else this.pc.addTrack(track,stream);
    track.onended=()=>this.emit("screenShareEnded");this.emit("screenShareStarted",{stream});return stream;
  }
  setRemoteAudioElement(el){el.autoplay=true;el.playsInline=true;el.srcObject=this.remoteStream;return el.play?.().catch(()=>{})}
  setRemoteVideoElement(el){el.autoplay=true;el.playsInline=true;el.srcObject=this.remoteStream;return el.play?.().catch(()=>{})}
  getLocalStream(){return this.localStream}
  getRemoteStream(){return this.remoteStream}
  async hangup(){this.localStream?.getTracks().forEach(t=>t.stop());this.localStream=null;this.pc?.close();this.pc=null;this.channel=null;this.remoteStream=new MediaStream();this.role=null;this.pendingInvite=null;this.emit("hangup")}
  _resetPeer(){this.pc?.close();this.pc=null;this.channel=null;this.localStream?.getTracks().forEach(t=>t.stop());this.localStream=null;this.remoteStream=new MediaStream();this.fileBuffers.clear();this.fileMeta.clear()}
  async start(){if(this.options.mode==="server"){if(!this.token)try{this.token=localStorage.getItem("voxlink.token")||""}catch{}if(!this.token)throw new Error("برای server mode ابتدا وارد حساب شوید.");await this.me();this._poll()}this.emit("started",{identity:this.identity,capabilities:this.capabilities});return this}
  _poll(){if(this.pollTimer)return;this.pollTimer=setInterval(async()=>{if(this.polling)return;this.polling=true;try{const r=await this._api("events",{after:this.cursor},"GET");this.cursor=r.cursor||this.cursor;(r.events||[]).forEach(e=>this.emit(e.type,e.data||{}))}catch(e){this.emit("error",{error:e})}finally{this.polling=false}},this.options.pollInterval)}
  stop(){if(this.pollTimer)clearInterval(this.pollTimer);this.pollTimer=null}
  async destroy(){this.stop();await this.hangup();this.events.clear();this.closed=true}
  static createIdentity(options={}){return {id:options.userId||makeId("VX"),username:options.username||"guest",displayName:options.displayName||"مهمان"}}
  static parseInvite(value){const p=parseJSON(value);if(p?.v!==2||!["voxlink-invite","voxlink-answer"].includes(p.kind))throw new Error("فرمت دعوت VoxLink معتبر نیست.");return p}
}
export default VoxLink;
