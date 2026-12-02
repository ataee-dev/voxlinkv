import VoxLink from "../src/voxlink.js";

const $ = (id) => document.getElementById(id);
const vox = new VoxLink({ username: $("username").value, iceGatheringTimeout: 30000 });

function status(id, text, kind = "") {
  const el = $(id); el.textContent = text; el.className = `status ${kind}`;
}
function showPayload(id, payload) { $(id).value = JSON.stringify(payload); }
function parse(text) { return VoxLink.parsePairingData(text); }
function logMessage(text, mine = false, sender = "") {
  const div = document.createElement("div");
  div.className = `msg ${mine ? "me" : ""}`;
  const body = document.createElement("div"); body.textContent = text;
  const meta = document.createElement("small"); meta.textContent = `${sender || (mine ? "شما" : "طرف مقابل")} · ${new Date().toLocaleTimeString("fa-IR")}`;
  div.append(body, meta); $("messages").append(div); $("messages").scrollTop = $("messages").scrollHeight;
}
function bindEvents() {
  vox.on("chatReady", () => status("chatStatus", "کانال چت P2P آماده است.", "ok"));
  vox.on("message", m => logMessage(m.text, false, m.from?.username || m.from?.id || "کاربر"));
  vox.on("messageSent", m => logMessage(m.text, true));
  vox.on("connectionStateChange", e => status("connection", `وضعیت اتصال: ${e.state}`, e.state === "connected" ? "ok" : ""));
  vox.on("iceStateChange", e => status("connection", `ICE: ${e.state}`, ["connected","completed"].includes(e.state) ? "ok" : ""));
  vox.on("networkWarning", e => status("connection", `هشدار شبکه: ${e.state}. ممکن است TURN لازم باشد.`, "bad"));
  vox.on("remoteStream", e => {
    $("remoteAudio").srcObject = e.stream;
    $("remoteVideo").srcObject = e.stream;
    $("remoteAudio").play().catch(()=>{});
    $("remoteVideo").play().catch(()=>{});
  });
  vox.on("callInviteCreated", e => {
    showPayload("offer", e.payload);
    status("chatStatus", "دعوت‌نامه تماس ساخته شد؛ آن را برای طرف مقابل ارسال کنید.", "ok");
  });
  vox.on("callAnswerCreated", e => showPayload("answer", e.payload));
}
bindEvents();

$("identity").textContent = `${vox.identity.username} · ${vox.identity.id}`;
$("createInvite").onclick = async () => {
  try {
    status("chatStatus", "در حال ساخت Offer و جمع‌آوری ICE...");
    const payload = await vox.createInvite({ type: $("inviteType").value });
    showPayload("offer", payload);
    $("qr").innerHTML = "";
    status("chatStatus", "Offer آماده است. آن را برای طرف مقابل بفرستید.", "ok");
  } catch (e) { status("chatStatus", e.message, "bad"); }
};
$("acceptInvite").onclick = async () => {
  try {
    status("chatStatus", "در حال بررسی دعوت و ساخت Answer...");
    const invite = parse($("incomingOffer").value);
    const selected = $("acceptType").value;
    const answer = await vox.acceptInvite(invite, { mediaType: selected === "same" ? undefined : selected });
    showPayload("answer", answer);
    status("chatStatus", "Answer آماده است؛ برای میزبان ارسال کنید.", "ok");
  } catch (e) { status("chatStatus", e.message, "bad"); }
};
$("applyAnswer").onclick = async () => {
  try {
    await vox.applyAnswer(parse($("answerInput").value));
    status("chatStatus", "Answer ثبت شد؛ در انتظار اتصال P2P...", "ok");
  } catch (e) { status("chatStatus", e.message, "bad"); }
};
$("send").onclick = () => {
  try { vox.sendMessage($("message").value); $("message").value = ""; }
  catch (e) { status("chatStatus", e.message, "bad"); }
};
$("message").addEventListener("keydown", e => { if (e.key === "Enter") $("send").click(); });
$("copyOffer").onclick = () => navigator.clipboard.writeText($("offer").value).catch(() => status("chatStatus", "کپی خودکار ممکن نیست؛ متن را دستی انتخاب کنید.", "bad"));
$("copyAnswer").onclick = () => navigator.clipboard.writeText($("answer").value).catch(() => status("chatStatus", "کپی خودکار ممکن نیست؛ متن را دستی انتخاب کنید.", "bad"));
$("showQR").onclick = () => {
  if (!$("offer").value.trim()) return status("chatStatus", "ابتدا Offer بسازید.", "bad");
  if (!window.QRCode) return status("chatStatus", "کتابخانه QR بارگذاری نشده است؛ کد متنی همچنان قابل استفاده است.", "bad");
  $("qr").innerHTML = "";
  new QRCode($("qr"), { text: $("offer").value, width: 180, height: 180, correctLevel: QRCode.CorrectLevel.L });
};
$("callAudio").onclick = async () => {
  try {
    const payload = await vox.call({ type: "audio" });
    if (payload) showPayload("offer", payload);
    status("chatStatus", "دعوت‌نامه صوتی ساخته شد؛ آن را ارسال کنید.", "ok");
  } catch (e) { status("chatStatus", e.message, "bad"); }
};
$("callVideo").onclick = async () => {
  try {
    const payload = await vox.call({ type: "video" });
    if (payload) showPayload("offer", payload);
    status("chatStatus", "دعوت‌نامه تصویری ساخته شد؛ آن را ارسال کنید.", "ok");
  } catch (e) { status("chatStatus", e.message, "bad"); }
};
$("hangup").onclick = async () => { await vox.hangup(); status("chatStatus", "ارتباط قطع شد."); };
$("username").addEventListener("change", () => {
  status("identity", "نام جدید در نمونه بعدی بارگذاری اعمال می‌شود. برای تغییر شناسه، حافظه سایت را پاک کنید.");
});
