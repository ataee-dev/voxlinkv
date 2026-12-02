<?php
declare(strict_types=1);
/* VoxLink 2.1 PHP backend. PHP 8.1+, PDO SQLite, Fileinfo. */
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *'); // Restrict to your domains in production.
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
if($_SERVER['REQUEST_METHOD']==='OPTIONS'){http_response_code(204);exit;}
$base=__DIR__.'/data'; if(!is_dir($base))mkdir($base,0750,true);
$db=new PDO('sqlite:'.$base.'/voxlink.sqlite');$db->setAttribute(PDO::ATTR_ERRMODE,PDO::ERRMODE_EXCEPTION);
$db->exec("PRAGMA foreign_keys=ON");
$db->exec("CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,username TEXT UNIQUE COLLATE NOCASE,display_name TEXT,password_hash TEXT,avatar TEXT DEFAULT '',invite_code TEXT UNIQUE,created_at INTEGER);
CREATE TABLE IF NOT EXISTS tokens(token_hash TEXT PRIMARY KEY,user_id TEXT,created_at INTEGER,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS contacts(user_id TEXT,peer_id TEXT,created_at INTEGER,PRIMARY KEY(user_id,peer_id));
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY,sender_id TEXT,receiver_id TEXT,body TEXT,file_json TEXT,reply_to TEXT,created_at INTEGER,read_at INTEGER DEFAULT 0,deleted INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id TEXT,type TEXT,data TEXT,created_at INTEGER);
CREATE INDEX IF NOT EXISTS msg_pair ON messages(sender_id,receiver_id,created_at);
CREATE INDEX IF NOT EXISTS event_user ON events(user_id,id);");
function out(array $v,int $status=200):never{http_response_code($status);echo json_encode($v,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES);exit;}
function inp():array{if(isset($_POST['action']))return $_POST;$x=json_decode(file_get_contents('php://input')?:'{}',true);return is_array($x)?$x:$_GET;}
function newid(string $p):string{return $p.'_'.bin2hex(random_bytes(12));}
function pub(PDO $d,string $id):?array{$s=$d->prepare('SELECT id,username,display_name,avatar,invite_code,created_at FROM users WHERE id=?');$s->execute([$id]);return $s->fetch(PDO::FETCH_ASSOC)?:null;}
function ev(PDO $d,string $uid,string $type,array $data):void{$s=$d->prepare('INSERT INTO events(user_id,type,data,created_at) VALUES(?,?,?,?)');$s->execute([$uid,$type,json_encode($data,JSON_UNESCAPED_UNICODE),time()]);}
function auth(PDO $d):string{$h=$_SERVER['HTTP_AUTHORIZATION']??'';if(!preg_match('/Bearer\s+(.+)/i',$h,$m))out(['ok'=>false,'error'=>'ابتدا وارد حساب شوید.'],401);$s=$d->prepare('SELECT user_id FROM tokens WHERE token_hash=?');$s->execute([hash('sha256',trim($m[1]))]);$u=$s->fetchColumn();if(!$u)out(['ok'=>false,'error'=>'نشست معتبر نیست.'],401);return (string)$u;}
$in=inp();$a=(string)($in['action']??$_GET['action']??'');
try{
 if($a==='register'){
  $u=strtolower(trim((string)($in['username']??'')));$p=(string)($in['password']??'');
  if(!preg_match('/^[a-z0-9_.-]{3,24}$/',$u))out(['ok'=>false,'error'=>'نام کاربری باید ۳ تا ۲۴ نویسه انگلیسی، عدد، نقطه یا خط تیره باشد.'],422);
  if(strlen($p)<10)out(['ok'=>false,'error'=>'رمز عبور باید حداقل ۱۰ نویسه باشد.'],422);
  $id=newid('VX');$code=strtoupper(bin2hex(random_bytes(4)));
  try{$s=$db->prepare('INSERT INTO users VALUES(?,?,?,?,?,?,?)');$s->execute([$id,$u,trim((string)($in['displayName']??$u)),password_hash($p,PASSWORD_DEFAULT),'',$code,time()]);}catch(PDOException){out(['ok'=>false,'error'=>'نام کاربری تکراری است.'],409);}
  $t=bin2hex(random_bytes(32));$s=$db->prepare('INSERT INTO tokens VALUES(?,?,?)');$s->execute([hash('sha256',$t),$id,time()]);out(['ok'=>true,'token'=>$t,'user'=>pub($db,$id)]);
 }
 if($a==='login'){
  $s=$db->prepare('SELECT id,password_hash FROM users WHERE username=? COLLATE NOCASE');$s->execute([trim((string)($in['username']??''))]);$r=$s->fetch(PDO::FETCH_ASSOC);
  if(!$r||!password_verify((string)($in['password']??''),$r['password_hash']))out(['ok'=>false,'error'=>'نام کاربری یا رمز عبور اشتباه است.'],401);
  $t=bin2hex(random_bytes(32));$s=$db->prepare('INSERT INTO tokens VALUES(?,?,?)');$s->execute([hash('sha256',$t),$r['id'],time()]);out(['ok'=>true,'token'=>$t,'user'=>pub($db,$r['id'])]);
 }
 $me=auth($db);
 if($a==='logout'){$token=preg_replace('/^Bearer\s+/i','',$_SERVER['HTTP_AUTHORIZATION']??'');$s=$db->prepare('DELETE FROM tokens WHERE token_hash=?');$s->execute([hash('sha256',$token)]);out(['ok'=>true]);}
 if($a==='me')out(['ok'=>true,'user'=>pub($db,$me)]);
 if($a==='profile'){$name=trim((string)($in['displayName']??''));$avatar=(string)($in['avatar']??'');$s=$db->prepare('UPDATE users SET display_name=CASE WHEN ?<>"" THEN ? ELSE display_name END,avatar=? WHERE id=?');$s->execute([$name,$name,$avatar,$me]);out(['ok'=>true,'user'=>pub($db,$me)]);}
 if($a==='users'){$q=trim((string)($_GET['q']??$in['q']??''));$lim=max(1,min(30,(int)($_GET['limit']??$in['limit']??20)));$s=$db->prepare("SELECT id,username,display_name,avatar FROM users WHERE id<>? AND (username LIKE ? OR display_name LIKE ? OR id LIKE ? OR invite_code LIKE ?) ORDER BY username LIMIT ?");$like='%'.$q.'%';$s->bindValue(1,$me);for($i=2;$i<=5;$i++)$s->bindValue($i,$like);$s->bindValue(6,$lim,PDO::PARAM_INT);$s->execute();out(['ok'=>true,'users'=>$s->fetchAll(PDO::FETCH_ASSOC)]);}
 if($a==='user')out(['ok'=>true,'user'=>pub($db,(string)($_GET['id']??$in['id']??''))]);
 if($a==='contact_add'){$peer=(string)($in['userId']??'');if($peer===$me||!pub($db,$peer))out(['ok'=>false,'error'=>'کاربر پیدا نشد.'],404);$s=$db->prepare('INSERT OR IGNORE INTO contacts VALUES(?,?,?)');$s->execute([$me,$peer,time()]);$s->execute([$peer,$me,time()]);ev($db,$peer,'contactAdded',['user'=>pub($db,$me)]);out(['ok'=>true]);}
 if($a==='contacts'){$s=$db->prepare('SELECT u.id,u.username,u.display_name,u.avatar,u.invite_code FROM contacts c JOIN users u ON u.id=c.peer_id WHERE c.user_id=? ORDER BY u.username');$s->execute([$me]);out(['ok'=>true,'contacts'=>$s->fetchAll(PDO::FETCH_ASSOC)]);}
 if($a==='message_send'){$peer=(string)($in['peerId']??'');$body=trim((string)($in['text']??''));if(!pub($db,$peer)||$peer===$me)out(['ok'=>false,'error'=>'مخاطب معتبر نیست.'],404);if($body===''||mb_strlen($body)>20000)out(['ok'=>false,'error'=>'متن پیام خالی یا بیش از حد طولانی است.'],422);$m=['id'=>newid('MSG'),'senderId'=>$me,'peerId'=>$peer,'text'=>$body,'timestamp'=>time(),'replyTo'=>$in['replyTo']??null];$s=$db->prepare('INSERT INTO messages(id,sender_id,receiver_id,body,reply_to,created_at) VALUES(?,?,?,?,?,?)');$s->execute([$m['id'],$me,$peer,$body,$m['replyTo'],$m['timestamp']]);ev($db,$peer,'message',$m);out(['ok'=>true,'message'=>$m]);}
 if($a==='upload'){
  $peer=(string)($_POST['peerId']??'');if(!pub($db,$peer))out(['ok'=>false,'error'=>'مخاطب معتبر نیست.'],404);
  if(!isset($_FILES['file'])||$_FILES['file']['error']!==UPLOAD_ERR_OK)out(['ok'=>false,'error'=>'بارگذاری ناموفق بود.'],400);
  $f=$_FILES['file'];if($f['size']>100*1024*1024)out(['ok'=>false,'error'=>'حداکثر حجم فایل ۱۰۰ مگابایت است.'],413);
  $mime=(new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);$allowed=['image/jpeg','image/png','image/gif','image/webp','application/pdf','text/plain','audio/mpeg','audio/ogg','audio/webm','video/mp4','video/webm','application/zip'];
  if(!in_array($mime,$allowed,true))out(['ok'=>false,'error'=>'نوع فایل پشتیبانی نمی‌شود.'],415);
  $dir=$base.'/uploads';if(!is_dir($dir))mkdir($dir,0750,true);$stored=bin2hex(random_bytes(20));$ext=preg_replace('/[^a-zA-Z0-9]/','',pathinfo($f['name'],PATHINFO_EXTENSION));if($ext)$stored.='.'.$ext;
  if(!move_uploaded_file($f['tmp_name'],$dir.'/'.$stored))out(['ok'=>false,'error'=>'ذخیره فایل ناموفق بود.'],500);
  $file=['id'=>newid('FILE'),'name'=>basename($f['name']),'mime'=>$mime,'size'=>(int)$f['size'],'url'=>'data/uploads/'.$stored,'caption'=>trim((string)($_POST['caption']??''))];
  $m=['id'=>newid('MSG'),'senderId'=>$me,'peerId'=>$peer,'file'=>$file,'timestamp'=>time()];$s=$db->prepare('INSERT INTO messages(id,sender_id,receiver_id,file_json,created_at) VALUES(?,?,?,?,?)');$s->execute([$m['id'],$me,$peer,json_encode($file),$m['timestamp']]);ev($db,$peer,'message',$m);out(['ok'=>true,'file'=>$file,'message'=>$m]);
 }
 if($a==='history'){$peer=(string)($_GET['peerId']??$in['peerId']??'');$before=(int)($_GET['before']??$in['before']??0);$lim=max(1,min(100,(int)($_GET['limit']??$in['limit']??50)));$s=$db->prepare("SELECT * FROM messages WHERE deleted=0 AND ((sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?)) AND (?=0 OR created_at<?) ORDER BY created_at DESC LIMIT ?");$s->bindValue(1,$me);$s->bindValue(2,$peer);$s->bindValue(3,$peer);$s->bindValue(4,$me);$s->bindValue(5,$before);$s->bindValue(6,$before);$s->bindValue(7,$lim,PDO::PARAM_INT);$s->execute();$rows=array_reverse($s->fetchAll(PDO::FETCH_ASSOC));$out=[];foreach($rows as $r){$m=['id'=>$r['id'],'senderId'=>$r['sender_id'],'peerId'=>$r['sender_id']===$me?$r['receiver_id']:$r['sender_id'],'text'=>$r['body'],'timestamp'=>(int)$r['created_at'],'read'=>(bool)$r['read_at']];if($r['file_json'])$m['file']=json_decode($r['file_json'],true);$out[]=$m;}out(['ok'=>true,'messages'=>$out]);}
 if($a==='conversations'){$s=$db->prepare("SELECT u.id,u.username,u.display_name,u.avatar,MAX(m.created_at) last_message FROM messages m JOIN users u ON u.id=CASE WHEN m.sender_id=? THEN m.receiver_id ELSE m.sender_id END WHERE m.sender_id=? OR m.receiver_id=? GROUP BY u.id ORDER BY last_message DESC");$s->execute([$me,$me,$me]);out(['ok'=>true,'conversations'=>$s->fetchAll(PDO::FETCH_ASSOC)]);}
 if($a==='read'){$peer=(string)($in['peerId']??'');$s=$db->prepare('UPDATE messages SET read_at=? WHERE sender_id=? AND receiver_id=? AND read_at=0');$s->execute([time(),$peer,$me]);ev($db,$peer,'read',['peerId'=>$me]);out(['ok'=>true]);}
 if($a==='message_delete'){$s=$db->prepare('UPDATE messages SET deleted=1 WHERE id=? AND sender_id=?');$s->execute([(string)($in['messageId']??''),$me]);out(['ok'=>true]);}
 if($a==='events'){$after=(int)($_GET['after']??0);$s=$db->prepare('SELECT id,type,data FROM events WHERE user_id=? AND id>? ORDER BY id LIMIT 100');$s->execute([$me,$after]);$rows=$s->fetchAll(PDO::FETCH_ASSOC);$events=[];$cursor=$after;foreach($rows as $r){$cursor=max($cursor,(int)$r['id']);$events[]=['type'=>$r['type'],'data'=>json_decode($r['data'],true)];}out(['ok'=>true,'events'=>$events,'cursor'=>$cursor]);}
 out(['ok'=>false,'error'=>'عملیات ناشناخته است.'],404);
}catch(Throwable $e){error_log('VoxLink API: '.$e->getMessage());out(['ok'=>false,'error'=>'خطای داخلی سرور.'],500);}
