'use strict';
const tls = require('node:tls');
const net = require('node:net');
const { Resolver } = require('node:dns').promises;
const { domainToASCII } = require('node:url');

const blocked = new net.BlockList();
for (const [ip,bits] of [
  ['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],
  ['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],
  ['192.88.99.0',24],['192.168.0.0',16],['198.18.0.0',15],['198.51.100.0',24],
  ['203.0.113.0',24],['224.0.0.0',4],['240.0.0.0',4]
]) blocked.addSubnet(ip,bits,'ipv4');

function normalize(value) {
  if (typeof value !== 'string' || value.length > 300) throw new Error('ドメインを入力してください。');
  const raw = value.trim().replace(/^https:\/\//i,'').replace(/\/$/,'').replace(/\.$/,'');
  if (/[\s\\/@:#?%]/.test(raw)) throw new Error('ドメイン名のみ入力してください。');
  const host = domainToASCII(raw).toLowerCase();
  if (!host || net.isIP(host) || host.length > 253 || !host.includes('.') ||
      !host.split('.').every(s=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) ||
      /\.(localhost|local|internal|test|invalid|onion|home|arpa)$/.test(host))
    throw new Error('公開ドメイン名を入力してください（IP・ポート・パスは不可）。');
  return host;
}

async function resolvePublic(host) {
  const resolver = new Resolver({timeout:1500,tries:2});
  const timer = setTimeout(()=>resolver.cancel(),3000);
  try {
    const ips = await resolver.resolve4(host);
    if (!ips.length || ips.some(ip=>!net.isIPv4(ip)||blocked.check(ip,'ipv4')))
      throw new Error('公開IPv4アドレスのみ確認できます。');
    return ips[0];
  } finally { clearTimeout(timer); }
}

function info(cert) {
  return {subject:cert.subject,issuer:cert.issuer,validFrom:cert.valid_from,
    validTo:cert.valid_to,serialNumber:cert.serialNumber,
    fingerprint256:cert.fingerprint256,san:cert.subjectaltname||'',keyBits:cert.bits||null};
}

function inspect(host,ip) {
  return new Promise((resolve,reject)=>{
    // Pin the validated IP to avoid DNS rebinding; preserve hostname as SNI.
    const socket = tls.connect({host:ip,port:443,servername:host,
      rejectUnauthorized:false,minVersion:'TLSv1.2'});
    let done=false;
    const timer=setTimeout(()=>finish(new Error('TLS接続がタイムアウトしました。')),6000);
    function finish(err,data) {
      if(done)return; done=true; clearTimeout(timer); socket.destroy();
      err?reject(err):resolve(data);
    }
    socket.once('error',finish);
    socket.once('close',()=>finish(new Error('TLS接続が終了しました。')));
    socket.once('secureConnect',()=>{
      try {
        const cert=socket.getPeerCertificate(true);
        if(!cert||!cert.raw)throw new Error('証明書を取得できませんでした。');
        const chain=[],seen=new Set();
        for(let c=cert;c&&c.raw&&!seen.has(c.fingerprint256)&&chain.length<15;c=c.issuerCertificate){
          seen.add(c.fingerprint256); chain.push(info(c));
        }
        const now=Date.now(),start=Date.parse(cert.valid_from),end=Date.parse(cert.valid_to);
        const hostnameMatches=!tls.checkServerIdentity(host,cert);
        finish(null,{domain:host,ip,checkedAt:new Date(now).toISOString(),...info(cert),
          daysRemaining:Math.floor((end-now)/86400000),
          dateStatus:now<start?'notYetValid':now>=end?'expired':'valid',
          hostnameMatches,authorized:socket.authorized,
          authorizationError:socket.authorizationError||null,
          tlsVersion:socket.getProtocol(),cipher:socket.getCipher()?.name,chain});
      }catch(e){finish(e);}
    });
  });
}

let active=0,count=0,windowStart=Date.now();
module.exports=async function handler(req,res){
  res.setHeader('Cache-Control','no-store');
  res.setHeader('X-Content-Type-Options','nosniff');
  if(req.method!=='GET'){res.setHeader('Allow','GET');return res.status(405).json({error:'GETのみ対応しています。'});}
  let host;
  try {host=normalize(req.query.domain);}catch(e){return res.status(400).json({error:e.message});}
  if(Date.now()-windowStart>=60000){windowStart=Date.now();count=0;}
  if(active>=8||count>=60)return res.status(429).json({error:'アクセスが集中しています。'});
  active++;count++;
  try {const ip=await resolvePublic(host);return res.status(200).json(await inspect(host,ip));}
  catch(e){return res.status(502).json({error:'証明書を取得できませんでした。公開IPv4・TCP 443・TLS 1.2以上への対応を確認してください。',detail:e.code||undefined});}
  finally {active--;}
};
