const crypto=require('crypto'),fs=require('fs');
const data=JSON.parse(fs.readFileSync('data.json','utf8'));
const keymap={};
for(const s of data.sites.concat(data.extra)){ if(s.key){ keymap[s.id]=s.key; } }
const pass=process.env.PASS;
const salt=crypto.randomBytes(16), iv=crypto.randomBytes(12), iter=210000;
const dk=crypto.pbkdf2Sync(pass,salt,iter,32,'sha256');
const c=crypto.createCipheriv('aes-256-gcm',dk,iv);
const ct=Buffer.concat([c.update(JSON.stringify(keymap),'utf8'),c.final(),c.getAuthTag()]);
fs.writeFileSync('keys.enc',JSON.stringify({v:1,iter,salt:salt.toString('base64'),iv:iv.toString('base64'),ct:ct.toString('base64')}));
for(const s of data.sites.concat(data.extra)) s.key='';
fs.writeFileSync('data.json',JSON.stringify(data,null,1));
console.log('encrypted',Object.keys(keymap).length,'keys ->',fs.statSync('keys.enc').size,'bytes');
