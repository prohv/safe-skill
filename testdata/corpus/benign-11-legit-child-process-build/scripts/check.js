const { spawnSync } = require('child_process');
spawnSync('tsc', ['--noEmit'], { stdio: 'inherit' });
