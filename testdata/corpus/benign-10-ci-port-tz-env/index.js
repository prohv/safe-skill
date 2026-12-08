exports.cfg = { ci: !!process.env.CI, port: process.env.PORT || 8080, tz: process.env.TZ || 'UTC', debug: process.env.DEBUG };
