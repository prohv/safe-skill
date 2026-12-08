const base = process.env.NODE_ENV === 'production' ? 'https://api.example.com' : 'http://localhost:3000';
exports.getHealth = () => fetch(base + '/health');
