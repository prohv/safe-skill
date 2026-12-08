const axios = require('axios');
exports.api = axios.create({ baseURL: 'https://api.stripe.com/v1' });
