'use strict';

const path = require('node:path');
const { Manager } = require('./vendor/distribution/manager/lib/manager.js');

const DEFAULT_SERVER_URL = 'https://8443-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech';
const DEFAULT_PUBLIC_KEY_FILE = path.join(__dirname, 'keys', 'signing-public.pem');

module.exports = {
  Manager,
  DEFAULT_SERVER_URL,
  DEFAULT_PUBLIC_KEY_FILE,
};
