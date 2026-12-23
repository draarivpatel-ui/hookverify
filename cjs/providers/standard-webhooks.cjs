'use strict';

// Public adapter: standard-webhooks. Re-exported from the shared engine.
const { standardWebhooks } = require('../internal.cjs');

module.exports = { standardWebhooks, default: standardWebhooks };
