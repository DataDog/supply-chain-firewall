const fs = require('node:fs');

if (!process.env.HTTPS_PROXY
    || !process.env.NODE_EXTRA_CA_CERTS
    || !fs.existsSync(process.env.NODE_EXTRA_CA_CERTS)
    || !process.env.SCFW_INVOCATION_ENV) {
    throw new Error('npm run lost the parent inspection environment');
}
