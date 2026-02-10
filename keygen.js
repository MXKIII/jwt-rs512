import { generateKeyPairSync } from 'crypto';
import fs from 'fs';


if (!fs.existsSync('./keys')) {
    fs.mkdirSync('./keys');
}

const keys = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

fs.writeFileSync('./keys/private.pem', keys.privateKey);
fs.writeFileSync('./keys/public.pem', keys.publicKey);

console.log("Les clés ont été créées.");
