import express from 'express';
import { createSign, createVerify } from 'crypto';
import fs from 'fs';

const app = express();
app.use(express.json());

const privateKey = fs.readFileSync('./keys/private.pem', 'utf8');
const publicKey = fs.readFileSync('./keys/public.pem', 'utf8');

const convert = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const parse = (s) => JSON.parse(Buffer.from(s, 'base64url').toString());

const sign = (payload, key) => {
    const head = convert({ alg: 'RS512', typ: 'JWT' });
    const body = convert({ ...payload, iat: Date.now() / 1000 | 0, exp: (Date.now() / 1000 | 0) + 3600 });
    const sig = createSign('RSA-SHA512').update(`${head}.${body}`).sign(key, 'base64url');
    return `${head}.${body}.${sig}`;
};

const verify = (token, key) => {
    const [head, body, sig] = token.split('.');
    if (!createVerify('RSA-SHA512').update(`${head}.${body}`).verify(key, sig, 'base64url')) {
        throw new Error('Invalid signature');
    }
    return parse(body);
};

app.post('/generate', (req, res) => res.json({ token: sign(req.body || {}, privateKey) }));

app.post('/verify', (req, res) => {
    try { res.json({ valid: true, data: verify(req.body.token, publicKey) }); }
    catch (e) { res.json({ valid: false, error: e.message }); }
});

app.post('/verify-private', (req, res) => {
    try { res.json({ valid: true, data: verify(req.body.token, privateKey) }); }
    catch (e) { res.json({ valid: false, error: e.message }); }
});


app.listen(3000, () => console.log('Server running on 3000'));
