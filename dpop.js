const { createPublicKey, createHash, verify } = require('crypto');

const hash = (value) => createHash('sha256').update(value).digest('base64url');

function createDpopMiddleware(redis) {
    return async (req, res, next) => {
        try {
            const proof = req.get('DPoP');
            if (!proof || proof.length > 4096) return res.status(401).json({ error: 'Prova DPoP necessária.' });
            const parts = proof.split('.');
            if (parts.length !== 3 || parts.some((part) => !/^[A-Za-z0-9_-]+$/.test(part))) throw new Error('Invalid proof');
            const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
            const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
            const jwk = header.jwk;
            if (header.typ !== 'dpop+jwt' || header.alg !== 'ES256' || !jwk ||
                jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' ||
                typeof jwk.y !== 'string' || jwk.d !== undefined || header.crit !== undefined) throw new Error('Invalid key');
            const publicKey = createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, format: 'jwk' });
            const signature = Buffer.from(parts[2], 'base64url');
            if (signature.length !== 64 || !verify('sha256', Buffer.from(parts[0] + '.' + parts[1]),
                { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature)) throw new Error('Invalid signature');
            const now = Math.floor(Date.now() / 1000);
            const origin = process.env.PUBLIC_ORIGIN || 'http://localhost:3001';
            const expectedUrl = new URL(req.originalUrl, origin);
            expectedUrl.search = '';
            expectedUrl.hash = '';
            const allowedUrls = [expectedUrl.href];
            if (process.env.NODE_ENV !== 'production' && ['localhost', '127.0.0.1'].includes(expectedUrl.hostname)) {
                const alternateUrl = new URL(expectedUrl);
                alternateUrl.hostname = expectedUrl.hostname === 'localhost' ? '127.0.0.1' : 'localhost';
                allowedUrls.push(alternateUrl.href);
            }
            if (claims.htm !== req.method || !allowedUrls.includes(claims.htu) ||
                !Number.isInteger(claims.iat) || Math.abs(now - claims.iat) > 60 ||
                typeof claims.jti !== 'string' || !/^[A-Za-z0-9_-]{22,128}$/.test(claims.jti)) throw new Error('Invalid claims');
            const thumbprint = hash(JSON.stringify({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y }));
            if (req.path !== '/api/auth/login') {
                const token = req.get('Authorization')?.match(/^DPoP ([A-Za-z0-9_-]+)$/)?.[1];
                if (!req.session.user || !token || hash(token) !== req.session.tokenHash ||
                    claims.ath !== hash(token) || thumbprint !== req.session.keyThumbprint) throw new Error('Invalid session');
            }
            let replay;
            try {
                replay = await redis.set(`blue-hat:dpop:${thumbprint}:${claims.jti}`, '1', { NX: true, EX: 122 });
            } catch (error) {
                return next(error);
            }
            if (replay !== 'OK') throw new Error('Replayed proof');
            req.dpopThumbprint = thumbprint;
            next();
        } catch (error) {
            if (error.code && !['ERR_CRYPTO_INVALID_JWK', 'ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE'].includes(error.code)) return next(error);
            return res.status(401).json({ error: 'Prova DPoP ou sessão inválida.' });
        }
    };
}

module.exports = { createDpopMiddleware, hash };
