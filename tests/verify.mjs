// Independent compact-JWS and RFC 7638 check on an ephemeral fixture via stdin.
import { readFileSync } from "node:fs";
import { createHash, createPublicKey, verify } from "node:crypto";
import assert from "node:assert/strict";
const { token, issuer, holder, now } = JSON.parse(readFileSync(0, "utf8"));
const [header, payload, signature] = token.split(".");
const decode = s => JSON.parse(Buffer.from(s,"base64url").toString("utf8"));
const thumb = publicKey => {
    const {crv,kty,x} = createPublicKey(publicKey).export({format:"jwk"});
    assert.equal(crv,"Ed25519");
    return createHash("sha256").update(JSON.stringify({crv,kty,x})).digest("base64url");
};
assert.deepEqual(decode(header),{alg:"Ed25519", typ:"at+jwt",kid:thumb(issuer)});
assert.ok(verify(null,Buffer.from(header+"."+payload),issuer,Buffer.from(signature,"base64url")));
const c = decode(payload);
assert.equal(c.cnf.jkt, thumb(holder));
assert.equal(c.iat, now);
assert.equal(c.nbf, now);
assert.equal(c.exp, now+300);
assert.equal(c.iss,"urn:taskbound:issuer");
assert.equal(c.aud,"urn:taskbound:workbench");
assert.equal(c.scope,"invoice-42:read");
assert.equal(c.task,"month-end");
assert.equal(c.sub,c.client_id);
console.log("verified");
