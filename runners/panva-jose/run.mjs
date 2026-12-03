// Runs the vectors through panva/jose (Node.js with WebCrypto ML-DSA). A token
// is verified with the key's alg as the only algorithm allowed.
import { readFileSync } from "node:fs";
import { importJWK, compactVerify, calculateJwkThumbprint } from "jose";

async function verify(test) {
  const key = await importJWK(test.jwk, test.jwk.alg);
  await compactVerify(test.jws, key, { algorithms: [test.jwk.alg] });
}

async function privateKey(test) {
  const key = await importJWK(test.jwk, test.jwk.alg);
  if (key.type !== "private") throw new Error(`imported a ${key.type} key`);
}

let pass = 0, fail = 0;
for (const path of process.argv.slice(2)) {
  for (const test of JSON.parse(readFileSync(path, "utf8")).tests) {
    let ok, got;
    if (test.kind === "thumbprint") {
      try { got = await calculateJwkThumbprint(test.jwk, "sha256"); ok = got === test.thumbprint; }
      catch (e) { got = String(e.message); ok = false; }
    } else {
      try { await (test.kind === "verify" ? verify : privateKey)(test); got = "valid"; }
      catch (e) { got = `${e.code ?? e.name}: ${e.message}`; }
      ok = (got === "valid") === (test.expected === "valid");
    }
    ok ? pass++ : fail++;
    const label = (test.expected ?? "match") + (test.level ? `, ${test.level}` : "");
    console.log(`${ok ? "ok  " : "FAIL"} ${test.id} [${label}]: ${got.slice(0, 110)}`);
  }
}
console.log(`${pass} as expected, ${fail} not, 0 not supported`);
