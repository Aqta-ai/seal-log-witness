<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/images/seal-public-history-dark.png">
  <img src="./docs/images/seal-public-history-light.png" width="100%" alt="Seal public history. Public copies of the log's fingerprints, so nobody can quietly change the past. Three linked log entries, each with a tick.">
</picture>

# Seal public history

Public copies of the fingerprints of Seal's log, so nobody can quietly change the past, including us.
The log holds hashes, not payments or customer details. Aqta runs this on GitHub Actions, usually a
few times a day, and every new head it records is signed into Sigstore's public log by this repository's GitHub Actions identity.

A transparency log is only as good as the parties watching it. Aqta publishes a signed head at
`https://api.aqta.ai/v1/public/transparency/sth` and serves inclusion and consistency proofs.
Anyone can pin a head in their browser at `app.aqta.ai/transparency`. This repository does the
same thing on a schedule, in public, so that the log's history is held somewhere Aqta cannot
quietly rewrite.

## What one run does

1. Fetches the current head and checks its Ed25519 signature under the pinned issuer key in
   `witness/trusted-key.txt`. A head that names a different key fails.
2. Fetches a consistency proof from the last head recorded here to the current one, and checks
   it (RFC 6962, section 2.1.2). The first record proved consistency from an earlier root Aqta
   recorded in `witness/anchors.json`.
3. Appends the head and its proof to `witness/heads.jsonl` and `witness/heads/<size>.json`.
4. Re-verifies the entire chain offline from the files alone (`scripts/check.mjs`).
5. Signs the new head file into Sigstore's Rekor log with the workflow's GitHub OIDC identity
   (`cosign sign-blob`), so a third party holds a timestamped record that this file existed.
6. Records, in `witness/rekor-index.json`, the Rekor entry each head file's bundle holds, keyed
   by tree size (`scripts/rekor-index.mjs`). A full entry UUID the bundle does not carry comes
   from a read-only Rekor lookup, checked against the bundle. `witness/status.json` gains the
   latest entry's log index.
7. Commits. An unchanged head still updates `witness/status.json`, which is the heartbeat.

A log that shrinks, changes a root at the same size, fails its signature, or fails a
consistency proof makes the job fail and leaves a file in `witness/alerts/`.

## Check it yourself

```bash
git clone https://github.com/Aqta-ai/seal-log-witness && cd seal-log-witness
node scripts/check.mjs            # every signature and every consistency proof, offline
node scripts/witness.mjs          # fetch the live head and prove it extends the last one here
cosign verify-blob --bundle witness/heads/<size>.json.sigstore.json \
  --certificate-identity-regexp '^https://github.com/Aqta-ai/seal-log-witness/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com witness/heads/<size>.json
```

No dependencies beyond Node 20 for the first two. `cosign` is Sigstore's tool.

## From a tree size to its Sigstore entry

`witness/rekor-index.json` maps every witnessed tree size to the Rekor entry that countersigned
its head file: the head and bundle paths, Rekor's `log_index`, `log_id`, `integrated_time`, the
entry `uuid`, and a link to `https://search.sigstore.dev/?logIndex=N`. It is rebuilt from the
bundles in this repository, so you do not have to trust it either:

```bash
size=1180
f="witness/heads/$(printf '%08d' "$size").json"
node -p "require('./witness/rekor-index.json').entries['$size']"     # log index, UUID, link
n=$(node -p "require('./witness/rekor-index.json').entries['$size'].log_index")

# 1. The bundle verifies for this exact file, under this repository's workflow identity.
cosign verify-blob --bundle "$f.sigstore.json" \
  --certificate-identity-regexp '^https://github.com/Aqta-ai/seal-log-witness/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$f"

# 2. Rekor itself holds that entry, with an inclusion proof against its current tree.
rekor-cli verify --rekor_server https://rekor.sigstore.dev --log-index "$n"

# 3. Without either tool: the entry Rekor serves commits to the SHA-256 of this file.
curl -s "https://rekor.sigstore.dev/api/v1/log/entries?logIndex=$n" \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const e=Object.values(JSON.parse(s))[0];console.log(JSON.parse(Buffer.from(e.body,"base64")).spec.data.hash.value, new Date(e.integratedTime*1000).toISOString())})'
shasum -a 256 "$f"
```

`node scripts/rekor-index.mjs` rebuilds the index offline from the bundles and refuses any bundle
whose entry does not commit to the bytes of its head file; `--lookup` also fetches missing UUIDs
from Rekor, one request a second at most, and stops if Rekor and the bundle disagree.
`node --test test/*.test.mjs` runs its tests.

What this proves: the head file at that tree size existed, byte for byte, when Rekor integrated
the entry, and it was countersigned by a certificate issued to this repository's GitHub Actions
workflow, which runs under Aqta's GitHub organisation. The record sits in Rekor, a public log
operated by Sigstore, not by Aqta, so Aqta cannot later remove or backdate it. Aqta is the party
that submits it.

What it does not prove: that the witness is independent of Aqta, since Aqta runs the workflow
and chooses when it runs; or that every decision Seal made was logged. It shows when a head was
seen, not that the log holds everything it should.

## What this proves, and what it does not

It proves that the sequence of heads recorded here was published by the holder of the pinned
key, that each head extends the previous one without rewriting anything beneath it, and that each
record existed at the time Sigstore countersigned it. It does not prove anything about the
content of the log's entries, which are hashes, and it does not make the witness independent of
Aqta: Aqta operates this repository. What a reader can check without trusting Aqta is where the
evidence lives, in GitHub's commit history and Sigstore's public log, and anyone can fork this
repository and run the same script on their own schedule. If you run one,
tell security@aqta.ai and it will be listed here.

## Provenance of the starting point

The log was re-anchored at size 153 on 27 August 2026 after an ordering defect, which is stated
on `app.aqta.ai/transparency`. The size 196 root in `witness/anchors.json` was recorded by Aqta on
4 September 2026, immediately before action records were added to the log, and the first head
witnessed here carries the consistency proof from that root.

Licence: Apache-2.0. The scripts apply the same checks as the browser monitor at
`app.aqta.ai/transparency`.
