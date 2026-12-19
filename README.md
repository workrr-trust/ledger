# workrr trust ledger

The public, append-only record of every [workrr trust](https://github.com/workrr-trust/certify)
certificate, plus our own witness record of the public Sigstore Rekor log that the
certificates are logged in.

**You don't have to trust this repo, or workrr.** Every file here is checkable from
cryptography you get elsewhere: signatures chain to Sigstore's
[trusted root](https://github.com/sigstore/root-signing) (distributed via TUF), each
certificate re-verifies against its own source code, and the Rekor checkpoints are
signed by the log itself. The repo adds three things a signature can't: an index anyone
can browse, a history that would show it if the log ever forked, and copies that outlive
any single host. The design is in
[certify/docs/design.md §4–§6](https://github.com/workrr-trust/certify/blob/main/docs/design.md#4-witnesses).

## What's here

| Path | What it is |
|---|---|
| `certificates/sha256/<artifact digest>/<rekor log index>.sigstore.json` | One file per issued certificate: the Sigstore bundle exactly as the certifier produced it. It holds the DSSE-signed in-toto statement (the certificate), the Fulcio signing certificate, the Rekor entry, and its inclusion proof up to a signed checkpoint. Index only: artifacts are never copied here. The statement points to the source repo and commit. |
| `checkpoints/rekor.sigstore.dev/latest.txt` | The latest Rekor checkpoint we have verified (rekor-monitor format: the signed note with newlines escaped as `\n`). |
| `checkpoints/rekor.sigstore.dev/history/YYYY-MM.txt` | Every checkpoint we have committed, oldest first, as `<time observed, UTC> <checkpoint>`. Each one is proven consistent with the one before it. The chain starts at the inclusion checkpoint of the first certificate. |
| `checkpoints/rekor.sigstore.dev/shards/<tree ID>.txt` | The final signed checkpoint of each Rekor shard (Merkle tree) that closed while we were watching it, proven consistent with the last one we had. The chain goes on in the next shard. |
| `anchors/YYYY-MM-DD.checkpoint.txt` + `.ots` | That day's latest checkpoint and its [OpenTimestamps](https://opentimestamps.org) proof, anchored in Bitcoin. |
| `identities/YYYY-MM.jsonl` (then `YYYY-MM.2.jsonl`, …) | Every signing certificate Sigstore's Fulcio issued under workrr's certifier identity, as found in its certificate transparency log, one JSON line each: CT index, SAN, signer SHA, source repo, run, and whether it matched a released tag. |
| `identities/certifier-tags.txt` | The certifier release tags identity-watch has seen, with the tag and commit SHAs. |
| `checkpoints/ctfe.sigstore.dev-2022/ct-monitor.json` | The last verified signed tree head of Sigstore's CT log: checked for consistency on every identity-watch run. |
| `checkpoints/ctfe.sigstore.dev-2022/scan.json` | Which CT entries identity-watch has read: everything below `next`, except the ranges in `gaps`, which later runs fill in. |
| `tools/idcheck/` | A small Go tool that reads every CT entry in a range and classifies certificates issued to the certifier workflow. |
| `tools/ckpt/` | A small Go tool that verifies checkpoint signatures (against the Rekor key in Sigstore's trusted root) and consistency proofs (fetched from Rekor, checked locally). |
| `sources.txt` | Repos the ledger watches for new certificates (opt-in, by pull request). |
| `findings/sha256/<artifact digest>/<rekor log index>.sigstore.json` | One file per signed finding: what a public scan signs when a security check fails (rule, file, line, commit). Indexed only after `workrr verify-finding` reproduces it on a fresh checkout. See [findings](https://github.com/workrr-trust/certify/blob/main/docs/findings.md). |
| `index/YYYY/MM/DD/*.jsonl` | One immutable file per ingest batch, one JSON line per certificate or finding it added (digest, Rekor index, level, source, signer). Sites read these instead of every bundle. |
| `scan-targets.txt` | Public repos and paths that workrr-trust/certify's `watch.yml` follows and re-scans when the path changes. Add targets by pull request; there is no opt-out list. |
| `scripts/` | `audit.sh` (check everything), `discover.sh` (find unindexed certificates), `ingest.sh` (verify one repo + digest), `commit.sh` (signed commits through the GitHub API). |
| `.github/workflows/` | `monitor` (hourly), `anchor` (daily), `discover` (every 5 min), `ingest` (per submission or discovery), `identity-watch` (hourly), `canary` (hourly). |
| `mirror/gitlab-ci.yml` | The GitLab mirror's fast-forward-only sync job. |

## Audit it

Everything below needs only `git`, `go` (1.25+), and `jq`, and talks only to GitHub
(for source code), Rekor, and the Sigstore TUF repository.

```sh
git clone https://github.com/workrr-trust/ledger && cd ledger
bash scripts/audit.sh
```

`audit.sh` builds `tools/ckpt` and the `workrr` CLI at the pinned certifier release
(`workrr-trust/certify` v0.1.0), then checks:

1. **The checkpoint chain.** Every committed checkpoint carries a valid Rekor
   signature. Each one is consistent with the next (an RFC 6962 consistency proof,
   verified locally). The live log is consistent with our latest checkpoint. If Rekor
   ever showed us one history and someone else another, one of these proofs would fail,
   and the evidence would stay in git.
2. **Every certificate.** For each file under `certificates/`, it fetches the source
   repo at the recorded commit and runs `workrr verify`. That re-hashes the artifact to
   the digest in the path, checks the Sigstore signature and Rekor inclusion proof, and
   checks the signer is the certifier the trust policy allows
   (`https://github.com/workrr-trust/certify/.github/workflows/certify.yml@refs/tags/v*`).
   Then it proves the certificate's inclusion checkpoint is consistent with the
   witnessed chain.
3. **Mirrors**, if you set `MIRRORS="<git url> …"`. Every mirror's history must
   contain this one or be contained in it.

To check one certificate by hand:

```sh
go install github.com/workrr-trust/certify/go/cmd/workrr@edf382958dd7ce070db0ed13af1cc8c31a150901
git clone https://github.com/workrr-trust/sample-skills && git -C sample-skills checkout f28a439723028c74dda64d5ce3ebe895a4167655
workrr verify sample-skills/skills/csv-summary \
  --bundle certificates/sha256/91cf3310705a521728b52c44f5e62df49767895e73eb0990d5ea739c7df8c884/3325986274.sigstore.json
```

You can also look up any entry on [search.sigstore.dev](https://search.sigstore.dev/?logIndex=3325986274)
or with `rekor-cli get --log-index <n>`.

To check an anchor:

```sh
pip install opentimestamps-client
ots verify anchors/2026-10-19.checkpoint.txt.ots     # needs a Bitcoin node, or upload the .ots at opentimestamps.org
```

A day's proof stays "pending" for a few hours until the calendar's Bitcoin transaction
confirms. The next daily run upgrades it to a full Bitcoin attestation.

Every commit in this repo is signed (GitHub shows it as Verified), because CI commits
through GitHub's API. `main` is protected against force-pushes and deletion, and requires
signed commits.

## How certificates get in

Nobody needs write access, including the certifier. A submission is only a pointer.

- **Automatically.** The `discover` workflow, run every 5 minutes, watches every repo in
  [`sources.txt`](sources.txt) and every repo that already has a certificate here. It
  lists the `workrr-certificate` artifacts the certifier uploaded in the last 3 days,
  reads their digests, and checks GitHub's attestation store for workrr certificates not
  yet indexed. Each new repo + digest goes through `ingest` below. To be watched, add your
  repo to `sources.txt` by pull request, or submit your first certificate by issue.
- Or open an issue with the [**Submit a certificate**](../../issues/new?template=submit-certificate.yml)
  form (repo + artifact digest). Maintainers can also run the `ingest` workflow by hand.
- The `ingest` workflow fetches the certificate bundles for that digest from GitHub's
  public attestation store (`GET /repos/{repo}/attestations/sha256:{digest}`), where the
  certifier's `actions/attest` step put them. It indexes a bundle only if it is a workrr
  certificate for exactly that digest, its source is that repo, `workrr verify` passes
  against a fresh checkout of the recorded commit, and its Rekor checkpoint is
  consistent with our witnessed chain. Nothing from the source repo is executed.
- The job that reads untrusted input has a read-only token. Only a separate job can
  write, and it only copies files matching `certificates/sha256/<hex>/<n>.sigstore.json`.
  The workflow then replies on the issue and closes it.

Bundles are self-verifying, so a malicious submitter can't get anything indexed that the
certifier didn't sign. At worst they waste a CI run.

Why discovery is pull-based, and why it reads a watch list instead of searching:

- The certifier's workflow path (`certify.yml`) is its signing identity, so it stays
  unchanged and holds no ledger credential. A push from it would need a new certifier
  release and a write token in every user's repo.
- GitHub code search would find callers of `certify.yml` without a list, but the ledger
  would have to hold a personal token as a secret (code search isn't reliably available
  to the workflow's `GITHUB_TOKEN`), it skips forks, and new repos can
  take a long time to be indexed (`workrr-trust/sample-skills` wasn't, on the day it
  issued the first certificate). The ledger would then hold a personal secret and still
  miss certificates. A list in git is reviewable and needs no secret.
- Neither GitHub nor Rekor can list attestations by signer, so the artifact is how
  discovery learns a digest. It's untrusted and only used for that: the bundle that gets
  indexed comes from the attestation store and passes every `ingest` check. An artifact
  expires with its repo's retention (90 days by default); run `discover` by hand with a
  larger `days` to backfill, or submit by issue.
- A certificate that fails verification is retried while its artifact is in the window,
  and never indexed.

## Self-witnessing Rekor

**Timing.** GitHub delays or skips scheduled runs on quiet repositories, so a small
Cloudflare Worker cron (`workrr-ledger-clock`) dispatches `discover` every
5 minutes and `monitor`, `identity-watch` and `canary` hourly through GitHub's API. Its only credential can start workflows on this
repo and nothing else: it can't write to the ledger or sign anything. The workflows'
own hourly schedules remain as a backstop if it stops.

Public Rekor checkpoints are signed only by the log. Sigstore's witness cosigning is
planned but not live. Until it is, `monitor` runs hourly. Each proof covers
everything since the last checkpoint, so nothing goes unchecked in between:

1. It runs [sigstore/rekor-monitor](https://github.com/sigstore/rekor-monitor), pinned
   by commit, against `latest.txt`. That verifies the log's new signed checkpoint and a
   consistency proof from our last one.
2. It checks the same pair again with `tools/ckpt`, an independent implementation.
3. It commits the new checkpoint to `latest.txt` and the month's history file.

When Rekor closes a shard and goes on in a new one, `monitor` proves that our last
checkpoint leads to the closed shard's final signed one, commits that to `shards/`, and
follows the new shard. Rekor did this on 2026-12-11, before `monitor` could follow it:
no checkpoints were recorded, and no new certificates were indexed, until 2026-12-17.

On failure it opens a `monitor-failure` issue. We run rekor-monitor directly instead of
through its reusable workflow because that workflow keeps the previous checkpoint in a
14-day Actions artifact. Here the previous checkpoint lives in git, mirrored and archived.

When Sigstore ships witness cosignatures, we'll require them as well and keep this record.

Not yet covered: Rekor v2 shards (`logYYYY-N.rekor.sigstore.dev`). Sigstore's signing
config still points clients at v1, and every workrr certificate so far is a v1 entry.
rekor-monitor's v2 mode will be added when certificates start landing there.

## Identity watch

A certificate is only as trustworthy as the identity that signed it: workrr-trust/certify's
`certify.yml` at a released tag. If someone took over that repo, or GitHub's OIDC issuer
were compromised, they could get Fulcio to issue certificates under that identity, and
those would verify. They couldn't hide them, though: Fulcio logs every certificate it issues
to Sigstore's certificate transparency (CT) log. `identity-watch` reads that log every
hour (dispatched by `workrr-ledger-clock`; its own hourly schedule is the backstop). Each run
reads every entry since the last one, so nothing is skipped between runs:

1. [sigstore/rekor-monitor](https://github.com/sigstore/rekor-monitor)'s `ct_monitor`,
   pinned by commit, verifies the CT log's new signed tree head and its consistency with
   our last one.
2. `tools/idcheck` reads **every** entry up to that tree size and picks out certificates
   issued to `certify.yml` or `scan.yml`. Its position only moves past entries it has
   read: a run that the log rate-limits saves what it read and fails, and the next one
   resumes there. Time left over goes to any older gaps listed in `scan.json`.
3. Each certificate is EXPECTED only if it names a release tag `vX.Y.Z` and its Build
   Signer Digest is that tag's SHA, as recorded in `identities/certifier-tags.txt`. A
   branch, an unknown tag or a mismatched SHA opens an `identity-alert` issue. So does a
   release tag that was moved or deleted. A new tag is recorded and opens a
   `certifier-tag` issue, so a release nobody made doesn't go unnoticed.
4. Every match, expected or not, is appended to `identities/YYYY-MM.jsonl`, continued in
   `YYYY-MM.2.jsonl` and so on once a file passes 5 MB.

**Past gaps, now filled.** Until 2026-12-17 `identity-watch` could pass without reading every
entry. When the CT log rate-limited a read, the run still moved its position forward, which
skipped 74 ranges between 2026-10-26 and 2026-11-17; from 2026-11-17 to 2026-12-17 the
limit stopped it from reading anything. All of those ranges were read again by 2026-12-18, so the
public list of certificates is complete. The only unexpected certificates found were the two
from the maintainer's own pre-release test on 2026-10-28 (issue #31). `canary` now checks
that the position moves, not only that runs pass.

## Canary

A watcher that silently stops is worse than none. `canary` runs hourly:

- It re-verifies two known certificates (one per certifier release) with both released
  verifiers, the Go CLI and the npm CLI. Then it changes one byte of each artifact, and
  both verifiers must reject it.
- It checks that every watcher reported recently: `monitor` and a clock-dispatched run
  within 150 minutes, `identity-watch` within 90 (and its CT position must keep up with the log), and the GitLab mirror and GitLab
  witness within 12 hours.

Any failure opens a `canary` issue, and the next clean run closes it.

## Mirrors and archives

The mirrors are a durability layer, not the source of truth. Truth is the signatures and
proofs inside the files. Software Heritage is asked to archive the repo and its GitLab copy
daily (Save Code Now, from `anchor`). It keeps every snapshot it takes, so even a rewritten history leaves
evidence. These steps need accounts workrr has to create by hand:

### GitLab (an independent witness: fast-forward only)

1. Create a gitlab.com account for workrr (a role address, not a person), and turn on 2FA.
2. Create the public group **`workrr-trust`** (gitlab.com/groups/new).
3. New project → **Import project → Repository by URL**:
   `https://github.com/workrr-trust/ledger.git`, project name `ledger`, visibility
   **Public**. This is a one-time import. The sync job keeps it current.
4. **Settings → Repository → Protected branches**: `main`, Allowed to merge = Maintainers,
   Allowed to push and merge = Maintainers, **Allowed to force push = off**.
5. **Deploy key** (free; project access tokens need Premium). On your machine:
   `ssh-keygen -t ed25519 -N "" -C gitlab-ledger-mirror -f ~/.ssh/workrr-ledger-mirror`.
   **Settings → Repository → Deploy keys**: add the `.pub` key as `mirror` with
   **Grant write permissions**. In **Protected branches**, add the `mirror` deploy key to
   "Allowed to push and merge" for `main`. **Settings → CI/CD → Variables**: add
   `MIRROR_DEPLOY_KEY` = `base64 -i ~/.ssh/workrr-ledger-mirror | tr -d '\n'`,
   **Masked** and **Protected**. Then delete both local key files.
6. **Settings → CI/CD → General pipelines → CI/CD configuration file**:
   `mirror/gitlab-ci.yml`.
7. **Build → Pipeline schedules → New schedule**: `0 */6 * * *`, target branch `main`.
   Run it once by hand and check it goes green.
8. ✓ Done 2026-10-19: live at [gitlab.com/workrr-trust/ledger](https://gitlab.com/workrr-trust/ledger),
   schedule green, and added to `MIRRORS` in the audit example above. `anchor` asks
   Software Heritage to archive it daily, with the GitHub repo.

If GitHub's history were ever rewritten, the job would fail and GitLab would keep the
original.


## Limits

- The log proves workrr *said* something and never changed its story. It doesn't make
  the checks correct. That comes from the public certifier code, the recorded tool
  digests, and re-running the checks.
- Revocations aren't recorded yet. A `revocations/` index and a signed trust-policy file
  arrive with certifier v0.2.
- Identity watch catches certificates for a SAN we know about. It covers the GitHub
  certifier; the GitLab certifier's identity is added when it ships. It detects misuse
  after the fact. It doesn't prevent it.
- Our self-witnessing is one more party watching the log. It isn't independent of
  workrr. Mirrors on other forges, Software Heritage, and the Bitcoin anchors exist so
  that nobody needs to take our word for it, and so we can't quietly rewrite it.

Apache-2.0.
