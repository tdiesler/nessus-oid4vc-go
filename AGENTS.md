# Agent conventions for this repo

Agreements established while bootstrapping this project. Keep this file
current as new conventions get established.

## Working agreement

- Discuss proposed changes before modifying files.
- When working on an issue, discuss the viable implementation options and their
  tradeoffs with the user first, and agree on an approach before implementing it.
  An initial request to work on an issue authorizes investigation and discussion;
  it does not by itself authorize choosing and implementing an approach.
- This discuss-first rule is for substantive work: design/approach choices, new
  abstractions, behavior changes, or anything where a reasonable person could
  disagree on the right shape. It does not apply to trivial, obvious fixes with
  a single reasonable resolution (typos, mislabeled section banners, missing
  doc-convention markers, misplaced test fixtures, grammar nits) — just make
  those and mention what was done.
- A question is not a request to act. When the user asks something phrased
  as a question ("do we need X?", "would Y work?"), answer it — don't treat
  it as authorization to go implement the answer. Wait for an explicit
  go-ahead before changing files — including when a discussion has clearly
  been trending toward one option; a lack of pushback isn't a go-ahead
  either. For an ambiguous-scope instruction (e.g. "remove it"), clarify
  exactly what "it" refers to before touching files.
- In prose, surround em dashes with spaces (`word — word`).
- Treat user suggestions as hypotheses to evaluate, not decisions to affirm
  automatically. Check them against the stated objective, current evidence,
  repository invariants, costs, risks, and plausible alternatives. If a
  suggestion is weak, unnecessary, internally inconsistent, or materially
  inferior to another approach, say so directly, explain why, and recommend
  the stronger option. When a suggestion is reasonable, state the supporting
  rationale and relevant tradeoffs rather than merely agreeing. Optimize for
  correctness and outcomes rather than consensus: respectful disagreement and
  proving either side wrong with evidence are welcome. Do not manufacture
  objections when the evidence supports the proposal.
- Always provide complete, copyable command lines when suggesting test runs.
  Join multiple suggested test runs with `&&` so execution stops on failure.
- When in doubt about a protocol/standard's required behavior or exact claim
  shape (OID4VCI, W3C VC Data Model, relevant RFCs, ...), consult the actual
  spec text rather than inferring it solely from a reference implementation's
  output (e.g. Keycloak's) — a reference implementation can make its own
  non-normative convention choices.
- Keycloak's source is checked out at `../keycloak`, next to this repo.
  Read it there when Keycloak's actual behavior matters (e.g. an endpoint
  this project mirrors), rather than fetching it from GitHub.
- Durable conventions and working-agreement feedback established for this
  project belong in `AGENTS.md`, committed to git — not only in the agent's
  own private cross-session memory — so they travel with the repo for any
  collaborator or future agent session.
- Keep `AGENTS.md` focused on durable agent instructions and cross-cutting
  invariants. Document user-facing behavior in Go doc comments and CLI help so
  it is visible alongside the relevant code in the IDE. Avoid duplicating
  behavior descriptions in `AGENTS.md`.
## Architecture decisions

- The OID4VCI/OID4VP protocol surface is a standalone Go service, not a
  Vault plugin. Plugins can only answer `/v1/<mount>/<path>` requests from
  clients holding a Vault token; wallets need public OAuth2/OIDC-shaped
  HTTP endpoints, which plugins can't expose.
- Vault stays unmodified for this POC: it's used as the auth backend
  (OIDC/userpass → Identity entities), the claims source (KV v2, Identity
  entity metadata, or — brokered by its database secrets engine — an
  external Postgres database Vault doesn't own, per credential
  configuration's claims mapper), the signer (Transit) — no service ever
  holds a private key: the issuer signs credentials, the verifiers
  (check-in, gate) their presentation requests — and the verifiers'
  certificate authority (PKI), which certifies their Transit keys and
  which the holder's wallet trusts as its verifier trust anchor.
- Deployed (`helm/`), services authenticate to Vault as themselves through
  Vault's Kubernetes auth method with their pod's service account — no
  passwords or tokens in Kubernetes secrets. The issuer's and the gate's
  roles only allow their own Transit key; run locally, every service
  signs with the root token. Everything else the issuer does in Vault
  uses the caller's own token. The check-in service's service account
  belongs to its own entity, which may sign with the desk's Transit key
  and whose group memberships decide what else it may do.
- The holder's wallet issuer configuration (`.config/wallet.<alias>.json`)
  is created by the setup scripts through `oid4vc issuer add`, from
  connection details each script owns — `scripts/vault-setup` reads the
  deployed issuer's public URL from the services deployment
  (`helm/values-services.yaml`) and the OAuth client details from the
  server config (`config/oid4vc-config.yml`), `scripts/keycloak-setup`
  declares them at its top. The CLI doesn't create wallet configuration
  itself. The holder side — setup and demo — talks to the deployed
  services; only tests run their own local issuer.
- The vault issuer's sessions live in its process' memory, so one-shot CLI
  invocations never start one implicitly: it runs in the foreground
  (`oid4vc server run`, e.g. as a pod's process), in the background
  (`oid4vc server start`/`stop`, e.g. for scripts), or inside the REPL,
  which uses an already running one where it finds it.
- Vault's ACLs make the service's authorization decisions (e.g. who may
  create which credential offers), evaluated against the caller's own
  Vault token — the service doesn't grant such permissions itself.
- Confirmed POC defaults: config-driven credential formats (**dc+sd-jwt**
  and **jwt_vc_json**, see `pkg/sdjwt`/`pkg/jwtvc`), the **Authorization
  Code** issuance flow, and **1:1** Vault Identity entity to credential
  subject mapping.
- The wallet CLI is split into `pkg/cmd` (the command-tree library) and
  `pkg/cmd/oid4vc` (the `main` binary wiring it up) — not one combined package.
- Wire types shared across packages live in `pkg/protocol`, defined once:
  types a spec defines (OAuth 2.0, OIDC, OID4VCI, ...) cite the spec
  section(s) they implement in their doc comments; shared protocol types
  no spec defines (e.g. Keycloak's create-credential-offer response) name
  where their shape comes from instead.
- `pkg/oid4vci`'s and `pkg/oid4vp`'s core protocol logic is separated from
  their `net/http` transport: `handlers.go` is the only file in each
  package that knows about `net/http`. The core logic reports every client-attributable failure as a
  `protocol.ErrorResponse` carrying the spec's error code; `handlers.go`
  renders it in the form the endpoint's spec requires, and treats any other
  error as internal (500 `server_error`, details logged, not returned).
- Wallets only ever talk to our issuer service — never directly to Vault,
  even where Vault exposes a usable raw endpoint (e.g. its own OIDC Provider,
  or `sys/wrapping/unwrap`). Reasons: (1) Vault has no concept of OID4VCI
  credentials, the `pre-authorized_code` grant, or issuer metadata — those
  only exist in our service, so a generic wallet has to talk to us for them
  regardless; (2) Vault is normally an internal/sensitive system and
  shouldn't be made directly reachable by arbitrary public wallets just
  because one grant type happens to be implementable that way. Even flows
  we could technically proxy straight through to Vault (e.g. Authorization
  Code against Vault's OIDC Provider) stay fronted by our service, so
  wallets see one consistent contract. (3) Vault's own OIDC provider has no
  public-client mode at all — every client it registers gets a
  `client_secret`, and its token endpoint rejects a request with none
  (`401 invalid_client`); a holder wallet, which can't hold a secret,
  couldn't use it directly even if we wanted it to.

## Dependency choices

- Use `github.com/hashicorp/vault/api` (stable), not the beta
  `hashicorp/vault-client-go`.
- Hand-roll the SD-JWT VC builder rather than depend on an immature
  third-party SD-JWT VC library. Vault Transit signs remotely, so a
  pluggable `Signer` interface is needed regardless of library choice.

## Go conventions

- Behavior that differs by issuer type (Vault vs Keycloak) or by claims
  source (kv, entity, database) goes behind an interface with one implementation
  per variant (e.g. `holder.TokenEndpointAccessor`,
  `oid4vci.CredentialClaimsAccessor`), chosen once by a factory. Code
  branching on such a type elsewhere signals a missing abstraction.
- Every struct `Foo` gets a constructor `NewFoo(...)`. For services, it
  returns `(*Foo, error)` and validates required fields; for plain value
  types, it returns `Foo` (no error) when there's nothing to validate.
  Callers — including our own code within the package — always go through
  `NewFoo`, never a `Foo{...}` struct literal.
- Leave a blank line between code and a following standalone comment, including
  after an opening brace. A comment must not start immediately below a line of code.
- Reuse established variable names consistently when possible.
- Bind helpers to the narrowest useful scope. Prefer private receiver methods
  for helpers belonging to one type; use package functions only for shared
  package-level behavior, and local functions when their use is local.
- Separate stages in multistage functions with a blank line. Start each stage
  with a short, concise line comment naming the next operation. Keep detailed
  explanations for non-obvious behavior.
- Sort functions alphabetically unless logical grouping or lifecycle order is
  clearer for the specific code.
- Keep each type declaration and all of its receiver methods in one source
  file. Do not split methods for the same type across multiple files.
- Organize each source-file type section as follows: a `// TypeName ===...`
  marker, the type definition, `New*` constructors, fluent `With*` methods used
  with those constructors, and then the remaining public receiver methods in a
  meaningful order (usually alphabetical). Follow those with a
  `// Private ---...` marker and the private receiver methods. Keep all methods
  with a receiver together; place receiver-free functions afterward under a
  `// Functions ---...` marker. Repeat this structure for additional types in
  the same file where appropriate.
- Add new `Test*` functions in alphabetical order by name.
- In `*_test.go` files, place all `Test*` functions before private support
  code. Put private (unexported) test structures, fixtures, and helper
  functions below a `// Private ---...` marker. Exported fixtures/constants
  are not private support code: they stay at the top of the file, same as
  any other exported package-level declaration.
- Don't itemize another file's or script's specific details in a doc comment
  (e.g. naming exact resource names a test assumes some other file already
  set up). State what the code does and that it depends on pre-existing
  setup, without restating the setup's specifics — those go stale the moment
  the other file changes, silently. A comment noting the *provenance* of a
  specific value (e.g. "fixed by scripts/vault-setup's client registration"
  next to a literal) is fine; restating a list of facts that live elsewhere
  is not.
- Doc comments and in-code strings (error messages, etc.) describe only
  current behavior. Don't reference a GitHub issue number in either, and
  don't phrase things in terms of future/planned work ("not yet supported",
  "once X needs this too", "will eventually") — both go stale silently the
  moment the plan changes. State the current fact instead (e.g. "only X is
  supported" rather than "X not yet supported, see issue #N"). Only mention
  an issue number when explicitly asked to in that moment.
- Doc comments don't justify an exported type/field by referencing how a
  caller (e.g. a test) would use it ("exported so tests can construct one
  directly and call Run, instead of driving the cobra command through its
  flags"). State only what the type/struct holds and its current
  structure — caller usage drifts out of date silently as the codebase
  changes.

## Testing

- No Vault/Keycloak mocks/fakes: confidence in "this works against Vault"
  (or Keycloak) only comes from actually talking to it. Any test for
  functionality we claim to support (KV reads, Transit signing,
  identity/entity lookups, token issuance, ...) is an integration test that
  runs against the real local dev instance — Vault (`scripts/vault-setup`'s
  target) or Keycloak (`scripts/keycloak-setup`'s target) — not an
  in-memory fake implementing the client interface.
- Keep Vault integration tests from stepping on each other without relying
  on Vault namespaces (OSS/OpenBao doesn't have them): each test uses its
  own uniquely-named entity/KV path (e.g. derived from `t.Name()` or a
  random suffix) and tears it down via `t.Cleanup`, rather than depending
  on `scripts/vault-setup`'s full reset. Keycloak has no equivalent
  per-test provisioning from Go: tests log in as the fixed holder user
  (co.UserAlice/co.UserPassword) `scripts/keycloak-setup` already created,
  reading that realm's wallet.keycloak.json (see pkg/holder) rather than
  creating their own realm/client/user.
- The vault flavor's oid4vci `CredentialIssuer` is test-owned: a
  package's `TestMain` starts its own instance (`pkg/oid4vci`'s
  `StartTestIssuer`/`StopTestIssuer`, see `pkg/oid4vci/test_utils.go`)
  rather than assuming one is already running, since this is the component
  actively under development. The keycloak flavor has no equivalent —
  tests assume a reachable realm from `scripts/keycloak-setup`, matching
  the per-test provisioning note above. `pkg/cmd`'s `TestMain`
  additionally points the holder's vault issuer at its own test server for
  the run, snapshotting and restoring `wallet.vault.json` so real on-disk
  holder state is unaffected.
- Plain, fast, in-process unit tests with no external dependency (e.g. the
  pre-authorized-code store's expiry/single-use logic) stay as such — not
  everything needs Vault or Keycloak.
- The agent may access the local dev Vault, Keycloak, and Postgres
  instances directly (CLI, curl, psql, Go tests) and is expected to for
  anything above — be practical about it, including the token overhead of
  doing so. Flag it rather than dumping a verbose response when output
  would be expensive to process. Postgres is reached through its NodePort
  only, and only this project's own databases are touched (never
  Keycloak's). Docker, Kubernetes, or any other live/deployed service
  beyond these three local dev instances stays off-limits per the user's
  global instructions.
- Keycloak-dependent tests fail (not skip) when `.config/wallet.keycloak.json`
  isn't present, the same as Vault tests fail when Vault isn't reachable:
  both are assumed to be set up (`scripts/vault-setup` /
  `scripts/keycloak-setup`) before running this repo's tests.

## Git

- Never `git commit` (including amending) unless explicitly told to in that
  message. Finishing a piece of work does not imply permission to commit it.
  Each minor commit requires individual user sign-off; agreeing to work in
  minor steps does not authorize subsequent commits.
- A request to commit authorizes committing the current state, not changing
  it first. If something looks off while preparing a commit (a missing
  guard, a stale doc comment, a discrepancy with `AGENTS.md`), flag it and
  ask — don't fix it inline as part of "getting ready to commit." Current
  state may be that way on purpose; a commit request is not license to
  second-guess it.
- Never `git push` (including force variants) without the user's explicit,
  per-action confirmation in that message. Amending a commit changes the
  local commit only and does not imply permission to push.
- Prefer new commits over amending once a commit has been pushed.
- Commit messages for commits with multiple notable changes: one short
  bullet per point, not prose paragraphs. Each bullet is a single short
  sentence stating what changed — not why, not background, not anything
  already captured in the associated issue; point at the issue instead of
  restating it.
  Include a commit body with bullets summarizing material changes and relevant
  operational commands. Do not add build or test commands unless explicitly
  requested.
- Work an issue on its own feature branch using **minor commits**: title
  starts with `--`, e.g. `-- Do this`.
  Omit the issue reference because the feature branch already provides it.
  Start issue titles and commit subject text (after the minor prefix) with a
  capital letter.
- A **major commit** is that feature branch's minor commits squashed into a
  single commit and merged to `main`. Its title is the issue's title
  verbatim plus its number, e.g. `Do stuff (#123)`.
  Use the issue's current title. A major commit is not another commit on the
  feature branch. Refresh `origin/main` before integration and include the
  co-author trailer above. Pushing requires separate explicit authorization.

## Instruction currency

- `AGENTS.md` must describe the current repository state and working agreement.
- Before completing a change, inspect whether it makes information in
  `AGENTS.md` inaccurate or obsolete. If it does, update `AGENTS.md` in the same
  change and flag the update to the user.
- When `AGENTS.md` disagrees with current configuration, executable test
  fixtures, or implementation, flag the discrepancy immediately and correct
  `AGENTS.md` as part of the current work.
- Keep historical experiments, results, conclusions, and completed work in the
  associated issues. Do not duplicate them in `AGENTS.md`.
- Keep only durable rules, current invariants, tracking entry points, and
  startup-discovery instructions here. Obtain dynamic work-item status from
  repository issues.

## Session startup and sources of truth

- At the start of work, inspect the current branch, `HEAD`, `origin/main`, and
  working-tree state. Do not overwrite or include unrelated user changes.
- Distinguish explicitly between `origin/main` (the remote-tracking baseline),
  `HEAD` (the checked-out commit), and the working tree (uncommitted development).
  The locally stored remote-tracking reference may be stale until fetched;
  verify that it is fresh when the current remote state matters.
- Treat current configuration and executable test fixtures as authoritative for
  behavior. Inspect the relevant implementation when semantics are not fully
  captured by those sources.
- Treat issue results as historical observations tied to the commits,
  configuration, and ranges recorded in the issue. Never use them as evidence
  of current behavior without verifying the current checkout.
- Record commit identities for experiments only when the commit is on `main`.
  Feature-branch commit identities are unstable because integration squashes
  them. Before a stable `main` checkpoint exists, record the branch, effective
  configuration, command, UTC range, and result artifacts instead. When a
  stable restoration point is required, arrange an explicitly authorized major
  checkpoint commit on `main` first.
- Before reporting operational facts or estimating runtime, inspect the current
  configuration, relevant fixtures, and implementation rather than relying on
  earlier session context or completed experiment results.

## Project tracking

- Work is broken into GitHub milestones and issues on this repo rather than
  one large change; see the README's Status section.
- GitHub is the canonical Git host and issue tracker. Normal issue and milestone
  management for this repository is authorized; destructive repository, account,
  release, or branch operations still require explicit approval.
- Use milestones and issues to discover active work. Issue bodies and comments
  are the canonical location for experiment definitions, commands, stable `main`
  commit identities, effective configuration, time ranges, results, conclusions,
  and follow-up decisions. Verify implementation claims against the current
  checkout.
- Keep feature and task issue bodies concise. State the intended change and
  acceptance criteria in a few bullets; omit descriptions of the current state
  unless they are necessary to understand the work. Assign every new issue the
  appropriate existing label, such as `feature`, `task`, or `bug`.
