# Gno Security Bounties (v1)

A Gno realm that tracks security advisories reported by outside researchers,
records the bounty associated with each advisory, and pays those bounties when
governance approves a payout request that exactly matches the moderators'
on-chain records.

## Packages

| Package | Path | Purpose |
| --- | --- | --- |
| Realm | `gno.land/r/gnoland/security_bounties/v1` | Bounty state, moderator and owner actions, payout execution, rendering, and the v1 upgrade router. |
| Shared interface | `gno.land/p/gnoland/security_bounties/v1` | Pure data types (`Bounty`, `Record`, `Payout`, `Status`) and the `BountyProgram` interface used for upgrades. |
| Test fixture | `testdata/fixture_v2` | Test-only realm implementing `BountyProgram` from a foreign realm to exercise upgrade routing, configuration snapshots, proxy-bank payouts, and rollback synchronization. Not intended for deployment. |
| User registry | `gno.land/r/sys/users` | External read dependency used only to resolve preferred recipient username links when rendering. |

## Data model

Each bounty has:

- a monotonically assigned numeric `ID` (never reused, even after removal);
- an optional advisory reference (`Ref`, e.g. a GHSA ID), title, link, and notes;
- a required recipient display name and an optional payout address;
- a full amount as native `chain.Coins` (one or more denoms, positive amounts, no duplicate denoms);
- a payment status: `unpaid` or `paid`, plus `PaidAt`, `PaidTo`, and `PayoutID` once paid.

Coin amounts are validated as positive, distinct-denom coin sets (at most 16
denoms per bounty, denom syntax and length capped); moderator text fields are
length-capped as well. Home-page unpaid and paid totals use 256-bit unsigned
arithmetic, so aggregates above the int64 range render correctly. Event amount
attributes keep their usual `amount` form, or split into `amount_1` and
`amount_2` when the coin-set string would exceed the 4,096-byte chain limit.

Multiple bounties may cite the same advisory reference. A bounty without a
payout address can be created and edited, but cannot be paid until a moderator
sets a valid address. Recipient names are matched after trimming surrounding
whitespace and lowercasing. The first successful payout binds that username to
its target address across all bounties in this realm: a later bounty for the
same name must use the same address, and a bounty created without an address
inherits the bound address. A conflicting target must be changed before
payment can proceed. Once paid, a bounty is immutable: recipient, amount, and
metadata can no longer be edited or removed, and it cannot be paid again.
A recipient address cannot be the realm's own address.

The stored recipient name is the moderator-written display value and is used
with the payout address for username binding. Rendering prefers the current
`r/sys/users` username when the payout address is registered, producing
`[@name](/u/name)` links like GovDAO. If no address is set, a matching
registered username is linked by name; otherwise the stored recipient name is
escaped and shown as plain text. Registry lookup only affects display and does
not change stored recipient fields, payout authorization, or binding.

Payout requests are slices of `Record{ID, Target, Amount}`:

- `ID` must name an existing unpaid bounty;
- `Target` must equal that bounty's stored payout address;
- `Amount` must equal that bounty's stored full coin amount (compared as a
  coin set, so denom order does not matter);
- each bounty may appear at most once in a request;
- a request may pay any non-empty subset of unpaid bounties.

Any mismatch aborts the whole payout before any coins move. Payouts are full
amounts only; partial payments are not supported. Before sending, all entries
are validated and the realm bank balance is checked for every required denom.
If the bank lacks funds, the payout fails and nothing changes. Extra coins in
the realm bank remain there.

## Roles and authorization

### Moderators

Moderators are addresses stored in the realm. A moderator may:

- add a bounty (`AddBounty`);
- edit any field of an unpaid bounty, including its recipient address and
  amount (`UpdateBounty`);
- remove an unpaid bounty (`RemoveBounty`);
- edit the program outline (`SetOutline`).

Paid bounties are locked. Moderator checks use the immediate caller address.
Moderator addresses are normalized to canonical lowercase Bech32 before storage
or comparison, so an uppercase spelling accepted by `IsValid` cannot create a
second, unrecognized address.

### Owner

The owner is an authority managed by `gno.land/p/moul/authz/v0`. On deployment
the realm initializes its authority as:

```
authz.NewContractAuthority("gno.land/r/gov/dao", ...)
```

so the initial owner is GovDAO: GovDAO proposal callbacks that cross into the
realm carry `gno.land/r/gov/dao` as the previous realm and are authorized.
Only the owner may:

- add or remove moderators (`AddModerator`, `RemoveModerator`);
- execute payouts (`Payout`);
- transfer ownership;
- set or clear the upgrade implementation (`SetUpgrade`).

GovDAO-facing proposal builders are provided so a GovDAO member can create
proposals with MsgRun (the request carries an executor):

- `NewAddModeratorProposal`, `NewRemoveModeratorProposal`;
- `NewPayoutProposal` (renders every payee, target address, and amount into
  the proposal description, preferring registered `r/sys/users` recipient
  usernames where available; validates against current bounty records when the
  proposal is built and again when it executes, returning an error on mismatch
  so the proposal is rejected rather than paying mismatched data);
- `NewTransferOwnershipToRealmProposal`,
  `NewTransferOwnershipToAddressProposal`;
- `NewSetUpgradeProposal`.

All `*Proposal` builders create GovDAO proposal requests: their executors run
with `gno.land/r/gov/dao` as the previous realm, so they work only while the
realm's owner authority is still `gno.land/r/gov/dao`. After ownership is
transferred away from GovDAO, GovDAO proposals for moderator changes, payouts,
ownership transfers, or upgrades fail the owner authorization check; the new
owner must use the direct owner entrypoints instead.

Convenience ownership entrypoints:

- `TransferOwnership(cur, newAuthority)` accepts any `authz.Authority`;
  prebuilt authz member and contract authorities are checked for canonical
  addresses and valid realm paths;
- `TransferOwnershipToRealm(cur, realmPath)` installs a `ContractAuthority`
  for a fully qualified `<chain-domain>/r/...` realm path;
- `TransferOwnershipToAddress(cur, addr)` installs a `MemberAuthority` for a
  single canonical account address.

Realm paths for ownership must include the chain domain (for example
`gno.land/r/gov/dao`), match the VM package segment grammar, be at most 256
bytes, and not identify this realm or a `_test` package. Relative paths such
as `r/gov/dao` are rejected rather than hashing to the wrong authority.
Owner addresses also cannot be the realm's own address.

When an upgraded implementation is set, ownership transfer is applied to both
the v1 router authority and the active implementation so they stay in sync.

## Payout flow

1. A moderator creates/edits the bounty records: recipient username, optional
   payout address, and full amount.
2. A GovDAO member proposes a payout with `NewPayoutProposal` containing the
   records governance intends to approve. The proposal description displays
   the exact bounty IDs, target addresses, coin amounts, and recipient names.
   Names are shown for context; editing a name or other descriptive field
   alone does not cancel payment.
3. GovDAO votes and executes. The executor calls `Payout`, which re-checks the
   request against current on-chain bounty records.
4. If any entry no longer matches (a moderator changed the ID, target
   address, or amount; removed the bounty; or it was paid in another payout),
   or the batch has conflicting addresses for the same normalized username,
   the whole call fails with no coin movement and no status changes. If
   everything matches and the realm bank covers the batch, all coins are sent,
   the paid statuses are written, recipient username bindings are recorded,
   and an immutable payout batch is recorded.
5. `/r/gnoland/security_bounties/v1` and the subpages expose which bounties
   are paid, in which payout, at what height, and to which address.

## Render interface

`Render(cur, path)` is a crossing entrypoint (the chain query layer injects
`cur` for query renders). Routes:

| Route | Content |
| --- | --- |
| `` (home) | Program outline (moderator-editable markdown), counts and unpaid/paid totals, navigation. |
| `:bounties` | Paginated bounty list (newest first), 10 per page; supports `?page=N` and `?status=unpaid` or `?status=paid`. |
| `:bounties/<id>` | Full bounty detail, notes, recipient/address, amount, payment status, and payout link. |
| `:payouts` | Paginated payout history (newest first), 10 per page; supports `?page=N`. |
| `:payouts/<id>` | Payout batch detail: height and every bounty paid. |
| `:moderators` | Current moderators and owner authority description. |

List rows link to their detail page while retaining the active `status` and
`page` query parameters, and detail back-links return to the same filtered or
paginated list; payout detail back-links retain the payout page. Summary
counts and status pages are backed by per-status indexes.

Recipient labels in bounty lists and detail pages prefer the current
`r/sys/users` username resolved from the payout address, or a matching
registered username when no address is set, and render it as
`[@name](/u/name)`. Unregistered recipients fall back to the stored
moderator-written name. The moderators page likewise shows a moderator's
registered user link followed by the canonical address, or only the address
when the moderator is not registered.

User/moderator-written inline strings are escaped with
`gno.land/p/nt/markdown/sanitize/v0` (registered usernames are validated by
`r/sys/users`); notes use `sanitize.Block`; the
moderator outline uses `sanitize.BlockRich` to preserve rich markdown while
neutralizing block-level markdown hazards. Links are restricted with
`sanitize.URL`.

## Upgrade mechanism

The v1 realm holds:

```go
var upgraded bt.BountyProgram // nil when not upgraded
```

The shared `BountyProgram` interface in
`gno.land/p/gnoland/security_bounties/v1` covers normal realm requests:
rendering, all read views, moderator actions, and owner actions other than
upgrade control. When `upgraded` is non-nil, normal read requests forward to
the interface implementation and normal writes are applied to the
implementation with the proxy's live `cur` token passed as data so the
implementation can authorize against the original caller and can spend from
the proxy realm bank via `rlm`. GovDAO proposal builders
(`NewPayoutProposal`, `NewAddModeratorProposal`,
`NewRemoveModeratorProposal`, ownership builders, and
`NewSetUpgradeProposal`) stay in v1 and are not part of `BountyProgram`;
their executor callbacks therefore always run in v1's realm context, with the
live proxy realm and funded bank available even when an implementation is
installed.

`SetUpgrade(cur, impl)` is the router control and stays in v1 under v1's own
owner authority, mirroring GovDAO's proxy `UpdateImpl`: the owner can point the
realm at a new implementation, replace a broken one, or clear it back to
`nil` to return to built-in v1 state. `NewSetUpgradeProposal(cur, impl)` is
the GovDAO proposal builder for the same action. A newer realm can implement
`BountyProgram` and expose a constructor returning its implementation object
(allocated in the new realm); the owner passes that object to `SetUpgrade` /
`NewSetUpgradeProposal`.

Every implementation must also provide
`UpgradeInfo(cur realm) UpgradeInfo`, a crossing read-only method. Its
crossing receiver calls `bt.NewUpgradeInfo(0, cur, receiver, version, config)`,
which binds the description to the implementation object and captures the
implementation realm path. `version` and `config` must identify the code and
all configuration relevant to governance (for example owner, moderators,
treasury, or migrated record shape); both must be non-empty strings.
`NewSetUpgradeProposal` renders the realm, version, and configuration into
the proposal and rechecks the exact snapshot when the proposal executes, so a
changed implementation or configuration invalidates the vote.

The v1 router records succeeded writes in its own state while an upgrade is
active: bounty creation, edits, removals, outline changes, moderator changes,
owner transfers, recipient bindings, paid statuses, and payout history. It
rejects a payout request if the active implementation's copy of a bounty no
longer agrees with v1's record, sends value through the implementation for the
proxy bank, and records the payout once the implementation succeeds.
`SetUpgrade(cur, nil)` therefore restores built-in v1 without reviving paid
bounties or dropping writes made through the router during the upgrade.

Implementation notes for a future version:

- Methods shaped `(_ int, rlm realm, ...)` are called non-crossingly with the
  proxy's live `cur` token. Check `rlm.IsCurrent()`, derive the caller from
  `rlm.Previous().Address()`, and use `rlm` (not a fresh realm assumption) to
  construct a `BankerTypeRealmSend` banker for the proxy bank. Never store
  the realm token or a derived banker.
- `Render(cur realm, path string) string` and
  `UpgradeInfo(cur realm) UpgradeInfo` are crossing methods;
  `UpgradeInfo` must have no side effects and must return an info bound to
  its receiver.
- Implementations must apply each write exactly once, preserve bounty IDs,
  and make no side effects when returning an error (the transaction reverts on
  error, and v1 records successful writes only). Proposal builders are not
  part of the interface; v1's builders dispatch the resulting mutation through
  the router.
- State/authority migration to the new implementation is the deployer's
  responsibility. Initialize the implementation's bounties (including ID
  counters), moderators, outline, recipient bindings, payout history
  (including payout IDs), and owner authority from v1 before installing it,
  and pass that same initialized object to the proposal so both layers agree.
  Writes made directly to the implementation realm instead of through v1
  bypass the rollback copy and are not supported.

## Local development and testing

This project is a Gno workspace (`gnowork.toml`) with two modules plus a
test fixture. Because `gno test` otherwise fetches non-workspace imports from
the public RPC and on-chain examples can drift from the local `GNOROOT`
stdlibs, use `scripts/sync-local-deps.sh` to populate the local GNOHOME module
cache from the matching `GNOROOT/examples` tree. Also make sure the `gno`
binary was built from the same checkout as `GNOROOT` (otherwise new stdlib
native bindings fail at runtime):

```sh
# If needed, build a matching gno from your local checkout:
(cd "$GNOROOT" && go build -o /tmp/gno ./gnovm/cmd/gno)

./scripts/sync-local-deps.sh
GNOROOT="$GNOROOT" gno test ./...
```

Or with the Makefile:

```sh
make deps
make test GNO=/tmp/gno
```

The test suite covers:

- moderator and owner authorization, moderator/bounty lifecycle, validation,
  canonical addresses, fully qualified owner realm paths, username-wide
  address binding, self-payment rejection, 256-bit summary totals, long
  coin-set event splitting, and paid-bounty immutability;
- payout matching (address, amount, duplicate IDs, unknown IDs, missing
  address, insufficient balance, multi-denom order), atomic batch subset
  payout, double-pay rejection, balances, and payout history;
- ownership transfer to member and realm authorities;
- GovDAO end-to-end proposal flow in
  `r/gnoland/security_bounties/v1/filetests/z_govdao_payout_filetest.gno`,
  including a moderator hot-swapping a bounty amount after proposal creation
  and the payout being rejected with no state or coin movement;
- full smoke test in
  `r/gnoland/security_bounties/v1/filetests/z_smoke_filetest.gno`: two
  moderators add 12 bounties (multi-denom, optional address), edit/remove some,
  fund the realm bank, reject a hot-swapped GovDAO payout, then execute two
  GovDAO payout batches and verify recipient balances, bank balance, payout
  history, statuses, and rendered pages;
- render pagination, status filtering, sanitization, not-found handling, and
  detail navigation preserving page and status filters;
- upgrade forwarding inside the realm and across a foreign realm boundary
  (fixture), including auth, configuration snapshot checks, proposal
  descriptions, proxy-bank payout, ownership sync, and rollback after
  upgraded writes and payments in both unit tests and
  `r/gnoland/security_bounties/v1/filetests/z_govdao_upgrade_filetest.gno`.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](./LICENSE).
