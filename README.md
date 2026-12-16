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
| Test fixture | `testdata/fixture_v2` | Test-only realm implementing `BountyProgram` from a foreign realm to exercise upgrade routing. Not intended for deployment. |

## Data model

Each bounty has:

- a monotonically assigned numeric `ID` (never reused, even after removal);
- an optional advisory reference (`Ref`, e.g. a GHSA ID), title, link, and notes;
- a required recipient display name and an optional payout address;
- a full amount as native `chain.Coins` (one or more denoms, positive amounts, no duplicate denoms);
- a payment status: `unpaid` or `paid`, plus `PaidAt`, `PaidTo`, and `PayoutID` once paid.

Coin amounts are validated as positive, distinct-denom coin sets (at most 16
denoms per bounty, denom syntax and length capped); moderator text fields are
length-capped as well.

Multiple bounties may cite the same advisory reference. A bounty without a
payout address can be created and edited, but cannot be paid until a moderator
sets a valid address. Once paid, a bounty is immutable: recipient, amount, and
metadata can no longer be edited or removed, and it cannot be paid again.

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
  the proposal description; validates against current bounty records when the
  proposal is built and again when it executes, returning an error on mismatch
  so the proposal is rejected rather than paying mismatched data);
- `NewTransferOwnershipToRealmProposal`,
  `NewTransferOwnershipToAddressProposal`;
- `NewSetUpgradeProposal`.

Convenience ownership entrypoints:

- `TransferOwnership(cur, newAuthority)` accepts any `authz.Authority`;
- `TransferOwnershipToRealm(cur, realmPath)` installs a `ContractAuthority`
  for a DAO realm path;
- `TransferOwnershipToAddress(cur, addr)` installs a `MemberAuthority` for a
  single account address.

When an upgraded implementation is set, ownership transfer is applied to both
the v1 router authority and the active implementation so they stay in sync.

## Payout flow

1. A moderator creates/edits the bounty records: recipient username, optional
   payout address, and full amount.
2. A GovDAO member proposes a payout with `NewPayoutProposal` containing the
   records governance intends to approve. The proposal description displays
   the exact bounty IDs, addresses, and amounts.
3. GovDAO votes and executes. The executor calls `Payout`, which re-checks the
   request against current on-chain bounty records.
4. If any entry no longer matches (a moderator edited/removed the bounty, or
   it was paid in another payout), the whole call fails with no coin movement
   and no status changes. If everything matches and the realm bank covers the
   batch, all coins are sent, the paid statuses are written, and an immutable
   payout batch is recorded.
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

User/moderator-written inline strings are escaped with
`gno.land/p/nt/markdown/sanitize/v0`; notes use `sanitize.Block`; the
moderator outline uses `sanitize.BlockRich` to preserve rich markdown while
neutralizing block-level markdown hazards. Links are restricted with
`sanitize.URL`.

## Upgrade mechanism

The v1 realm holds:

```go
var upgraded bt.BountyProgram // nil when not upgraded
```

The shared `BountyProgram` interface in
`gno.land/p/gnoland/security_bounties/v1` covers all normal realm requests:
rendering, all read views, moderator actions, owner actions, and proposal
builders. When `upgraded` is non-nil, every normal exported request forwards
to the interface implementation (with state-changing methods receiving the
proxy's live `cur` token as data so the implementation can authorize against
the original caller and can spend from the proxy realm bank via `rlm`).

`SetUpgrade(cur, impl)` is the router control and stays in v1 under v1's own
owner authority, mirroring GovDAO's proxy `UpdateImpl`: the owner can point the
realm at a new implementation, replace a broken one, or clear it back to
`nil` to return to built-in v1 state. `NewSetUpgradeProposal(cur, impl)` is
the GovDAO proposal builder for the same action. A newer realm can implement
`BountyProgram` and expose a constructor returning its implementation object
(allocated in the new realm); the owner passes that object to `SetUpgrade` /
`NewSetUpgradeProposal`.

Implementation notes for a future version:

- Methods shaped `(_ int, rlm realm, ...)` are called non-crossingly with the
  proxy's live `cur` token. Check `rlm.IsCurrent()`, derive the caller from
  `rlm.Previous().Address()`, and use `rlm` (not a fresh realm assumption) to
  construct a `BankerTypeRealmSend` banker for the proxy bank.
- `Render(cur realm, path string) string` is a crossing method.
- Proposal builders return a `dao.ProposalRequest` boxed in `any` because
  pure packages cannot import `/r/gov/dao`; v1 type-asserts the result.
- State/authority migration to the new implementation is the deployer's
  responsibility. The new implementation must initialize its own owner
  authority consistently with v1 if `TransferOwnership` is expected to keep
  both layers in sync.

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
  address binding and paid-bounty immutability;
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
- render pagination, status filtering, sanitization, and not-found handling;
- upgrade forwarding inside the realm and across a foreign realm boundary
  (fixture) including auth, proxy-bank payout, and ownership sync.
