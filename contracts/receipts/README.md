# ReceiptAnchor

Append-only Merkle-root anchoring for Tessera receipt batches.

## Why

Receipts are signed by the tenant and stored off-chain. Anchoring periodic Merkle roots makes the
batch tamper-evident and independently verifiable without publishing payloads.

## Access control

`verifyLatest(tenant, …)` is only as trustworthy as the set of accounts allowed to append to
`tenant`'s batch list. Anchoring is therefore permissioned:

- The **deployer** becomes `admin` (the broker's anchor operator) and may anchor for any tenant.
- `setTenantSigner(tenant, signer, true)` registers an additional dedicated signer for one
  tenant. Revoke with `false`. Signers are scoped to a single tenant.
- `transferAdmin(newAdmin)` / `acceptAdmin()` is a two-step handover of the operator role.

An unregistered account calling `anchor` reverts with `NotAuthorized`, so a third party cannot
publish a root that `verifyLatest` would later accept.

## Develop

```bash
forge install foundry-rs/forge-std
forge test -vv
```

## Deploy (Base Sepolia first)

```bash
forge create src/ReceiptAnchor.sol:ReceiptAnchor \
  --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK"
```

The deploying key is the anchor operator; use the same key as the broker's anchor signer
(`ANCHOR_PK` / the tenant's `privateKey` in the anchor target). Then set
`RECEIPT_ANCHOR_ADDRESS` in `.env`.

For tenant-owned signing keys, deploy from an operator key and register each tenant's signer:

```bash
cast send "$RECEIPT_ANCHOR_ADDRESS" "setTenantSigner(bytes32,address,bool)" \
  "$TENANT_ID" "$TENANT_ANCHOR_ADDRESS" true --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK"
```

> Status: anchoring and access control are implemented and covered by `forge test`. Deep-reorg
> rollback and automated key rotation are not implemented.
