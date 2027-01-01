# Honeypot Signing Security Requirements (Swaps, Bridges, EVM Fees, Permit2 & Fortitude L1)

- **Document Version:** `v0.9.5` (Pre-Mainnet Security Review Baseline)
- **Scope:** Client-side signing, clear-signing, calldata verification, gas/fee bounds, EIP-712 / Permit2 validation, and Fortitude L1 shielded signing inside **Honeypot** (`https://honeypot.grexie.com`)
- **Normative Language:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` follow RFC 2119 / RFC 8174.

---

## 1. Self-Custodial Signing Architecture & Origin Isolation

1. **Client-Side Key Custody Only:** Mnemonics, BIP-44 EVM private keys, Fortitude KoalaBear `spend_key`s, `ML-KEM-1024` viewing keys, and `ML-DSA-65` identity keys **MUST** remain strictly inside the user's browser session unlocked via WebAuthn Passkey / PRF or passphrase. No signing key material MAY ever be sent to `/api/*` backend endpoints, telemetry, or logs.
2. **Strict Signing-Origin Integrity:** Honeypot's wallet and `/oracle-bridge` origins **MUST NOT** load unpinned third-origin scripts (e.g., third-party support widgets or dynamic analytics loaders) inside the signing DOM; all executable code MUST be first-party bundled under strict `script-src 'self'` CSP.
3. **Per-Action Passkey Confirmation & Session Binding:**
   - Every transaction signature, approval, swap/bridge execution, Permit2 / EIP-712 signature, and WalletConnect signing request **MUST** require explicit user review and Passkey authorization (`onAuthorizeAction`) after all static safety checks pass.
   - WalletConnect requests **MUST** verify `assertSessionAccountAuthorized(req.chainId, activeAccount)` and reject any request whose explicit `from` / signer parameter does not match the active authorized account.
   - Switching accounts MUST immediately revoke active `/oracle-bridge` sessions and MUST invalidate any in-flight swap/bridge quote (`quote.fromAddress !== activeAccount.evmAddress`).

---

## 2. EVM Swap & Cross-Chain Bridge Signing Requirements (LI.FI Diamond)

Honeypot executes same-chain EVM swaps and cross-chain EVM bridges through audited **LI.FI Diamond** routers with **zero blind-signing**: every aggregator response is treated as untrusted input until cryptographically decoded and verified locally against user intent.

### 2.1 Pinned Router & Spender Allowlist
- Both `transactionRequest.to` AND `estimate.approvalAddress` (when present) **MUST** match a pinned audited LI.FI Diamond contract for the exact `fromNetwork.chainId`:
  - Ethereum (`1`), BSC (`56`), Base (`8453`), Polygon (`137`), Arbitrum (`42161`), Optimism (`10`), Avalanche (`43114`): `0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae`.
- Zero addresses (`0x0000...0000`) and non-allowlisted contracts **MUST** be rejected fail-closed.
- For ERC-20 source tokens, `transactionRequest.to` **MUST NOT** equal the source ERC-20 token contract address.

### 2.2 Independent Minimum Output, Quote Freshness & Risk Guards (`H1`)
Before invoking Passkey authorization (and again immediately before swap/bridge signing), Honeypot **MUST** enforce all of the following:
1. **Independent Reference Quote & Slippage Floor:**
   - Honeypot **MUST** obtain an independent reference output (from pinned on-chain Chainlink `AggregatorV3` feeds and/or DefiLlama spot prices / Uniswap V3 `QuoterV2` — **NEVER** reusing LI.FI `toAmount`, `toAmountMin`, `fromAmountUSD`, or `toAmountUSD`) and compute the required floor in integer base units:
     `slippageFloor = ceil(independentQuote * (10_000 - userSlippageBps) / 10_000)`.
   - If the user enters a manual minimum received, the required floor is `max(manualMinimum, slippageFloor)`.
   - The minimum output decoded directly from calldata **MUST** be `>= requiredFloor` and strictly `> 0n`.
2. **Unavailable Independent Quote:** If no independent reference quote is available, signing **MUST** be blocked by default unless the user manually enters a positive absolute minimum received AND checks an unchecked-by-default risk acknowledgement bound to that exact transaction. The calldata minimum MUST still meet the user's manual minimum.
3. **Slippage & Independent Price-Impact Bounds:**
   - Default slippage is `0.5%`; normal range is `0.1%`–`5%`. Choosing `> 5%` up to a hard maximum of `10%` requires a separate explicit acknowledgement.
   - Price impact MUST be computed from independent reference data: `> 3%` requires explicit risk acknowledgement, and `> 10%` MUST be hard-blocked.
4. **Calldata-Derived Minimum Display (Never Zero for Dust):** "Minimum received" **MUST** be rendered from the decoded calldata minimum. Positive amounts smaller than display precision MUST render as `<0.000001` (or relevant precision) together with exact base units — NEVER as `0`. True zero MUST block signing.
5. **Strict `60`-Second Quote TTL & Intent Binding:** `Date.now() - quote.fetchedAt <= 60_000` ms — enforced **both** before ERC-20 `approve()` AND **again** immediately before swap/bridge signing. Changing account, chain, token, amount, slippage, manual minimum, or calldata MUST clear all acknowledgements and invalidate the quote. Quotes missing `estimate.toAmountMin` MUST be rejected (never falling back to `toAmount`).

### 2.3 Full ABI Calldata Verification (Zero Blind-Signing)
Honeypot **MUST** ABI-decode `transactionRequest.data` against the explicit allowlisted LI.FI Diamond facet ABI (`validateLifiDiamondCalldata`) and reject unknown selectors, malformed ABI payloads, or any parameter mismatch:

- **Same-Chain Swap Facets (`swapTokensGeneric`, `swapTokensSingleV3*`, `swapTokensMultipleV3*`):**
  - Reject if called during a cross-chain bridge flow.
  - `_receiver` MUST equal `expectedFromAddress`.
  - `_minAmount` / `_minAmountOut` MUST be `> 0n` and `>= requiredIndependentFloor` (and `>= expectedToAmountMin`).
  - `_swapData` MUST be non-empty; **every swap leg** (including source-swap legs inside bridges) MUST use an allowlisted per-chain DEX/router `callTo` and allowlisted `approveTo` (`0x0` for native legs, `callTo`, or canonical Permit2/AllowanceHolder), non-empty `callData` (`>= 4` bytes), bounded leg `fromAmount`, leg `0` `sendingAssetId == expectedFromToken`, final leg `receivingAssetId == expectedToToken`, intermediate legs chained properly, no non-input leg setting `requiresDeposit == true`, and total input `fromAmount == expectedFromAmount`.
- **Cross-Chain Bridge Facets (`startBridgeTokensVia*` & `swapAndStartBridgeTokensVia*`):**
  - Reject if called during a same-chain swap flow.
  - `bridgeData.receiver == expectedFromAddress`, `bridgeData.destinationChainId == expectedToChainId`, **`bridgeData.hasDestinationCall == false`** (arbitrary destination contract calls MUST be blocked), and `bridgeData.minAmount > 0n` (meeting cross-decimal canonical scaling when bridging within an asset family, e.g., 18-decimal BSC USDC/USDT ↔ 6-decimal Ethereum/Base/Arbitrum/Optimism/Polygon/Avalanche USDC/USDT, using ceiling division when `srcDec < dstDec` so floors never round down).
  - If `swapAndStartBridge*`, validate the full source-swap leg chain (`first.sendingAssetId == expectedFromToken`, `last.receivingAssetId == bridgeData.sendingAssetId`, exact `totalFromAmt == expectedFromAmount`); if direct bridge, require `bridgeData.sendingAssetId == expectedFromToken` and `bridgeData.minAmount >= expectedFromAmount`.
  - **Mandatory Per-Facet Struct Verification:**
    - **AcrossV3:** `receiverAddress == user`, `refundAddress == user`, `receivingAssetId == expectedToToken`, empty `message`; with source swap, `outputAmountPercent ∈ [0.95e18, 1.0e18]` and `(minAmount * outputAmountPercent) / 1e18 >= expectedMinInSrcUnits`; direct bridge, `outputAmount >= expectedToAmountMin`.
    - **Stargate (LayerZero V2):** `sendParams.dstEid` matches canonical LayerZero V2 EID for `toChainId`, same canonical asset family, `sendParams.to == pad32(user)`, `refundAddress == user`, `sendParams.minAmountLD >= expectedMinInSrcUnits`, empty `composeMsg`.
    - **deBridge DLN:** `receiver == user`, `receivingAssetId == expectedToToken`, `minAmountOut >= expectedToAmountMin`.
    - **Hop:** Same canonical asset family, `destinationAmountOutMin >= expectedToAmountMin`, `amountOutMin >= expectedMinInSrcUnits`, `bonderFee >= 0 && relayerFee >= 0 && bonderFee + relayerFee <= minAmount - expectedMinInSrcUnits`.
    - **Circle CCTP:** `dstDomain` matches canonical Circle domain ID for `toChainId`, source and destination tokens are canonical native USDC for their chains, `nonEVMReceiver == bytes32(0)`, `maxFee < minAmount && minAmount - maxFee >= expectedToAmountMin`.
    - **cBridge:** Same canonical asset family, `maxSlippage` is a safe integer within `[0, min(50_000, max(100, ceil(slippagePct * 10_000)))]`.
    - **Hard-Rejected Facets (`ViaRelay` & Unknown Facets):** Any facet that does not commit a verifiable destination minimum output on-chain (including `ViaRelay`) **MUST** be rejected fail-closed.

### 2.4 Native Value, Messaging Fee & Exact Approval Rules
- **Native Value Ceilings (`MAX_BRIDGE_NATIVE_FEE_WEI = 0.02` native = `20_000_000_000_000_000 wei`):**
  - ERC-20 same-chain swap: `txValue == 0n` strictly.
  - ERC-20 cross-chain bridge: `txValue <= 0.02` native token.
  - Native same-chain swap: `txValue == fromAmountRaw` strictly.
  - Native cross-chain bridge: `fromAmountRaw <= txValue <= fromAmountRaw + 0.02` native token.
- **Exact ERC-20 Approvals (Never Unlimited):** When `allowance < fromAmountRaw`, Honeypot **MUST** submit `ERC20.approve(quote.approvalAddress, fromAmountRaw)` for the **exact** required input amount (never `MAX_UINT256`), wait up to `90` s for confirmed receipt (`status == 0x1`), and abort if the approval reverts or the 60s quote TTL expires during confirmation.

---

## 3. EVM Transaction & Fee Signing Requirements (`H2`)

1. **Shared Per-Chain Fee Policy & Hard Caps (`evmFeePolicy`):**
   - Honeypot **MUST** enforce per-chain default caps on `maxFeePerGas`, `maxPriorityFeePerGas`, and total worst-case network fee (`gas * maxFeePerGas` + any separate L1 data fee) both at fee fetch and inside `signEvmTransaction`:
     - **Ethereum (`1`) / Sepolia (`11155111`):** `<= 150 gwei` max fee, `<= 10 gwei` priority, `<= 0.02 ETH` total.
     - **Base (`8453`) / Base Sepolia (`84532`) / Arbitrum (`42161`) / Optimism (`10`):** `<= 20 gwei` max fee, `<= 5 gwei` priority, `<= 0.005 ETH` total.
     - **BSC (`56`) / BSC Testnet (`97`):** `<= 20 gwei` max fee, `<= 5 gwei` priority, `<= 0.02 BNB` total (using legacy Type-0 `gasPrice` when `baseFeePerGas` is 0/absent).
     - **Polygon (`137`) / Amoy (`80002`):** `<= 1,000 gwei` max fee, `<= 500 gwei` priority, `<= 10 POL` total.
     - **Avalanche (`43114`):** `<= 500 gwei` max fee, `<= 100 gwei` priority, `<= 0.2 AVAX` total.
     - **Unsupported EVM chains:** MUST NOT sign until explicit fee caps are defined.
   - Reject zero, negative, or malformed fee data, require `maxPriorityFeePerGas <= maxFeePerGas`, and derive EIP-1559 headroom from `eth_getBlockByNumber("latest")` `baseFeePerGas` (`2 * baseFeePerGas + priority`).
   - Above any cap, signing **MUST** be blocked (NEVER silently clamped). Raising a cap is permitted ONLY via Wallet Settings scoped to a single chain with an explicit warning and Passkey confirmation.
2. **Mandatory Pre-Sign Fee Display, Confirmation Binding & Gas Caps:**
   - Before every EVM signature (Send, Swap/Bridge including combined approve+swap fees, MCP ActionIntent, Legacy Seed Sweep, WalletConnect), Honeypot **MUST** display estimated network fee, maximum network fee, L2 data fee (or explicit label of any excluded L1 data fee), total maximum debit, and gas limit in native units and approximate fiat.
   - Warn whenever max fee exceeds `10%` of the transferred value or account balance.
   - `signEvmTransaction` **MUST** require explicit confirmation of a maximum fee (`confirmedMaxFeeWei`); if fees are refetched and the new maximum exceeds `confirmedMaxFeeWei`, signing MUST abort and require a fresh confirmation.
   - Enforce per-tx-type gas limits (native transfer, ERC-20 approve/transfer, swap `<= 1,500,000`, bridge `<= 3,000,000`, WC contract call capped even when `txObj.gas` is omitted).
   - For MCP ERC-20/FRC-20 token sends, Honeypot **MUST** verify `decimals()` and `symbol()` live on-chain before display and signing (failing closed on any agent-supplied `decimals` mismatch).
3. **EVM Calldata Clear-Signing & Trailing-Byte Tamper Detection (`decodeEvmCalldata`):**
   - Decoders **MUST** check `>=` minimum ABI payload length (NEVER `===`) and explicitly detect `trailingBytes > 0` so a malicious dApp cannot hide unlimited approvals or operator permissions by appending a single extra byte.
   - Mandatory clear-signing & high-risk escalation selectors:
     - `0x095ea7b3` (`approve(address,uint256)`) & `0x39509351` (`increaseAllowance(address,uint256)`): flag `rawAmount >= 2^255` as **UNLIMITED** high-risk.
     - `0xa9059cbb` (`transfer(address,uint256)`) & `0x23b872dd` (`transferFrom(address,address,uint256)`).
     - `0xa22cb465` (`setApprovalForAll(address,bool)`): flag `approved == true` as **HIGH RISK** full collection operator access.
     - `0xd505accf` (EIP-2612 `permit`) & `0x8fcbaf0c` (DAI `permit`): flag as **HIGH RISK** gasless allowance authorization.
     - `0x87517c45` (Permit2 `approve(address,address,uint160,uint48)`): see Section 4.

---

## 4. EIP-712 & Permit2 Signing Requirements

Gasless off-chain signatures (`eth_signTypedData_v4` / `eth_signTypedData`) and Permit2 authorizations (`0x000000000022D473030F116dDEE9F6B43aC78BA3`) are prime phishing vectors because a single signature can drain ERC-20 balances across a spender or batch of tokens without an on-chain `approve()` confirmation. Honeypot **MUST** enforce all of the following rules:

1. **Mandatory `domain.chainId` Replay Protection (Fail-Closed):**
   - Every `eth_signTypedData` / `eth_signTypedData_v4` request **MUST** include a non-empty, safe-integer `domain.chainId` that **strictly equals** the WalletConnect request's target `targetNet.chainId`.
   - Requests omitting `domain.chainId` or presenting a mismatched `domain.chainId` **MUST** be blocked fail-closed to prevent cross-chain signature replay (e.g., signing a Permit2 message on a testnet or L2 and replaying it on Ethereum Mainnet).
2. **Strict Signer & Session Verification:**
   - The requested signer address (`req.params[0]`) MUST match `activeAccount.evmAddress` (case-insensitive) and the active WalletConnect session MUST authorize the requested `eip155:<chainId>` account.
   - Legacy raw-hash `eth_sign` **MUST** remain disabled/unsupported. `personal_sign` MUST verify signer match and display decoded UTF-8 text (or explicit binary byte-length + hex preview).
3. **On-Chain Permit2 `approve` Calldata (`0x87517c45`):**
   - Decode `approve(address token, address spender, uint160 amount, uint48 expiration)` with `>= 256` hex body length and trailing-byte check.
   - Clearly surface `token`, `spender`, `amount`, and `expiration`; flag **`amount >= 2^159`** (`MAX uint160`) or **`trailingBytes > 0`** as **HIGH RISK**.
4. **Off-Chain EIP-712 Permit & Permit2 Clear-Signing (`Permit`, `PermitSingle`, `PermitBatch`, `PermitTransferFrom`, `PermitBatchTransferFrom`):**
   - Detect permit requests by `primaryType` (`/permit/i`) OR structural presence of `spender` with `value` / `amount` / `details` / `permitted`.
   - Display a prominent **Permit / Gasless Spend Warning** alongside:
     - `primaryType`, `domain.name`, `domain.verifyingContract` (explicitly highlighting canonical Permit2 `0x000000000022D473030F116dDEE9F6B43aC78BA3` vs. unknown verifying contracts), and verified `domain.chainId`,
     - `spender` address,
     - Every authorized `token` address, exact `amount` / `value` (explicitly warning on **`MAX uint160` (`>= 2^159`)** or **`MAX uint256` (`>= 2^255`)** unlimited approvals), and
     - `expiration`, `deadline`, or `sigDeadline` (highlighting long-lived or effectively infinite expirations).
   - **Batch Permit2 Enumeration Requirement:** For `PermitBatch` (`details[]`) and `PermitBatchTransferFrom` (`permitted[]`), Honeypot **MUST** parse and render **every** token entry in the array (never silently truncating or displaying only index `0`), apply unlimited-amount and long-deadline risk escalation across the union of all entries, and reject malformed or excessively nested typed-data structures.
5. **EIP-712 Structural Hygiene:** Strip `EIP712Domain` from `types` only during signing handoff while validating `domain` explicitly before signing, and refuse requests with malformed JSON or non-object `domain`/`message`.

---

## 5. Fortitude L1 Shielded, `tag40`, `FIP-115` & `FRC-2634` Signing Parity Summary

For completeness alongside EVM signing, Honeypot enforces parallel zero-blind-signing invariants on Fortitude (`fortitude:4134` / `fortitude:4314`):

1. **Live Chain & Genesis Identity Verification (`resolveLiveFortitudeIdentity`):** Every `fort_signTransaction`, `fort_signScopedPermit`, `fort_proveAndCallL2`, and `/oracle-bridge` write call MUST validate `chain_id` and 32-byte `genesis_hash` against live `/status` AND `/finality/latest` (rejecting mismatches or empty genesis hashes, with **zero implicit fallback** to Chain `4314`).
2. **Contract+Chain `tag40` (`ft1...`) Verification:** Calldata decoders (`decodeFrc20Calldata` covering `FRC-20`, `GrexieVestingPool`, `FortitudeGrantsDAO`, `FortitudeLiquidityPool`, and `FRC135AliasRegistry`) MUST verify the 64-bit `"fort:tag40:v1:"` checksum of every `tag40` argument against `(chainId, contractAddress)` and flag any mismatch as **HIGH RISK**.
3. **Confidential `FIP-115` / `FIP-118` Sealed Payout Slots (`payout_slots`):** All sealed payout envelopes MUST be generated locally with OS CSPRNG randomness as exact **`1,813`-byte `ML-KEM-1024` (`kem_alg = 0x02`)** payloads using a derived one-time **`stealth_pk_hash`** (NEVER a raw static `spend_pk`).
4. **Scoped Permits (`FRC-2634`) & Allowlisted Sponsors (`FIP-103`):** `fort_signScopedPermit` binds exact `(tokenAddress, spenderAddress, maxAmount, amount, expiryMs)` and verifies spender circuits against Fortscan verified-circuit metadata; `sponsor_url` MUST target an allowlisted `https://` origin (`grants.fortitude.grexie.com`, `fortscan.grexie.com`, `fortscan.solid.grexie.com`) with zero credentials or fragments.
5. **Fixed Resource Fee Preview (`FIP-100`):** Display exact `fixed-fort-v1` `FORT` fees (`fortShieldedCallFee(gasLimit)`, `FORT_SHIELDED_TRANSFER_FEE`, or V18 deploy fee up to `128 KiB` / `131,072` B) and any attached `FIP-115` custody value clearly prior to Passkey confirmation and STARK proving.
