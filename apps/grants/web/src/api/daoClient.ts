/**
 * Fortitude Grants DAO RPC Client & FIP-4 Transaction Calldata Builders.
 *
 * Reads live state directly from Fortitude RPC (`/rpc` proxied by the Solid server to
 * Maranaia Chain 4314 or Mainnet Chain 4134) via `POST /call`, `GET /status`, and `GET /supply`.
 * Never holds private keys; every mutation produces exact FIP-4 calldata sent to Honeypot.
 */

import {
  Fip4Reader,
  ONE_FORT,
  bytesToHex,
  concatBytes,
  decodeFortAddress,
  encodeBool,
  encodeBytes,
  encodeBytes32,
  encodeFortAddress,
  encodeString,
  encodeU16Le,
  encodeU64Le,
  encodeU8,
  encodeU128Le,
  fip4Selector,
  hexToBytes,
  parseAndValidateForts2,
  sha3Hex,
} from "../codec/fip4";
import {
  type DaoStateSnapshot,
  type GrantProposal,
  NETWORKS,
  type NetworkId,
  type ParticipantRecord,
  type PoolAccounting,
  type PoolId,
  type SponsoredContractEntry,
} from "./types";

const CONTRACT_STORAGE_PREFIX = "fortitude_grants:dao_contract:";

export function getSavedDaoContract(chainId: NetworkId): string {
  try {
    return localStorage.getItem(`${CONTRACT_STORAGE_PREFIX}${chainId}`)?.trim() || "";
  } catch {
    return "";
  }
}

export function setSavedDaoContract(chainId: NetworkId, address: string): void {
  try {
    const clean = address.trim();
    if (clean) localStorage.setItem(`${CONTRACT_STORAGE_PREFIX}${chainId}`, clean);
    else localStorage.removeItem(`${CONTRACT_STORAGE_PREFIX}${chainId}`);
  } catch {}
}

export async function fetchServerConfig(): Promise<{
  daoContracts: Partial<Record<NetworkId, string>>;
}> {
  try {
    const res = await fetch("/api/config", { cache: "no-store" });
    if (!res.ok) return { daoContracts: {} };
    const data = (await res.json()) as {
      dao_contract_4314?: string;
      dao_contract_4134?: string;
    };
    const daoContracts: Partial<Record<NetworkId, string>> = {};
    if (data.dao_contract_4314) daoContracts[4314] = data.dao_contract_4314;
    if (data.dao_contract_4134) daoContracts[4134] = data.dao_contract_4134;
    return { daoContracts };
  } catch {
    return { daoContracts: {} };
  }
}

function rpcUrl(chainId: NetworkId, path: string): string {
  const clean = path.startsWith("/") ? path : `/${path}`;
  return chainId === 4134 ? `/rpc${clean}?chain=4134` : `/rpc${clean}`;
}

export async function callContractView(
  chainId: NetworkId,
  contract: string,
  payload: Uint8Array
): Promise<Uint8Array> {
  const res = await fetch(rpcUrl(chainId, "/call"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      to: contract,
      data: bytesToHex(payload, true),
      gas_limit: 2_000_000,
    }),
  });
  if (!res.ok) {
    throw new Error(`RPC /call failed (HTTP ${res.status})`);
  }
  const json = (await res.json()) as {
    status?: string;
    output_hex?: string;
    output?: string | number[];
    error?: string;
  };
  if (json.error) throw new Error(json.error);
  if (typeof json.output_hex === "string") return hexToBytes(json.output_hex);
  if (typeof json.output === "string") return hexToBytes(json.output);
  if (Array.isArray(json.output)) return Uint8Array.from(json.output);
  return new Uint8Array(0);
}

export function normalizeTag32Hex(tag: string | null | undefined): string | null {
  if (typeof tag !== "string") return null;
  const clean = tag.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[a-f0-9]{64}$/.test(clean) || /^0+$/.test(clean)) return null;
  return `0x${clean}`;
}

export function isGrantAuthorityCaller(
  callerTag: string | null | undefined,
  grantAuthority: string | null | undefined
): boolean {
  const a = normalizeTag32Hex(callerTag);
  const b = normalizeTag32Hex(grantAuthority);
  return Boolean(a && b && a === b);
}

export async function lookupCallerTagByDisplayAddr(
  chainId: NetworkId,
  contract: string,
  fort1Address: string
): Promise<string | null> {
  if (!contract || !fort1Address) return null;
  const addrBytes = decodeFortAddress(fort1Address);
  const out = await callContractView(
    chainId,
    contract,
    concatBytes(fip4Selector("tagByDisplayAddr(bytes32)"), addrBytes)
  );
  if (out.length < 32) return null;
  const hex = bytesToHex(out.slice(0, 32), true);
  return /^0x0+$/.test(hex) ? null : hex;
}

// ============================================================================
// Exact FIP-4 Write Calldata Builders (Matches FortitudeGrantsDAO.for)
// ============================================================================

export function encodeRegisterParticipantCalldata(args: {
  handle: string;
  profileUri: string;
  fort1DisplayAddress?: string;
  forts2Address: string;
}): string {
  const parsed = parseAndValidateForts2(args.forts2Address);
  const displayBytes = args.fort1DisplayAddress
    ? decodeFortAddress(args.fort1DisplayAddress)
    : new Uint8Array(32);
  const payload = concatBytes(
    fip4Selector("registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)"),
    encodeString(args.handle.trim()),
    encodeString(args.profileUri.trim()),
    displayBytes,
    parsed.spendPk,
    encodeBytes(parsed.viewingEk),
    parsed.checksum
  );
  return bytesToHex(payload, true);
}

export function encodeUpdateReceivingAddressCalldata(forts2Address: string): string {
  const parsed = parseAndValidateForts2(forts2Address);
  const payload = concatBytes(
    fip4Selector("updateReceivingAddress(bytes32,bytes,bytes4)"),
    parsed.spendPk,
    encodeBytes(parsed.viewingEk),
    parsed.checksum
  );
  return bytesToHex(payload, true);
}

export function encodeSubmitProposalCalldata(args: {
  poolId: PoolId;
  title: string;
  specUri: string;
  specHashHex?: string;
  requestedAmountWei: bigint;
  upfrontBps: number;
  cliffDurationMs: bigint;
  vestingDurationMs: bigint;
  milestoneCount: number;
  sponsoredContract?: string;
  maxFeePerTxWei?: bigint;
  maxSpendPerEpochWei?: bigint;
}): string {
  const specHash = args.specHashHex
    ? encodeBytes32(args.specHashHex)
    : encodeBytes32(sha3Hex(`${args.title}\n${args.specUri}`));
  const sponsoredBytes =
    args.poolId === 4 && args.sponsoredContract?.trim()
      ? encodeBytes32(args.sponsoredContract.trim())
      : new Uint8Array(32);

  const payload = concatBytes(
    fip4Selector(
      "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)"
    ),
    encodeU8(args.poolId),
    encodeString(args.title.trim()),
    encodeString(args.specUri.trim()),
    specHash,
    encodeU128Le(args.requestedAmountWei),
    encodeU16Le(args.poolId === 4 ? 0 : args.upfrontBps),
    encodeU64Le(args.cliffDurationMs),
    encodeU64Le(args.vestingDurationMs),
    encodeU8(args.milestoneCount),
    sponsoredBytes,
    encodeU128Le(args.maxFeePerTxWei ?? 0n),
    encodeU128Le(args.maxSpendPerEpochWei ?? 0n)
  );
  return bytesToHex(payload, true);
}

export function encodeCastVoteCalldata(proposalId: number, choice: 1 | 2 | 3): string {
  return bytesToHex(
    concatBytes(fip4Selector("castVote(u64,u8)"), encodeU64Le(proposalId), encodeU8(choice)),
    true
  );
}

export function encodeSimpleProposalActionCalldata(
  sig:
    | "queueProposal(u64)"
    | "vetoProposal(u64)"
    | "finalizeAndAward(u64)"
    | "authorityAwardGrant(u64)"
    | "approveMilestone(u64)"
    | "claimGrantVested(u64)",
  proposalId: number
): string {
  return bytesToHex(concatBytes(fip4Selector(sig), encodeU64Le(proposalId)), true);
}

export function encodeSetReputationCalldata(args: {
  accountTagHex: string;
  validatorBps: number;
  storageUnits: number;
  reviewerBps: number;
}): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("setReputation(tag32,u16,u64,u16)"),
      encodeBytes32(args.accountTagHex),
      encodeU16Le(args.validatorBps),
      encodeU64Le(args.storageUnits),
      encodeU16Le(args.reviewerBps)
    ),
    true
  );
}

export function encodeFundPoolCalldata(poolId: PoolId): string {
  return bytesToHex(concatBytes(fip4Selector("fundPool(u8)"), encodeU8(poolId)), true);
}

export function encodeRevokeGrantCalldata(proposalId: number, fraudSlash: boolean): string {
  return bytesToHex(
    concatBytes(fip4Selector("revokeGrant(u64,bool)"), encodeU64Le(proposalId), encodeBool(fraudSlash)),
    true
  );
}

export function encodeReclaimSponsorshipCalldata(targetContract: string): string {
  return bytesToHex(
    concatBytes(fip4Selector("reclaimExpiredSponsorship(bytes32)"), encodeBytes32(targetContract)),
    true
  );
}

export function encodeEnablePermissionlessCalldata(): string {
  return bytesToHex(fip4Selector("enablePermissionlessDaoMode()"), true);
}

// ============================================================================
// Live Chain + Contract Reader (With Clean Maranaia Preview Fallback)
// ============================================================================

export async function fetchDaoSnapshot(
  chainId: NetworkId,
  daoContract: string
): Promise<DaoStateSnapshot> {
  const net = NETWORKS[chainId];
  let blockHeight = 0;
  let blockTimestampMs = Date.now();
  let protocolVersion = 14;
  let activeValidators = 4;
  let totalValidators = 4;
  let quorumThreshold = 3;
  let genesisHash = net.defaultGenesisHash;
  let supplySnapshot: DaoStateSnapshot["supplySnapshot"] = undefined;

  try {
    const [statusRes, supplyRes] = await Promise.all([
      fetch(rpcUrl(chainId, "/status"), { cache: "no-store" }),
      fetch(rpcUrl(chainId, "/supply"), { cache: "no-store" }).catch(() => null),
    ]);
    if (statusRes.ok) {
      const st = (await statusRes.json()) as Record<string, unknown>;
      blockHeight = Number(st.finalized_height ?? st.height ?? st.block_height ?? 0);
      if (typeof st.genesis_hash === "string" && st.genesis_hash.length === 64) {
        genesisHash = st.genesis_hash;
      }
      if (typeof st.timestamp_ms === "number" && st.timestamp_ms > 0) {
        blockTimestampMs = st.timestamp_ms;
      }
      if (typeof st.protocol_version === "number" && st.protocol_version > 0) {
        protocolVersion = st.protocol_version;
      }
      if (typeof st.active_validators === "number") {
        activeValidators = st.active_validators;
      }
      if (Array.isArray(st.trusted_validators) && st.trusted_validators.length > 0) {
        totalValidators = st.trusted_validators.length;
      }
      if (typeof st.quorum_threshold === "number") {
        quorumThreshold = st.quorum_threshold;
      }
    }
    if (supplyRes && supplyRes.ok) {
      const sup = (await supplyRes.json()) as {
        snapshot?: Record<string, string>;
        invariants_ok?: boolean;
      };
      if (sup.snapshot) {
        supplySnapshot = {
          totalEmitted: BigInt(sup.snapshot.total_emitted || "0"),
          issuedNetOfBurns: BigInt(
            sup.snapshot.issued_net_of_burns || sup.snapshot.total_emitted || "0"
          ),
          totalBaseFeeBurned: BigInt(sup.snapshot.total_base_fee_burned || "0"),
          totalContractCustody: BigInt(sup.snapshot.total_contract_custody || "0"),
          grexieEmitted: BigInt(sup.snapshot.grexie_treasury_emitted || "0"),
          ecosystemEmitted: BigInt(sup.snapshot.ecosystem_grants_emitted || "0"),
          communityEmitted: BigInt(sup.snapshot.community_adoption_emitted || "0"),
          securityEmitted: BigInt(sup.snapshot.security_research_emitted || "0"),
          sponsoredEmitted: BigInt(sup.snapshot.sponsored_transactions_emitted || "0"),
          invariantsOk: Boolean(sup.invariants_ok),
        };
      }
    }
  } catch {
    // Offline or RPC unreachable: fall through gracefully
  }

  if (!daoContract) {
    return buildMaranaiaPreviewSnapshot(
      chainId,
      blockHeight,
      blockTimestampMs,
      protocolVersion,
      activeValidators,
      totalValidators,
      quorumThreshold,
      genesisHash,
      supplySnapshot
    );
  }

  try {
    const [
      authOut,
      bootOut,
      vpOut,
      tlOut,
      qOut,
      appOut,
      totPowOut,
      partCntOut,
      propCntOut,
    ] = await Promise.all([
      callContractView(chainId, daoContract, fip4Selector("grantAuthority()")),
      callContractView(chainId, daoContract, fip4Selector("bootstrapMode()")),
      callContractView(chainId, daoContract, fip4Selector("votingPeriodMs()")),
      callContractView(chainId, daoContract, fip4Selector("timelockMs()")),
      callContractView(chainId, daoContract, fip4Selector("quorumBps()")),
      callContractView(chainId, daoContract, fip4Selector("approvalBps()")),
      callContractView(chainId, daoContract, fip4Selector("totalActiveVotingPower()")),
      callContractView(chainId, daoContract, fip4Selector("participantCount()")),
      callContractView(chainId, daoContract, fip4Selector("proposalCount()")),
    ]);

    const grantAuthority = new Fip4Reader(authOut).readBytes32Hex();
    const bootstrapMode = new Fip4Reader(bootOut).readBool();
    const votingPeriodMs = Number(new Fip4Reader(vpOut).readU64());
    const timelockMs = Number(new Fip4Reader(tlOut).readU64());
    const quorumBps = new Fip4Reader(qOut).readU16();
    const approvalBps = new Fip4Reader(appOut).readU16();
    const totalActiveVotingPower = new Fip4Reader(totPowOut).readU128();
    const participantCount = Number(new Fip4Reader(partCntOut).readU64());
    const proposalCount = Number(new Fip4Reader(propCntOut).readU64());

    // Fetch all 4 ring-fenced pool accounting records
    const pools = {} as Record<PoolId, PoolAccounting>;
    await Promise.all(
      ([1, 2, 3, 4] as PoolId[]).map(async (pid) => {
        const out = await callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getPoolAccounting(u8)"), encodeU8(pid))
        );
        const r = new Fip4Reader(out);
        pools[pid] = {
          poolId: pid,
          available: r.readU128(),
          allocated: r.readU128(),
          claimed: r.readU128(),
          quarterlyCap: r.readU128(),
          quarterSpent: r.readU128(),
        };
      })
    );

    // Fetch participants (up to 64)
    const partLimit = Math.min(participantCount, 64);
    const participants: ParticipantRecord[] = [];
    const handleByTag = new Map<string, string>();
    for (let i = 0; i < partLimit; i++) {
      const tagOut = await callContractView(
        chainId,
        daoContract,
        concatBytes(fip4Selector("participantAt(u64)"), encodeU64Le(i))
      );
      const tag = new Fip4Reader(tagOut).readBytes32Hex();
      const infoOut = await callContractView(
        chainId,
        daoContract,
        concatBytes(fip4Selector("getParticipant(tag32)"), encodeBytes32(tag))
      );
      const r = new Fip4Reader(infoOut);
      const rec: ParticipantRecord = {
        callerTag: tag,
        registered: r.readBool(),
        handle: r.readString(),
        profileUri: r.readString(),
        spendPk: r.readBytes32Hex(),
        registeredAt: Number(r.readU64()),
        validatorBps: r.readU16(),
        storageUnits: Number(r.readU64()),
        granteeBps: r.readU16(),
        reviewerBps: r.readU16(),
        votingPower: r.readU128(),
        fraudSlashed: r.readBool(),
      };
      participants.push(rec);
      handleByTag.set(tag.toLowerCase(), rec.handle);
    }

    // Fetch proposals (latest 50)
    const proposals: GrantProposal[] = [];
    const sponsoredContracts: SponsoredContractEntry[] = [];
    const seenSponsored = new Set<string>();
    const startPid = Math.max(1, proposalCount - 49);
    for (let pid = proposalCount; pid >= startPid; pid--) {
      const [pOut, vOut, vtOut] = await Promise.all([
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposal(u64)"), encodeU64Le(pid))
        ),
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposalVesting(u64)"), encodeU64Le(pid))
        ),
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposalVotes(u64)"), encodeU64Le(pid))
        ),
      ]);
      const pr = new Fip4Reader(pOut);
      const vr = new Fip4Reader(vOut);
      const vtr = new Fip4Reader(vtOut);

      const poolId = pr.readU8() as PoolId;
      const status = pr.readU8();
      const applicant = pr.readBytes32Hex();
      const recipient = pr.readBytes32Hex();
      const title = pr.readString();
      const specUri = pr.readString();
      const specHash = pr.readBytes32Hex();
      const requestedAmount = pr.readU128();
      const claimedAmount = pr.readU128();

      const prop: GrantProposal = {
        id: pid,
        poolId,
        status,
        applicant,
        recipient,
        applicantHandle: handleByTag.get(applicant.toLowerCase()),
        title,
        specUri,
        specHash,
        requestedAmount,
        claimedAmount,
        upfrontBps: vr.readU16(),
        cliffDurationMs: Number(vr.readU64()),
        vestingDurationMs: Number(vr.readU64()),
        milestoneCount: vr.readU8(),
        approvedMilestones: vr.readU8(),
        createdAt: Number(vr.readU64()),
        votingEndsAt: Number(vr.readU64()),
        timelockEta: Number(vr.readU64()),
        vestingStartAt: Number(vr.readU64()),
        claimableNow: vr.readU128(),
        yesWeight: vtr.readU128(),
        noWeight: vtr.readU128(),
        abstainWeight: vtr.readU128(),
        vetoWeight: vtr.readU128(),
        voterCount: vtr.readU32(),
      };

      if (poolId === 4) {
        const spOut = await callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposalSponsorship(u64)"), encodeU64Le(pid))
        );
        const sr = new Fip4Reader(spOut);
        const scHex = sr.readBytes32Hex();
        prop.sponsoredContract = encodeFortAddress(hexToBytes(scHex));
        prop.maxFeePerTx = sr.readU128();
        prop.maxSpendPerEpoch = sr.readU128();

        if (!/^0x0+$/.test(scHex) && !seenSponsored.has(scHex)) {
          seenSponsored.add(scHex);
          const scOut = await callContractView(
            chainId,
            daoContract,
            concatBytes(fip4Selector("getSponsoredContract(bytes32)"), hexToBytes(scHex))
          );
          const scr = new Fip4Reader(scOut);
          sponsoredContracts.push({
            targetContract: prop.sponsoredContract,
            active: scr.readBool(),
            proposalId: Number(scr.readU64()),
            projectTitle: title,
            approvedAllocation: scr.readU128(),
            spentAmount: scr.readU128(),
            maxFeePerTx: scr.readU128(),
            maxSpendPerEpoch: scr.readU128(),
            expiresAt: Number(scr.readU64()),
          });
        }
      }

      proposals.push(prop);
    }

    return {
      isLive: true,
      chainId,
      blockHeight,
      blockTimestampMs,
      protocolVersion,
      activeValidators,
      totalValidators,
      quorumThreshold,
      genesisHash,
      daoContract,
      grantAuthority,
      bootstrapMode,
      votingPeriodMs,
      timelockMs,
      quorumBps,
      approvalBps,
      totalActiveVotingPower,
      pools,
      participants,
      proposals,
      sponsoredContracts,
      supplySnapshot,
    };
  } catch {
    return buildMaranaiaPreviewSnapshot(
      chainId,
      blockHeight,
      blockTimestampMs,
      protocolVersion,
      activeValidators,
      totalValidators,
      quorumThreshold,
      genesisHash,
      supplySnapshot,
      daoContract
    );
  }
}

function buildMaranaiaPreviewSnapshot(
  chainId: NetworkId,
  blockHeight: number,
  nowMs: number,
  protocolVersion: number,
  activeValidators: number,
  totalValidators: number,
  quorumThreshold: number,
  genesisHash: string,
  supplySnapshot?: DaoStateSnapshot["supplySnapshot"],
  configuredContract = ""
): DaoStateSnapshot {
  const DAY = 86_400_000;
  const grexieTag =
    chainId === 4134
      ? "0x3262b727f46de60095b6a8408ac30d41134fe869aec877612d24e42357747854"
      : "0xac544e65ad76ed6d448cb6112521c543225e42681e61152924964a27f738d847";
  const val1Tag = "0x2c8e91a453f0b7d14e6a32c81b9f05e27a4d81c36f90b2e45d1a7c83e9f01202";
  const val2Tag = "0x6f19d4b072a8e5c391b740f2d8e36a51c904b7e2f8a16d3c50e94b72a1c83303";
  const builderTag = "0x41b7e903c5d2a6f810e4c7b392d5f1a806e3b9c47d2a58f1c0e6b4d92a7f4404";

  return {
    isLive: false,
    chainId,
    blockHeight,
    blockTimestampMs: nowMs,
    protocolVersion,
    activeValidators,
    totalValidators,
    quorumThreshold,
    genesisHash: genesisHash || NETWORKS[chainId].defaultGenesisHash,
    daoContract: configuredContract,
    grantAuthority: grexieTag,
    bootstrapMode: true,
    votingPeriodMs: 7 * DAY,
    timelockMs: 3 * DAY,
    quorumBps: 1500,
    approvalBps: 5500,
    totalActiveVotingPower: 96_000n,
    pools: {
      1: {
        poolId: 1,
        available: 1_450_000n * ONE_FORT,
        allocated: 42_000n * ONE_FORT,
        claimed: 8_000n * ONE_FORT,
        quarterlyCap: 350_000n * ONE_FORT,
        quarterSpent: 50_000n * ONE_FORT,
      },
      2: {
        poolId: 2,
        available: 485_000n * ONE_FORT,
        allocated: 15_000n * ONE_FORT,
        claimed: 0n,
        quarterlyCap: 150_000n * ONE_FORT,
        quarterSpent: 15_000n * ONE_FORT,
      },
      3: {
        poolId: 3,
        available: 460_000n * ONE_FORT,
        allocated: 40_000n * ONE_FORT,
        claimed: 0n,
        quarterlyCap: 150_000n * ONE_FORT,
        quarterSpent: 40_000n * ONE_FORT,
      },
      4: {
        poolId: 4,
        available: 490_000n * ONE_FORT,
        allocated: 8_750n * ONE_FORT,
        claimed: 1_250n * ONE_FORT,
        quarterlyCap: 150_000n * ONE_FORT,
        quarterSpent: 10_000n * ONE_FORT,
      },
    },
    participants: [
      {
        callerTag: grexieTag,
        registered: true,
        handle: "grexie.authority",
        profileUri: "https://fortitude.grexie.com",
        spendPk: "0x7e147357b39ba3571e1a360301d0f621c554d0605d5bc375a9de904c49d71b0d",
        registeredAt: nowMs - 45 * DAY,
        validatorBps: 10_000,
        storageUnits: 4,
        granteeBps: 0,
        reviewerBps: 10_000,
        votingPower: 40_000n,
        fraudSlashed: false,
      },
      {
        callerTag: val1Tag,
        registered: true,
        handle: "maranaia-root-eu2a",
        profileUri: "https://fortscan.grexie.com/testnet-maranaia/validators",
        spendPk: "0x05c0b328f56c3f7ec2ab9633610d0a7e14d07d3e7fa26b61cf09394a9819b86d",
        registeredAt: nowMs - 38 * DAY,
        validatorBps: 10_000,
        storageUnits: 3,
        granteeBps: 0,
        reviewerBps: 8_500,
        votingPower: 30_000n,
        fraudSlashed: false,
      },
      {
        callerTag: val2Tag,
        registered: true,
        handle: "pq-audit-guild",
        profileUri: "https://grants.fortitude.grexie.com/reviewers",
        spendPk: "0x74452e4605d42335b16dcc23f1abec00776c9936a26e94366968a05a2e339f52",
        registeredAt: nowMs - 29 * DAY,
        validatorBps: 8_666,
        storageUnits: 3,
        granteeBps: 7_500,
        reviewerBps: 9_500,
        votingPower: 26_000n,
        fraudSlashed: false,
      },
      {
        callerTag: builderTag,
        registered: true,
        handle: "zk-sdk-collective",
        profileUri: "https://github.com/grexie/fortitude",
        spendPk: "0xe27fc827247a407eb2b6405c63c9457b89c5182c1823387c1d8cf42b1ca9d33b",
        registeredAt: nowMs - 18 * DAY,
        validatorBps: 0,
        storageUnits: 0,
        granteeBps: 6_000,
        reviewerBps: 0,
        votingPower: 0n,
        fraudSlashed: false,
      },
    ],
    proposals: [
      {
        id: 1,
        poolId: 1,
        status: 3,
        applicant: builderTag,
        recipient: builderTag,
        applicantHandle: "zk-sdk-collective",
        title: "Forlica FIP-114 Level 2 Circuit Debugger & Browser Prover SDK",
        specUri: "https://fortitude.grexie.com/specs/FIP-114.md",
        specHash: sha3Hex("proposal-1-forlica-zk-sdk"),
        requestedAmount: 40_000n * ONE_FORT,
        claimedAmount: 8_000n * ONE_FORT,
        upfrontBps: 2000,
        cliffDurationMs: 14 * DAY,
        vestingDurationMs: 180 * DAY,
        milestoneCount: 4,
        approvedMilestones: 2,
        createdAt: nowMs - 75 * DAY,
        votingEndsAt: nowMs - 68 * DAY,
        timelockEta: nowMs - 65 * DAY,
        vestingStartAt: nowMs - 65 * DAY,
        claimableNow: 10_444n * ONE_FORT,
        yesWeight: 70_000n,
        noWeight: 0n,
        abstainWeight: 10_000n,
        vetoWeight: 0n,
        voterCount: 3,
      },
      {
        id: 2,
        poolId: 4,
        status: 3,
        applicant: grexieTag,
        recipient: grexieTag,
        applicantHandle: "grexie.authority",
        title: "Honeypot Zero-FORT Onboarding & FRC-135 Alias Sponsorship Grant",
        specUri: "https://fortitude.grexie.com/specs/FIP-103.md",
        specHash: sha3Hex("proposal-2-honeypot-sponsorship"),
        requestedAmount: 10_000n * ONE_FORT,
        claimedAmount: 1_250n * ONE_FORT,
        upfrontBps: 0,
        cliffDurationMs: 0,
        vestingDurationMs: 180 * DAY,
        milestoneCount: 1,
        approvedMilestones: 1,
        createdAt: nowMs - 30 * DAY,
        votingEndsAt: nowMs - 23 * DAY,
        timelockEta: nowMs - 20 * DAY,
        vestingStartAt: nowMs - 20 * DAY,
        claimableNow: 0n,
        yesWeight: 96_000n,
        noWeight: 0n,
        abstainWeight: 0n,
        vetoWeight: 0n,
        voterCount: 3,
        sponsoredContract: "fort1fa6hrevkgns0cdpfhy9jq8saw66wve3mhyncqlwcfler39r38rjsmv87q0",
        maxFeePerTx: 100_000_000_000n,
        maxSpendPerEpoch: 250n * ONE_FORT,
      },
      {
        id: 3,
        poolId: 3,
        status: 1,
        applicant: val2Tag,
        recipient: val2Tag,
        applicantHandle: "pq-audit-guild",
        title: "Independent KoalaBear FRI Soundness & FIP-115 Mode B Formal Audit",
        specUri: "https://fortitude.grexie.com/specs/FIP-115.md",
        specHash: sha3Hex("proposal-3-pq-audit"),
        requestedAmount: 45_000n * ONE_FORT,
        claimedAmount: 0n,
        upfrontBps: 0,
        cliffDurationMs: 30 * DAY,
        vestingDurationMs: 90 * DAY,
        milestoneCount: 3,
        approvedMilestones: 0,
        createdAt: nowMs - 2 * DAY,
        votingEndsAt: nowMs + 5 * DAY,
        timelockEta: 0,
        vestingStartAt: 0,
        claimableNow: 0n,
        yesWeight: 40_000n,
        noWeight: 0n,
        abstainWeight: 0n,
        vetoWeight: 0n,
        voterCount: 1,
      },
      {
        id: 4,
        poolId: 2,
        status: 2,
        applicant: builderTag,
        recipient: builderTag,
        applicantHandle: "zk-sdk-collective",
        title: "Forlica Developer Workshops & Shielded dApp Starter Kit",
        specUri: "https://fortitude.grexie.com/specs/FORLICA.md",
        specHash: sha3Hex("proposal-4-dev-workshops"),
        requestedAmount: 15_000n * ONE_FORT,
        claimedAmount: 0n,
        upfrontBps: 1500,
        cliffDurationMs: 14 * DAY,
        vestingDurationMs: 120 * DAY,
        milestoneCount: 3,
        approvedMilestones: 0,
        createdAt: nowMs - 9 * DAY,
        votingEndsAt: nowMs - 2 * DAY,
        timelockEta: nowMs + 1 * DAY,
        vestingStartAt: 0,
        claimableNow: 0n,
        yesWeight: 66_000n,
        noWeight: 10_000n,
        abstainWeight: 0n,
        vetoWeight: 0n,
        voterCount: 3,
      },
    ],
    sponsoredContracts: [
      {
        targetContract: "fort1fa6hrevkgns0cdpfhy9jq8saw66wve3mhyncqlwcfler39r38rjsmv87q0",
        active: true,
        proposalId: 2,
        projectTitle: "Honeypot Zero-FORT Onboarding & FRC-135 Alias Sponsorship Grant",
        approvedAllocation: 10_000n * ONE_FORT,
        spentAmount: 1_250n * ONE_FORT,
        maxFeePerTx: 100_000_000_000n,
        maxSpendPerEpoch: 250n * ONE_FORT,
        expiresAt: nowMs + 160 * DAY,
      },
    ],
    supplySnapshot,
  };
}
