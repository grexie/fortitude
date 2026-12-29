export type NetworkId = 4314 | 4134;

export interface NetworkSpec {
  chainId: NetworkId;
  name: string;
  badge: string;
  rpcBase: string;
  wsUrl: string;
  explorerUrl: string;
  defaultGenesisHash: string;
  defaultDaoContract: string;
  isTestnet: boolean;
  live: boolean;
}

export const MARANAIA_DAO_CONTRACT =
  "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";

export const NETWORKS: Record<NetworkId, NetworkSpec> = {
  4314: {
    chainId: 4314,
    name: "Maranaia Testnet",
    badge: "Maranaia, Chain 4314",
    rpcBase: "/rpc",
    wsUrl: "wss://rpc.testnet-maranaia.fortitude.grexie.com/ws",
    explorerUrl: "https://fortscan.grexie.com/testnet-maranaia",
    defaultGenesisHash: "79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd",
    defaultDaoContract: MARANAIA_DAO_CONTRACT,
    isTestnet: true,
    live: true,
  },
  4134: {
    chainId: 4134,
    name: "Fortitude Mainnet",
    badge: "Mainnet, Chain 4134",
    rpcBase: "/rpc?chain=4134",
    wsUrl: "wss://rpc.mainnet.fortitude.grexie.com/ws",
    explorerUrl: "https://fortscan.grexie.com/mainnet",
    defaultGenesisHash: "",
    defaultDaoContract: "",
    isTestnet: false,
    live: false,
  },
};

export interface GenesisPolicyContract {
  id: string;
  name: string;
  roleLabel: string;
  address: string;
  standard: string;
  allocationLabel: string;
  scheduleLabel: string;
  supplyKey?:
    | "totalContractCustody"
    | "ecosystemEmitted"
    | "communityEmitted"
    | "securityEmitted"
    | "sponsoredEmitted"
    | "grexieEmitted";
}

export const MARANAIA_GENESIS_CONTRACTS: readonly GenesisPolicyContract[] = [
  {
    id: "dao",
    name: "FortitudeGrantsDAO",
    roleLabel: "DAO Treasury & Governance",
    address: MARANAIA_DAO_CONTRACT,
    standard: "FIP-116",
    allocationLabel: "30,000,000 FORT (4 Pools)",
    scheduleLabel: "Reputation Voting, 7d Vote, 3d Timelock",
    supplyKey: "totalContractCustody",
  },
  {
    id: "pool1",
    name: "Pool 1, Ecosystem Development Vesting",
    roleLabel: "Role 1, Ring-Fenced",
    address: "fort139vp02lu2tqs500pp4z4u370rkf009u8ep07nnez785r0hjzpzwqjuggce",
    standard: "FIP-101",
    allocationLabel: "15,000,000 FORT (15%)",
    scheduleLabel: "20-Yr Linear, 1.5M Genesis, 675K/yr",
    supplyKey: "ecosystemEmitted",
  },
  {
    id: "pool2",
    name: "Pool 2, Community Adoption Vesting",
    roleLabel: "Role 2, Ring-Fenced",
    address: "fort1f6k6u80mzafr5fkpyvx4faav0vq6nvmhkuq93cygswhw4wg9wt5sm7l6cl",
    standard: "FIP-101",
    allocationLabel: "5,000,000 FORT (5%)",
    scheduleLabel: "20-Yr Linear, 500K Genesis, 225K/yr",
    supplyKey: "communityEmitted",
  },
  {
    id: "pool3",
    name: "Pool 3, Security, Audits & Bounties Vesting",
    roleLabel: "Role 3, Ring-Fenced",
    address: "fort1z9y57ydhdjf4gh3gpk4eac0uq0a2rh7r9dmhhzjxr02r6gjwk8gqngqw78",
    standard: "FIP-101",
    allocationLabel: "5,000,000 FORT (5%)",
    scheduleLabel: "20-Yr Linear, 500K Genesis, 225K/yr",
    supplyKey: "securityEmitted",
  },
  {
    id: "pool4",
    name: "Pool 4, Sponsored Transaction Pool Vesting",
    roleLabel: "Role 4, Non-Extractable",
    address: "fort194f9z8dhxhse8qywg355cxfztdcnxqqr5lu9dpdl9nudffn4t9ns7zhdg8",
    standard: "FIP-101 / 103",
    allocationLabel: "5,000,000 FORT (5%)",
    scheduleLabel: "20-Yr Linear, 500K Genesis, 225K/yr",
    supplyKey: "sponsoredEmitted",
  },
  {
    id: "grexie",
    name: "Grexie Development Treasury Vesting",
    roleLabel: "Role 0, Shielded Payout",
    address: "fort16hq2jdgx8yuxwe73ru0wsan0p3k2g6vfmv025rpp8cafdrpvddjqq2m5vx",
    standard: "FIP-101",
    allocationLabel: "10,000,000 FORT (10%)",
    scheduleLabel: "10-Yr Linear, 1.0M Genesis, 900K/yr",
    supplyKey: "grexieEmitted",
  },
] as const;

export type PoolId = 1 | 2 | 3 | 4;

export interface PoolMeta {
  id: PoolId;
  key: string;
  name: string;
  shortName: string;
  capFort: number;
  sharePct: number;
  genesisUnlockFort: number;
  annualVestingFort: number;
  monthlyVestingFort: number;
  vestingYears: number;
  description: string;
  accent: string;
  vestingAddress4314: string;
  nonExtractable?: boolean;
}

export const DAO_POOLS: readonly PoolMeta[] = [
  {
    id: 1,
    key: "ecosystem_grants",
    name: "Ecosystem Development",
    shortName: "Ecosystem",
    capFort: 15_000_000,
    sharePct: 15,
    genesisUnlockFort: 1_500_000,
    annualVestingFort: 675_000,
    monthlyVestingFort: 56_250,
    vestingYears: 20,
    description:
      "Core tooling, SDKs, Forlica/ZK libraries, wallets, indexers, and open-source infrastructure.",
    accent: "#4E2A9E",
    vestingAddress4314: "fort139vp02lu2tqs500pp4z4u370rkf009u8ep07nnez785r0hjzpzwqjuggce",
  },
  {
    id: 2,
    key: "community_adoption",
    name: "Community Adoption",
    shortName: "Community",
    capFort: 5_000_000,
    sharePct: 5,
    genesisUnlockFort: 500_000,
    annualVestingFort: 225_000,
    monthlyVestingFort: 18_750,
    vestingYears: 20,
    description:
      "Developer education, documentation, regional communities, and ecosystem growth grants.",
    accent: "#7C3AED",
    vestingAddress4314: "fort1f6k6u80mzafr5fkpyvx4faav0vq6nvmhkuq93cygswhw4wg9wt5sm7l6cl",
  },
  {
    id: 3,
    key: "security_research",
    name: "Security, Audits & Bug Bounties",
    shortName: "Security",
    capFort: 5_000_000,
    sharePct: 5,
    genesisUnlockFort: 500_000,
    annualVestingFort: 225_000,
    monthlyVestingFort: 18_750,
    vestingYears: 20,
    description:
      "Independent PQ/STARK/consensus audits, formal verification, storage-proof research, and bug bounties.",
    accent: "#D97706",
    vestingAddress4314: "fort1z9y57ydhdjf4gh3gpk4eac0uq0a2rh7r9dmhhzjxr02r6gjwk8gqngqw78",
  },
  {
    id: 4,
    key: "sponsored_transactions",
    name: "Sponsored Transaction Pool",
    shortName: "Sponsored Tx",
    capFort: 5_000_000,
    sharePct: 5,
    genesisUnlockFort: 500_000,
    annualVestingFort: 225_000,
    monthlyVestingFort: 18_750,
    vestingYears: 20,
    description:
      "DAO-Approved Smart Contract Sponsorship Registry (FIP-103) allocated strictly from already-vested funds; non-extractable fee subsidy.",
    accent: "#198754",
    vestingAddress4314: "fort194f9z8dhxhse8qywg355cxfztdcnxqqr5lu9dpdl9nudffn4t9ns7zhdg8",
    nonExtractable: true,
  },
] as const;

export const PROPOSAL_STATUS = {
  1: { label: "Voting Open", tone: "blue" },
  2: { label: "Timelock Queued", tone: "amber" },
  3: { label: "Awarded, Vesting", tone: "emerald" },
  4: { label: "Completed", tone: "slate" },
  5: { label: "Rejected", tone: "red" },
  6: { label: "Vetoed (>1/3)", tone: "red" },
  7: { label: "Revoked", tone: "red" },
} as const;

export interface PoolAccounting {
  poolId: PoolId;
  available: bigint;
  allocated: bigint;
  claimed: bigint;
  quarterlyCap: bigint;
  quarterSpent: bigint;
}

export interface ParticipantRecord {
  callerTag: string; // 0x... 32B
  registered: boolean;
  handle: string;
  profileUri: string;
  spendPk: string;
  registeredAt: number;
  validatorBps: number;
  storageUnits: number;
  granteeBps: number;
  reviewerBps: number;
  votingPower: bigint;
  fraudSlashed: boolean;
}

export interface GrantProposal {
  id: number;
  poolId: PoolId;
  status: number;
  applicant: string;
  recipient: string;
  applicantHandle?: string;
  title: string;
  specUri: string;
  specHash: string;
  requestedAmount: bigint;
  claimedAmount: bigint;
  upfrontBps: number;
  cliffDurationMs: number;
  vestingDurationMs: number;
  milestoneCount: number;
  approvedMilestones: number;
  createdAt: number;
  votingEndsAt: number;
  timelockEta: number;
  vestingStartAt: number;
  claimableNow: bigint;
  yesWeight: bigint;
  noWeight: bigint;
  abstainWeight: bigint;
  vetoWeight: bigint;
  voterCount: number;
  sponsoredContract?: string;
  maxFeePerTx?: bigint;
  maxSpendPerEpoch?: bigint;
}

export interface SponsoredContractEntry {
  targetContract: string;
  active: boolean;
  proposalId: number;
  projectTitle?: string;
  approvedAllocation: bigint;
  spentAmount: bigint;
  maxFeePerTx: bigint;
  maxSpendPerEpoch: bigint;
  expiresAt: number;
}

export interface SupplySnapshotData {
  totalEmitted: bigint;
  issuedNetOfBurns: bigint;
  totalBaseFeeBurned: bigint;
  totalContractCustody: bigint;
  grexieEmitted: bigint;
  ecosystemEmitted: bigint;
  communityEmitted: bigint;
  securityEmitted: bigint;
  sponsoredEmitted: bigint;
  invariantsOk: boolean;
}

export interface L1SponsorStatus {
  enabled: boolean;
  active: boolean;
  funded?: boolean;
  chain_id: number;
  dao_contract?: string;
  sponsor_id?: string;
  sign_url?: string;
  remaining_budget?: string;
  max_fee_per_tx?: string;
  max_spend_per_epoch?: string;
  epoch_spent?: string;
  max_gas_limit?: number;
  reason?: string;
  dao_grant?: {
    active: boolean;
    proposal_id: number;
    approved_allocation: string;
    spent_amount: string;
    max_fee_per_tx: string;
    max_spend_per_epoch: string;
    expires_at: number;
  };
}

export interface DaoStateSnapshot {
  isLive: boolean;
  chainId: NetworkId;
  blockHeight: number;
  blockTimestampMs: number;
  protocolVersion: number;
  activeValidators: number;
  totalValidators: number;
  quorumThreshold: number;
  genesisHash: string;
  daoContract: string;
  grantAuthority: string;
  bootstrapMode: boolean;
  bootstrapSunsetMs?: number;
  votingPeriodMs: number;
  timelockMs: number;
  quorumBps: number;
  approvalBps: number;
  totalActiveVotingPower: bigint;
  totalProposalCount: number;
  totalParticipantCount: number;
  pools: Record<PoolId, PoolAccounting>;
  participants: ParticipantRecord[];
  proposals: GrantProposal[];
  sponsoredContracts: SponsoredContractEntry[];
  supplySnapshot?: SupplySnapshotData;
}
