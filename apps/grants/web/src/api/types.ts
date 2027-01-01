export type NetworkId = 4314 | 4134;

export interface NetworkSpec {
  chainId: NetworkId;
  name: string;
  badge: string;
  rpcBase: string;
  directRpcUrl: string;
  wsUrl: string;
  explorerUrl: string;
  defaultGenesisHash: string;
  defaultDaoContract: string;
  vestingGenesisMs?: number;
  isTestnet: boolean;
  live: boolean;
}

export const MARANAIA_DAO_CONTRACT =
  "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
export const MAINNET_DAO_CONTRACT =
  "fort1sngsy2vfvywy290mjtsdcps6nmatn96hjk8rasw3lj8gfw75vngsxdwlcg";

export const LIQUIDITY_POOL_ADDRESS: Record<NetworkId, string> = {
  4314: "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh",
  4134: "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe",
};

export const ADVISORY_POOL_ADDRESS: Record<NetworkId, string> = {
  4314: "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g",
  4134: "fort1cv77rm0pape4vwwkzjusz9mxdk2hkmkgjzvaxzgqnrj2y8543pgs4l68x3",
};

export const INVESTOR_POOL_ADDRESS: Record<NetworkId, string> = {
  4314: "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu",
  4134: "fort1ayt4g8ulcshgwjjwnm8r6az9ztjk5tsv8py2aaqz3967zk2j29us8rdghv",
};

export const BUG_BOUNTY_PORTAL_URL = "https://bounty.fortitude.grexie.com";

export const BUG_BOUNTY_PROXY_ADDRESS: Record<NetworkId, string> = {
  4314: "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre",
  4134: "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96",
};

export const AUTHORITY_REGISTRY_ADDRESS: Record<NetworkId, string> = {
  4314: "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8",
  4134: "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c",
};

export const V095_CONTRACT_CODE_HASHES = {
  DaoUpgradeProxy: {
    bytes: 7_228,
    sha3_256: "f851f592883b82a22bc237fed39abac67ae7a15ba48bac93fb49fc0ec565b2f3",
  },
  FortitudeGrantsDAO: {
    bytes: 129_398,
    sha3_256: "9d8d394e5be7689b06d2b5e1c95f0be132b4db63555f38043a998269e1f65006",
  },
  FortitudeLiquidityPool: {
    bytes: 35_400,
    sha3_256: "eb988468b3f761c4b1d80679e823c2cf080fc22c641125b26f435aa354981f5e",
  },
  GrexieVestingPool: {
    bytes: 26_381,
    sha3_256: "0b9b7b1b6361832ff0497d22af0299a35163c0c177f8b6fbf8151f67b95999ba",
  },
  TreasuryVesting: {
    bytes: 9_532,
    sha3_256: "5c9dc91d7d203b3e6e0ce76c962610d0ee1850c7821dff6a96dedf562d4358bb",
  },
  FortitudeBugBountyProxy: {
    bytes: 7_165,
    sha3_256: "01cfa40c12ec35e64f41ec06f5166e70335bf129682194cab989d60c3a8a32ae",
  },
  FortitudeBugBountyPayout: {
    bytes: 71_971,
    sha3_256: "c8e0660bc4ede90f850ff7746280727c967d8a4b1a6ec4a3f4fe3df50a3ed20f",
  },
  GrexieAuthorityRegistryProxy: {
    bytes: 7_165,
    sha3_256: "ad3dbbccbde3047af0e862e7e1fe9e9803e0b2695572c13d34e1a3d1079515bc",
  },
  GrexieAuthorityRegistry: {
    bytes: 43_750,
    sha3_256: "8f87dcfb5bb3458775bf46404f094bfe8a15ba3e6f71f3e4d4961e588edaffe7",
  },
} as const;

export const NETWORKS: Record<NetworkId, NetworkSpec> = {
  4314: {
    chainId: 4314,
    name: "Maranaia Testnet",
    badge: "Maranaia, Chain 4314",
    rpcBase: "/rpc",
    directRpcUrl: "https://rpc.testnet-maranaia.fortitude.grexie.com",
    wsUrl: "wss://rpc.testnet-maranaia.fortitude.grexie.com/ws",
    explorerUrl: "https://fortscan.grexie.com/testnet-maranaia",
    defaultGenesisHash: "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7",
    defaultDaoContract: MARANAIA_DAO_CONTRACT,
    vestingGenesisMs: 1_798_794_000_000,
    isTestnet: true,
    live: true,
  },
  4134: {
    chainId: 4134,
    name: "Fortitude Mainnet",
    badge: "Mainnet, Chain 4134",
    rpcBase: "/rpc?chain=4134",
    directRpcUrl: "https://rpc.mainnet.fortitude.grexie.com",
    wsUrl: "wss://rpc.mainnet.fortitude.grexie.com/ws",
    explorerUrl: "https://fortscan.grexie.com/mainnet",
    defaultGenesisHash: "",
    defaultDaoContract: MAINNET_DAO_CONTRACT,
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
  principalFort?: bigint;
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
    roleLabel: "DAO Treasury & Governance (v0.9.5)",
    address: MARANAIA_DAO_CONTRACT,
    standard: "FIP-116",
    allocationLabel: "27,900,000 FORT (4 Pools)",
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
    allocationLabel: "6,000,000 FORT (6%)",
    scheduleLabel: "20-Yr Linear, 600K Genesis, 270K/yr",
    supplyKey: "communityEmitted",
  },
  {
    id: "pool3",
    name: "Pool 3, Security Audits & Research Vesting",
    roleLabel: "Role 3, 70% DAO Audits / 30% Fortitude Bounty",
    address: "fort1z9y57ydhdjf4gh3gpk4eac0uq0a2rh7r9dmhhzjxr02r6gjwk8gqngqw78",
    standard: "FIP-101 / 120",
    allocationLabel: "4,900,000 DAO / 2,100,000 Bounty",
    scheduleLabel: "20-Yr Linear, 490K DAO (220.5K/yr) + 210K Bounty",
    supplyKey: "securityEmitted",
  },
  {
    id: "bug_bounty",
    name: "FortitudeBugBountyProxy (Fortitude Bounty)",
    roleLabel: "30% of Role 3, Confidential Disclosures",
    address: BUG_BOUNTY_PROXY_ADDRESS[4314],
    standard: "FIP-120",
    allocationLabel: "2,100,000 FORT (2.1%)",
    scheduleLabel: "20-Yr Linear, 210K Genesis (105K+105K), 94.5K/yr",
  },
  {
    id: "pool4",
    name: "Pool 4, Sponsored Transaction Pool Vesting",
    roleLabel: "Role 4, Non-Extractable",
    address: "fort194f9z8dhxhse8qywg355cxfztdcnxqqr5lu9dpdl9nudffn4t9ns7zhdg8",
    standard: "FIP-101 / 103",
    allocationLabel: "2,000,000 FORT (2%)",
    scheduleLabel: "20-Yr Linear, 200K Genesis, 90K/yr",
    supplyKey: "sponsoredEmitted",
  },
  {
    id: "grexie",
    name: "Grexie Development Treasury Vesting",
    roleLabel: "Role 0, Shielded Payout",
    address: "fort16hq2jdgx8yuxwe73ru0wsan0p3k2g6vfmv025rpp8cafdrpvddjqq2m5vx",
    standard: "FIP-101",
    allocationLabel: "8,000,000 FORT (8.0%)",
    scheduleLabel: "10-Yr Linear, 350K Block-0, 765K/yr",
    supplyKey: "grexieEmitted",
  },
  {
    id: "liquidity",
    name: "FortitudeLiquidityPool (Genesis Liquidity)",
    roleLabel: "Custody Pool, 4-Field Disclosure",
    address: LIQUIDITY_POOL_ADDRESS[4314],
    standard: "FIP-119",
    allocationLabel: "500,000 FORT (0.5%)",
    scheduleLabel: "Block-0 Custody, Commit-Pinned Disclosure",
    principalFort: 500_000n * 10n ** 18n,
  },
  {
    id: "advisory",
    name: "Grexie Advisory Pool",
    roleLabel: "Custody Pool, Revocable Unvested",
    address: ADVISORY_POOL_ADDRESS[4314],
    standard: "FIP-101",
    allocationLabel: "500,000 FORT (0.5%)",
    scheduleLabel: "4-Yr Linear, 0d Maranaia / 30d Mainnet Cliff",
    principalFort: 500_000n * 10n ** 18n,
  },
  {
    id: "investor",
    name: "Grexie Investor Pool",
    roleLabel: "Custody Pool, Irrevocable",
    address: INVESTOR_POOL_ADDRESS[4314],
    standard: "FIP-101",
    allocationLabel: "1,000,000 FORT (1.0%)",
    scheduleLabel: "180-Day Linear, 0d Maranaia / 30d Mainnet Cliff",
    principalFort: 1_000_000n * 10n ** 18n,
  },
  {
    id: "authority_registry",
    name: "GrexieAuthorityRegistry",
    roleLabel: "Operational Authority Rotation & Recovery",
    address: AUTHORITY_REGISTRY_ADDRESS[4314],
    standard: "FIP-120",
    allocationLabel: "Governance Control",
    scheduleLabel: "Timelocked Rotation & Emergency Recovery Cancel",
  },
] as const;

export const MAINNET_GENESIS_CONTRACTS: readonly GenesisPolicyContract[] = [
  {
    id: "dao",
    name: "FortitudeGrantsDAO",
    roleLabel: "DAO Treasury & Governance (v0.9.5)",
    address: MAINNET_DAO_CONTRACT,
    standard: "FIP-116",
    allocationLabel: "27,900,000 FORT (4 Pools)",
    scheduleLabel: "Reputation Voting, 7d Vote, 7d+ Timelock",
    supplyKey: "totalContractCustody",
  },
  {
    id: "pool1",
    name: "Pool 1, Ecosystem Development Vesting",
    roleLabel: "Role 1, Ring-Fenced",
    address: "fort137tlhw0lxxzszpd5m9ct4waxd5xg542k89h45elq2wjdtacdnfds2a7te6",
    standard: "FIP-101",
    allocationLabel: "15,000,000 FORT (15%)",
    scheduleLabel: "20-Yr Linear, 1.5M Genesis, 675K/yr",
    supplyKey: "ecosystemEmitted",
  },
  {
    id: "pool2",
    name: "Pool 2, Community Adoption Vesting",
    roleLabel: "Role 2, Ring-Fenced",
    address: "fort1gtm5mafsy52xtyfvcny5rvp0k89xkcrcae6qdn79vksdvktgwy8q8gzusd",
    standard: "FIP-101",
    allocationLabel: "6,000,000 FORT (6%)",
    scheduleLabel: "20-Yr Linear, 600K Genesis, 270K/yr",
    supplyKey: "communityEmitted",
  },
  {
    id: "pool3",
    name: "Pool 3, Security Audits & Research Vesting",
    roleLabel: "Role 3, 70% DAO Audits / 30% Fortitude Bounty",
    address: "fort1ld4qq80kaw3swpajwh3rm3evs0pgkqt4gpnaa62zep88sq6htalqtrqvtc",
    standard: "FIP-101 / 120",
    allocationLabel: "4,900,000 DAO / 2,100,000 Bounty",
    scheduleLabel: "20-Yr Linear, 490K DAO (220.5K/yr) + 210K Bounty",
    supplyKey: "securityEmitted",
  },
  {
    id: "bug_bounty",
    name: "FortitudeBugBountyProxy (Fortitude Bounty)",
    roleLabel: "30% of Role 3, Confidential Disclosures",
    address: BUG_BOUNTY_PROXY_ADDRESS[4134],
    standard: "FIP-120",
    allocationLabel: "2,100,000 FORT (2.1%)",
    scheduleLabel: "20-Yr Linear, 210K Genesis (105K+105K), 94.5K/yr",
  },
  {
    id: "pool4",
    name: "Pool 4, Sponsored Transaction Pool Vesting",
    roleLabel: "Role 4, Non-Extractable",
    address: "fort15yesn88vdnf46tszddvdr3f0naxp8c9dshag03ndt60j2x397jyqltuxp6",
    standard: "FIP-101 / 103",
    allocationLabel: "2,000,000 FORT (2%)",
    scheduleLabel: "20-Yr Linear, 200K Genesis, 90K/yr",
    supplyKey: "sponsoredEmitted",
  },
  {
    id: "grexie",
    name: "Grexie Development Treasury Vesting",
    roleLabel: "Role 0, Shielded Payout",
    address: "fort1ws36qfsnf78605j2g70kwqxrsy7868j9tkzm094l449f8yacvfeszalr78",
    standard: "FIP-101",
    allocationLabel: "8,000,000 FORT (8.0%)",
    scheduleLabel: "10-Yr Linear, 350K Block-0, 765K/yr",
    supplyKey: "grexieEmitted",
  },
  {
    id: "liquidity",
    name: "FortitudeLiquidityPool (Genesis Liquidity)",
    roleLabel: "Custody Pool, 4-Field Disclosure",
    address: LIQUIDITY_POOL_ADDRESS[4134],
    standard: "FIP-119",
    allocationLabel: "500,000 FORT (0.5%)",
    scheduleLabel: "Block-0 Custody, Commit-Pinned Disclosure",
    principalFort: 500_000n * 10n ** 18n,
  },
  {
    id: "advisory",
    name: "Grexie Advisory Pool",
    roleLabel: "Custody Pool, Revocable Unvested",
    address: ADVISORY_POOL_ADDRESS[4134],
    standard: "FIP-101",
    allocationLabel: "500,000 FORT (0.5%)",
    scheduleLabel: "4-Yr Linear, 30d Mainnet Cliff",
    principalFort: 500_000n * 10n ** 18n,
  },
  {
    id: "investor",
    name: "Grexie Investor Pool",
    roleLabel: "Custody Pool, Irrevocable",
    address: INVESTOR_POOL_ADDRESS[4134],
    standard: "FIP-101",
    allocationLabel: "1,000,000 FORT (1.0%)",
    scheduleLabel: "180-Day Linear, 30d Mainnet Cliff",
    principalFort: 1_000_000n * 10n ** 18n,
  },
  {
    id: "authority_registry",
    name: "GrexieAuthorityRegistry",
    roleLabel: "Operational Authority Rotation & Recovery",
    address: AUTHORITY_REGISTRY_ADDRESS[4134],
    standard: "FIP-120",
    allocationLabel: "Governance Control",
    scheduleLabel: "Timelocked Rotation & Emergency Recovery Cancel",
  },
] as const;

export const GENESIS_CONTRACTS_BY_CHAIN: Record<NetworkId, readonly GenesisPolicyContract[]> = {
  4314: MARANAIA_GENESIS_CONTRACTS,
  4134: MAINNET_GENESIS_CONTRACTS,
};

export type PoolId = 1 | 2 | 3 | 4;
export type ProposalPoolId = 0 | PoolId;

export interface PoolMeta {
  id: PoolId;
  key: string;
  name: string;
  shortName: string;
  capFort: number;
  maxProposalFort: number;
  sharePct: number;
  genesisUnlockFort: number;
  annualVestingFort: number;
  monthlyVestingFort: number;
  vestingYears: number;
  description: string;
  accent: string;
  vestingAddress4314: string;
  vestingAddress4134: string;
  nonExtractable?: boolean;
}

export const GREXIE_VESTING_ADDRESS: Record<NetworkId, string> = {
  4314: "fort16hq2jdgx8yuxwe73ru0wsan0p3k2g6vfmv025rpp8cafdrpvddjqq2m5vx",
  4134: "fort1ws36qfsnf78605j2g70kwqxrsy7868j9tkzm094l449f8yacvfeszalr78",
};

export const DAO_POOLS: readonly PoolMeta[] = [
  {
    id: 1,
    key: "ecosystem_grants",
    name: "Ecosystem Development",
    shortName: "Ecosystem",
    capFort: 15_000_000,
    maxProposalFort: 150_000,
    sharePct: 15,
    genesisUnlockFort: 1_500_000,
    annualVestingFort: 675_000,
    monthlyVestingFort: 56_250,
    vestingYears: 20,
    description:
      "Core tooling, SDKs, Forlica/ZK libraries, wallets, indexers, and open-source infrastructure.",
    accent: "#4E2A9E",
    vestingAddress4314: "fort139vp02lu2tqs500pp4z4u370rkf009u8ep07nnez785r0hjzpzwqjuggce",
    vestingAddress4134: "fort137tlhw0lxxzszpd5m9ct4waxd5xg542k89h45elq2wjdtacdnfds2a7te6",
  },
  {
    id: 2,
    key: "community_adoption",
    name: "Community Adoption",
    shortName: "Community",
    capFort: 6_000_000,
    maxProposalFort: 75_000,
    sharePct: 6,
    genesisUnlockFort: 600_000,
    annualVestingFort: 270_000,
    monthlyVestingFort: 22_500,
    vestingYears: 20,
    description:
      "Developer education, documentation, regional communities, and ecosystem growth grants.",
    accent: "#7C3AED",
    vestingAddress4314: "fort1f6k6u80mzafr5fkpyvx4faav0vq6nvmhkuq93cygswhw4wg9wt5sm7l6cl",
    vestingAddress4134: "fort1gtm5mafsy52xtyfvcny5rvp0k89xkcrcae6qdn79vksdvktgwy8q8gzusd",
  },
  {
    id: 3,
    key: "security_research",
    name: "Security Audits & Research",
    shortName: "Security Audits",
    capFort: 4_900_000,
    maxProposalFort: 105_000,
    sharePct: 4.9,
    genesisUnlockFort: 490_000,
    annualVestingFort: 220_500,
    monthlyVestingFort: 18_375,
    vestingYears: 20,
    description:
      "Independent PQ/STARK/consensus audits, formal verification, and storage-proof research (70% of Role 3; vulnerability disclosures use bounty.fortitude.grexie.com).",
    accent: "#D97706",
    vestingAddress4314: "fort1z9y57ydhdjf4gh3gpk4eac0uq0a2rh7r9dmhhzjxr02r6gjwk8gqngqw78",
    vestingAddress4134: "fort1ld4qq80kaw3swpajwh3rm3evs0pgkqt4gpnaa62zep88sq6htalqtrqvtc",
  },
  {
    id: 4,
    key: "sponsored_transactions",
    name: "Sponsored Transaction Pool",
    shortName: "Sponsored Tx",
    capFort: 2_000_000,
    maxProposalFort: 40_000,
    sharePct: 2,
    genesisUnlockFort: 200_000,
    annualVestingFort: 90_000,
    monthlyVestingFort: 7_500,
    vestingYears: 20,
    description:
      "DAO-Approved Smart Contract Sponsorship Registry (FIP-103) allocated strictly from already-vested funds; non-extractable fee subsidy.",
    accent: "#198754",
    vestingAddress4314: "fort194f9z8dhxhse8qywg355cxfztdcnxqqr5lu9dpdl9nudffn4t9ns7zhdg8",
    vestingAddress4134: "fort15yesn88vdnf46tszddvdr3f0naxp8c9dshag03ndt60j2x397jyqltuxp6",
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

export type BootstrapActionKind = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11;
export type BootstrapActionState = 1 | 2 | 3 | 4;

export const BOOTSTRAP_ACTION_KINDS: Record<BootstrapActionKind, string> = {
  1: "Award Grant",
  2: "Revoke Grant",
  3: "Set Reputation",
  4: "Set Pool Quarterly Cap",
  5: "Set Governance Params",
  6: "Add Bootstrap Moderator",
  7: "Unblacklist Account",
  8: "Transfer Grant Authority",
  9: "Bridge Pool 4 to L1",
  10: "Record Pool 4 Usage",
  11: "Set FRC-135 Alias Registry",
};

export const BOOTSTRAP_ACTION_STATES: Record<
  BootstrapActionState,
  { label: string; tone: "amber" | "emerald" | "slate" | "red" }
> = {
  1: { label: "Pending Timelock", tone: "amber" },
  2: { label: "Executed", tone: "emerald" },
  3: { label: "Cancelled / Expired", tone: "slate" },
  4: { label: "Publicly Vetoed (>1/3)", tone: "red" },
};

export interface BootstrapActionRecord {
  id: number;
  kind: BootstrapActionKind;
  state: BootstrapActionState;
  targetId: number;
  targetTag: string;
  amount: bigint;
  scheduledAt: number;
  executeAfter: number;
  expiresAt: number;
  vetoWeight: bigint;
  snapshotPower: bigint;
  alive: boolean;
  targetName: string;
  reason: string;
  rationaleUrl: string;
  rationaleHash: string;
}

export interface ProposalTallyInfo {
  snapDone: boolean;
  tallyDone: boolean;
  allEffPower: bigint;
  nonGrexieEffPower: bigint;
  allCap: bigint;
  yesWeight: bigint;
  noWeight: bigint;
  abstainWeight: bigint;
  voteCount: number;
}

export interface GrantStatusInfo {
  isExpired: boolean;
  renewedVetoEndsAt: number;
  grantClosed: boolean;
  frozenClaimable: bigint;
  clawbackDeadline: number;
  activeDisputeId: number;
  pendingRevokeBootId: number;
  revokeFrozen: boolean;
}

export interface MilestoneBondState {
  grantId: number;
  milestoneIdx: number;
  status: 0 | 1 | 2; // 0 = none/escrowed, 1 = refundable, 2 = slashed
  totalBond: bigint;
  challengerBond: bigint;
  claimed: boolean;
}

export interface CustodyAccounting {
  totalCustody: bigint;
  poolsAvailableSum: bigint;
  grantEscrow: bigint;
  bondEscrow: bigint;
}

export interface DaoProxyStatus {
  implementation: string;
  implementationHex: string;
  pendingImplementation: string;
  pendingImplementationHex: string;
  isFrozen: boolean;
}

export interface PoolAccounting {
  poolId: PoolId;
  /** Effective available vested balance (`inContractAvailable + unclaimedVesting`), auto-claimed transparently on proposal processing. */
  available: bigint;
  /** Portion already transferred into FortitudeGrantsDAO FIP-115 custody. */
  inContractAvailable: bigint;
  /** Portion already linearly vested in the pool's FIP-101 vesting contract awaiting transparent auto-claim. */
  unclaimedVesting: bigint;
  /** Cumulative vested total for this pool (`available + allocated + claimed`). */
  totalVested: bigint;
  /** Cumulative already-released amount recorded on the pool's FIP-101 vesting contract at last REST sync. */
  vestingReleased?: bigint;
  allocated: bigint;
  claimed: bigint;
  quarterlyCap: bigint;
  quarterSpent: bigint;
}

export interface ParticipantRecord {
  callerTag: string; // ft1... 65-char Base36 tag40 (40B contract+chain-bound)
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

export interface ProposalContractSplit {
  targetContract: string;
  shareBps: number; // 1..=10000
  calldataHex: string; // "0x..." (empty "0x" if none)
}

export type GovernanceProposalKindHint =
  | "upgrade"
  | "freeze"
  | "milestone_dispute"
  | "bounty_top_up"
  | "governance";

export interface GrantProposal {
  id: number;
  poolId: ProposalPoolId;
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
  // v0.9.5 G2 / G3 / G4 / P0-3 / FIP-120 fields
  contractSplit?: ProposalContractSplit;
  tally?: ProposalTallyInfo;
  grantStatus?: GrantStatusInfo;
  isExpired?: boolean;
  requiredChallengeBond?: bigint;
  pendingUpgradeCodeHash?: string;
  govKindHint?: GovernanceProposalKindHint;
  govTargetAddress?: string;
  disputeParentGrantId?: number;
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
  sponsor_pubkey_hex?: string;
  sponsor_pop_sig_hex?: string;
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
  bootstrapRetired?: boolean;
  bootstrapSunsetMs?: number;
  bootstrapActionCount?: number;
  bootstrapActions?: BootstrapActionRecord[];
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
  vestingGenesisMs?: number;
  grexieUnclaimedVesting?: bigint;
  grexieVestingReleased?: bigint;
  bugBountyProxy?: string;
  authorityRegistry?: string;
  bugBountyUnclaimedVesting?: bigint;
  bugBountyVestingReleased?: bigint;
  bugBountyTotalVested?: bigint;
  supplySnapshot?: SupplySnapshotData;
  custodyAccounting?: CustodyAccounting;
  bondEscrow?: bigint;
  aliasRegistry?: string;
  proxyStatus?: DaoProxyStatus;
}
