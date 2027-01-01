import { describe, expect, it } from "vitest";
import { sha3_256 } from "@noble/hashes/sha3";
import {
  encodeAcceptGrantAuthorityCalldata,
  encodeAdvanceBootstrapSnapshotCalldata,
  encodeAdvanceMilestoneSnapshotCalldata,
  encodeAdvanceProposalSnapshotCalldata,
  encodeAdvanceProposalTallyCalldata,
  encodeAuthorityAwardGrantCalldata,
  encodeAuthorityVetoBootstrapActionCalldata,
  encodeAuthorityVetoProposalCalldata,
  encodeBridgePool4ToL1Calldata,
  encodeCancelBootstrapActionCalldata,
  encodeClaimChallengeBondRefundCalldata,
  encodeClaimGrantVestedCalldata,
  encodeExecuteBootstrapActionCalldata,
  encodeExpireBootstrapActionCalldata,
  encodeExpireProposalCalldata,
  encodeFinalizeMilestoneCalldata,
  encodeLinkAliasCalldata,
  encodeProposeBountyTopUpCalldata,
  encodeProposeGovActionCalldata,
  encodePublicVetoBootstrapActionCalldata,
  encodeReclaimExpiredGrantCalldata,
  encodeRegisterParticipantCalldata,
  encodeRevokeGrantCalldata,
  encodeScheduleSetModeratorCalldata,
  encodeScheduleTransferGrantAuthorityCalldata,
  encodeScheduleUnblacklistCalldata,
  encodeSetGovernanceParamsCalldata,
  encodeSetModeratorCalldata,
  encodeSetPoolQuarterlyCapCalldata,
  encodeSetProposalBlacklistCalldata,
  encodeSetReputationCalldata,
  encodeSlashValidatorStandingCalldata,
  encodeSubmitProposalWithSplitCalldata,
  encodeSyncDecayedReputationCalldata,
  encodeTransferGrantAuthorityCalldata,
  encodeUpdateReceivingAddressCalldata,
  isGrantAuthorityCaller,
} from "../api/daoClient";
import { parseSafeHttpUrl, tokenizeTextWithLinks } from "../components/ExternalLinkGuard";
import {
  type BootstrapDisclosureInput,
  KEM_ALG_ML_KEM_1024,
  ML_DSA_65_PUBKEY_LEN,
  ML_DSA_65_SIG_LEN,
  ONE_FORT,
  SEALED_ENVELOPE_BYTES,
  VIEWING_EK_LEN,
  ZERO_TAG40_STR,
  bytesToHex,
  computeClaimableAt,
  computeL1SponsorTelemetry,
  computeSplitPayout,
  computeVestedAt,
  concatBytes,
  decodeTag40Base36,
  decodeTag40Base36Unchecked,
  deriveFip103SponsorId,
  deriveTag40,
  encodeTag40Base36,
  fip4SelectorHex,
  formatFort,
  formatFortMetric,
  formatFortRemaining,
  formatTag40,
  hexToBytes,
  isSponsorAllowlistedCalldata,
  isValidGithubBlobUrl,
  parseAndValidateForts3,
  parseFortToWei,
  sha3Hex,
  splitPool3Release,
  toBase64Url,
  validateBootstrapDisclosure,
  validateGithubBlobUrl,
  verifyTag40,
  verifyTag40NonZero,
} from "./fip4";

const SAMPLE_DISCLOSURE: BootstrapDisclosureInput = {
  targetName: "Grant #1 Ecosystem SDK",
  reason: "Initial testnet grant ratification under G1 7-day timelock.",
  rationaleUrl:
    "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/docs/disclosures/grant-1.md",
  rationaleHash: sha3Hex("grant-1 rationale markdown body"),
};

describe("FIP-4 FortitudeGrantsDAO v0.9.5 selectors, disclosures & forts3 validation", () => {
  it("matches exact forc v0.9.5 selectors against FortitudeGrantsDAO.abi.json", () => {
    expect(fip4SelectorHex("init(u64,u64,u64,u16,u16)")).toBe("0x00000000");
    expect(
      isSponsorAllowlistedCalldata(fip4SelectorHex("initWithGenesis(u64,bytes32,u64,u64,u16,u16)"))
    ).toBe(false);
    expect(fip4SelectorHex("fundPool(u8)")).toBe("0x8d08d739");
    expect(
      fip4SelectorHex("registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)")
    ).toBe("0xca046b13");
    expect(
      fip4SelectorHex("updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)")
    ).toBe("0xa4f0d263");
    expect(fip4SelectorHex("tagByDisplayAddr(bytes32)")).toBe("0x3e653716");
    expect(fip4SelectorHex("grantAuthority()")).toBe("0xc38292e6");
    expect(fip4SelectorHex("participantAt(u64)")).toBe("0xc1167b1f");
    expect(fip4SelectorHex("getParticipant(tag40)")).toBe("0xc2957ece");
    expect(fip4SelectorHex("getProposal(u64)")).toBe("0xc94720e8");
    expect(fip4SelectorHex("transferGrantAuthority(tag40)")).toBe("0xb8e1ea4e");
    expect(fip4SelectorHex("syncDecayedReputation(tag40)")).toBe("0x987e3d74");
    expect(fip4SelectorHex("proposeGovAction(u8,tag40,u16,u64,u16)")).toBe("0xdb64b790");
    expect(fip4SelectorHex("effectiveVotingPower(tag40)")).toBe("0xee3cc61a");
    expect(
      fip4SelectorHex(
        "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)"
      )
    ).toBe("0xa53fad65");
    expect(fip4SelectorHex("castVote(u64,u8)")).toBe("0x181cef6b");
    expect(fip4SelectorHex("queueProposal(u64)")).toBe("0xc69d8495");
    expect(fip4SelectorHex("vetoProposal(u64)")).toBe("0x43c264a0");
    expect(fip4SelectorHex("finalizeAndAward(u64)")).toBe("0x9aa2f97c");
    expect(fip4SelectorHex("approveMilestone(u64)")).toBe("0x27c22b2a");
    expect(fip4SelectorHex("claimableGrant(u64)")).toBe("0x96684dc9");
    expect(fip4SelectorHex("claimGrantVested(u64,uint128,bytes)")).toBe("0xe1903aa4");
    expect(fip4SelectorHex("getSponsoredContract(bytes32)")).toBe("0x13daa511");
    expect(fip4SelectorHex("getProposalSponsorship(u64)")).toBe("0xd26f57ef");
    expect(fip4SelectorHex("isModerator(tag40)")).toBe("0xf8583e26");
    expect(fip4SelectorHex("setModerator(tag40,bool)")).toBe("0x730e879e");
    expect(fip4SelectorHex("setProposalBlacklist(tag40,bool)")).toBe("0xd5da03cb");
    expect(fip4SelectorHex("setDisplayAddrProposalBlacklist(bytes32,bool)")).toBe("0x34bb24d4");
    expect(fip4SelectorHex("isProposalBlacklisted(tag40)")).toBe("0xbeffbfdd");
    expect(fip4SelectorHex("bootstrapSunsetMs()")).toBe("0xc6bcada1");
    expect(fip4SelectorHex("renounceGrantAuthority()")).toBe("0x0f9f6d74");
    expect(fip4SelectorHex("linkDisplayAddress(bytes32,bytes,bytes)")).toBe("0x2d6e3c38");
    expect(fip4SelectorHex("challengeMilestone(u64)")).toBe("0x6e7c72da");
    expect(fip4SelectorHex("voteRevokeGrant(u64,bool)")).toBe("0xecdea539");
    expect(fip4SelectorHex("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)")).toBe("0x261ab15d");

    // Exact v0.9.5 G1 / G2 / G3 / G4 / P0-3 / P2-2 / P2-4 selectors from FortitudeGrantsDAO.abi.json
    expect(fip4SelectorHex("bootstrapActionCount()")).toBe("0x859698a8");
    expect(fip4SelectorHex("getBootstrapAction(u64)")).toBe("0xd3e1cce3");
    expect(fip4SelectorHex("getBootstrapActionDisclosure(u64)")).toBe("0x04b5e246");
    expect(fip4SelectorHex("bootstrapRetired()")).toBe("0x52ac7242");
    expect(fip4SelectorHex("bondEscrow()")).toBe("0xef393a98");
    expect(fip4SelectorHex("getCustodyAccounting()")).toBe("0xa88bef86");
    expect(fip4SelectorHex("aliasRegistry()")).toBe("0x79cf54bf");
    expect(fip4SelectorHex("authorityAwardGrant(u64,string,string,string,bytes32)")).toBe(
      "0x5b0aae01"
    );
    expect(fip4SelectorHex("revokeGrant(u64,bool,string,string,string,bytes32)")).toBe(
      "0x94facdc1"
    );
    expect(
      fip4SelectorHex("setReputation(tag40,u16,u64,u16,string,string,string,bytes32)")
    ).toBe("0x958a2be4");
    expect(fip4SelectorHex("slashValidatorStanding(tag40,string,string,string,bytes32)")).toBe(
      "0x31f7cffc"
    );
    expect(
      fip4SelectorHex("setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)")
    ).toBe("0x8c33b65f");
    expect(
      fip4SelectorHex("setGovernanceParams(u64,u64,u16,u16,string,string,string,bytes32)")
    ).toBe("0xc0df4181");
    expect(fip4SelectorHex("scheduleSetModerator(tag40,string,string,string,bytes32)")).toBe(
      "0x2a0ad14e"
    );
    expect(
      fip4SelectorHex("scheduleUnblacklist(tag40,bytes32,string,string,string,bytes32)")
    ).toBe("0xd62e0d1e");
    expect(
      fip4SelectorHex("scheduleTransferGrantAuthority(tag40,string,string,string,bytes32)")
    ).toBe("0xdac5d53e");
    expect(fip4SelectorHex("acceptGrantAuthority(u64)")).toBe("0x267f5290");
    expect(fip4SelectorHex("advanceBootstrapSnapshot(u64,u64)")).toBe("0x80036fd4");
    expect(fip4SelectorHex("executeBootstrapAction(u64)")).toBe("0xcfbc9c57");
    expect(fip4SelectorHex("cancelBootstrapAction(u64)")).toBe("0xdf2c94d2");
    expect(fip4SelectorHex("authorityVetoBootstrapAction(u64,string)")).toBe("0xc1426118");
    expect(fip4SelectorHex("expireBootstrapAction(u64)")).toBe("0x85f66b5a");
    expect(fip4SelectorHex("publicVetoBootstrapAction(u64)")).toBe("0x413b7a30");
    expect(fip4SelectorHex("authorityVetoProposal(u64,string)")).toBe("0x569551b1");
    expect(fip4SelectorHex("linkAlias(bytes32,bytes,bytes)")).toBe("0x84100c97");
    expect(fip4SelectorHex("advanceProposalSnapshot(u64,u64)")).toBe("0x7f6e5a4b");
    expect(fip4SelectorHex("advanceProposalTally(u64,u64)")).toBe("0x86b7c49f");
    expect(fip4SelectorHex("expireProposal(u64)")).toBe("0xce363d80");
    expect(fip4SelectorHex("isProposalExpired(u64)")).toBe("0x9f5cf782");
    expect(fip4SelectorHex("requiredChallengeBond(u64)")).toBe("0xd513706c");
    expect(fip4SelectorHex("advanceMilestoneSnapshot(u64,u64)")).toBe("0x5d8e628c");
    expect(fip4SelectorHex("finalizeMilestone(u64)")).toBe("0x2c9dfd25");
    expect(fip4SelectorHex("claimChallengeBondRefund(u64,u8,bytes)")).toBe("0xb654e831");
    expect(fip4SelectorHex("grantClawbackDeadline(u64)")).toBe("0x4257076d");
    expect(fip4SelectorHex("reclaimExpiredGrant(u64)")).toBe("0xcba6c7bb");
    expect(fip4SelectorHex("getProposalTally(u64)")).toBe("0x7ec0a4ad");
    expect(fip4SelectorHex("getGrantStatus(u64)")).toBe("0x5a50bd30");
    expect(fip4SelectorHex("getMilestoneBondState(u64,u8,tag40)")).toBe("0x2adade2a");
    expect(fip4SelectorHex("pendingUpgradeCodeHash(u64)")).toBe("0xb1163324");

    // Exact FIP-120 final v0.9.5 selectors from FortitudeGrantsDAO.abi.json
    expect(fip4SelectorHex("currentGrantAuthority()")).toBe("0x42e55f5d");
    expect(fip4SelectorHex("bugBountyProxy()")).toBe("0xe0c35c3a");
    expect(fip4SelectorHex("authorityRegistry()")).toBe("0xbe1d26f0");
    expect(fip4SelectorHex("initAuthorityConfig(address,address)")).toBe("0x89d3a662");
    expect(fip4SelectorHex("recoveryCancelBootstrapAction(u64,string,bytes,bytes)")).toBe(
      "0x043e5451"
    );
    expect(fip4SelectorHex("proposeBountyTopUp(u8,uint128,u8)")).toBe("0x7496cfb5");
    expect(
      fip4SelectorHex(
        "submitProposalWithSplit(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128,address,u16,bytes)"
      )
    ).toBe("0x275a38d1");
    expect(fip4SelectorHex("getProposalContractSplit(u64)")).toBe("0x73a9254b");
  });

  it("computes exact Pool 3 70/30 split, smart-contract split delivery, bounty top-ups, and claim envelopes", () => {
    // Pool 3 70/30 consensus split conservation
    for (const v of [0n, 1n, 3n, 7n, 10n, 700_000n * ONE_FORT, 7_000_000n * ONE_FORT, 123456789012345678901n]) {
      const { bountyShare, auditsShare } = splitPool3Release(v);
      expect(bountyShare + auditsShare).toBe(v);
    }
    expect(splitPool3Release(700_000n * ONE_FORT)).toEqual({
      bountyShare: 210_000n * ONE_FORT,
      auditsShare: 490_000n * ONE_FORT,
    });
    expect(splitPool3Release(7_000_000n * ONE_FORT)).toEqual({
      bountyShare: 2_100_000n * ONE_FORT,
      auditsShare: 4_900_000n * ONE_FORT,
    });

    // Smart-contract payout split math
    for (const bps of [0, 1, 2500, 3333, 5000, 9999, 10000]) {
      const { walletPart, contractPart } = computeSplitPayout(1001n * ONE_FORT + 7n, bps);
      expect(walletPart + contractPart).toBe(1001n * ONE_FORT + 7n);
    }
    expect(computeSplitPayout(100n * ONE_FORT, 2500)).toEqual({
      walletPart: 75n * ONE_FORT,
      contractPart: 25n * ONE_FORT,
    });
    expect(computeSplitPayout(100n * ONE_FORT, 10000)).toEqual({
      walletPart: 0n,
      contractPart: 100n * ONE_FORT,
    });

    const dao4314 = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
    const splitTarget = "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh";

    // submitProposalWithSplit encoding & validation
    const splitCall = encodeSubmitProposalWithSplitCalldata({
      poolId: 1,
      title: "Split Grant",
      specUri: "https://example.com/spec",
      requestedAmountWei: 1_000n * ONE_FORT,
      upfrontBps: 1000,
      cliffDurationMs: 0n,
      vestingDurationMs: 86_400_000n * 30n,
      milestoneCount: 1,
      contractRecipient: splitTarget,
      contractShareBps: 4000,
      contractCalldataHex: "0xdeadbeef",
      daoContract: dao4314,
    });
    expect(splitCall.slice(0, 10)).toBe("0x275a38d1");
    expect(isSponsorAllowlistedCalldata(splitCall)).toBe(true);

    expect(() =>
      encodeSubmitProposalWithSplitCalldata({
        poolId: 4,
        title: "Bad Pool 4 Split",
        specUri: "https://example.com/spec",
        requestedAmountWei: 100n * ONE_FORT,
        upfrontBps: 0,
        cliffDurationMs: 0n,
        vestingDurationMs: 86_400_000n * 30n,
        milestoneCount: 1,
        contractRecipient: splitTarget,
        contractShareBps: 5000,
      })
    ).toThrow(/Pool 4/);
    expect(() =>
      encodeSubmitProposalWithSplitCalldata({
        poolId: 1,
        title: "Self Split",
        specUri: "https://example.com/spec",
        requestedAmountWei: 100n * ONE_FORT,
        upfrontBps: 0,
        cliffDurationMs: 0n,
        vestingDurationMs: 86_400_000n * 30n,
        milestoneCount: 1,
        contractRecipient: dao4314,
        contractShareBps: 5000,
        daoContract: dao4314,
      })
    ).toThrow(/FortitudeGrantsDAO/);
    expect(() =>
      encodeSubmitProposalWithSplitCalldata({
        poolId: 1,
        title: "Zero Selector Calldata",
        specUri: "https://example.com/spec",
        requestedAmountWei: 100n * ONE_FORT,
        upfrontBps: 0,
        cliffDurationMs: 0n,
        vestingDurationMs: 86_400_000n * 30n,
        milestoneCount: 1,
        contractRecipient: splitTarget,
        contractShareBps: 5000,
        contractCalldataHex: "0x000000001122",
      })
    ).toThrow(/0x00000000/);

    // proposeBountyTopUp encoding & cap checks
    const topUpCall = encodeProposeBountyTopUpCalldata({
      poolId: 3,
      amountWei: 50_000n * ONE_FORT,
      bucket: 1,
    });
    expect(topUpCall.slice(0, 10)).toBe("0x7496cfb5");
    expect(hexToBytes(topUpCall).length).toBe(4 + 1 + 16 + 1);
    expect(isSponsorAllowlistedCalldata(topUpCall)).toBe(true);
    expect(() =>
      encodeProposeBountyTopUpCalldata({ poolId: 3, amountWei: 441_001n * ONE_FORT, bucket: 0 })
    ).toThrow(/annual cap/);

    // claimGrantVested split envelope handling (0%, 50%, 100%)
    const claim0 = encodeClaimGrantVestedCalldata(7, 100n * ONE_FORT, 0);
    expect(claim0.walletPart).toBe(100n * ONE_FORT);
    expect(claim0.contractPart).toBe(0n);
    expect(claim0.payoutSlots?.[0].amount_base_units).toBe((100n * ONE_FORT).toString());
    expect(hexToBytes(claim0.dataHex).length).toBe(30 + SEALED_ENVELOPE_BYTES);

    const claim50 = encodeClaimGrantVestedCalldata(7, 100n * ONE_FORT, 5000);
    expect(claim50.walletPart).toBe(50n * ONE_FORT);
    expect(claim50.contractPart).toBe(50n * ONE_FORT);
    expect(claim50.payoutSlots?.[0].amount_base_units).toBe((50n * ONE_FORT).toString());
    expect(hexToBytes(claim50.dataHex).length).toBe(30 + SEALED_ENVELOPE_BYTES);

    const claim100 = encodeClaimGrantVestedCalldata(7, 100n * ONE_FORT, 10000);
    expect(claim100.walletPart).toBe(0n);
    expect(claim100.contractPart).toBe(100n * ONE_FORT);
    expect(claim100.payoutSlots).toBeUndefined();
    expect(hexToBytes(claim100.dataHex).length).toBe(30); // empty 0x0000 sealedEnvelope!
  });

  it("validates commit-pinned GitHub blob URLs & 4-field disclosures matching FortitudeGrantsDAO.for", () => {
    expect(isValidGithubBlobUrl(SAMPLE_DISCLOSURE.rationaleUrl)).toBe(true);
    expect(validateBootstrapDisclosure(SAMPLE_DISCLOSURE).ok).toBe(true);

    // Must reject non-commit branch URLs, uppercase SHAs, queries, fragments, '..' segments, trailing slashes
    expect(
      validateGithubBlobUrl("https://github.com/grexie/fortitude/blob/main/docs/rationale.md").ok
    ).toBe(false);
    expect(
      validateGithubBlobUrl(
        "https://github.com/grexie/fortitude/blob/0123456789ABCDEF0123456789abcdef01234567/docs/a.md"
      ).ok
    ).toBe(false);
    expect(
      validateGithubBlobUrl(`${SAMPLE_DISCLOSURE.rationaleUrl}?raw=1`).ok
    ).toBe(false);
    expect(
      validateGithubBlobUrl(`${SAMPLE_DISCLOSURE.rationaleUrl}#L1`).ok
    ).toBe(false);
    expect(
      validateGithubBlobUrl(
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/docs/../secret.md"
      ).ok
    ).toBe(false);
    expect(
      validateGithubBlobUrl(`${SAMPLE_DISCLOSURE.rationaleUrl}/`).ok
    ).toBe(false);
    expect(
      validateBootstrapDisclosure({
        ...SAMPLE_DISCLOSURE,
        rationaleHash: `0x${"00".repeat(32)}`,
      }).ok
    ).toBe(false);
  });

  it("matches v0.9.5 tag40 (ft1... Base36) vectors and encodes 4-field disclosure & lifecycle calldata", () => {
    const dao4314 = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
    const daoAuthTag40 = "ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l";
    const advisory4314 = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
    const advisoryRaw = "789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b";
    const advisoryTag40 = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";
    const investor4314 = "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu";
    const investorRaw = "6d252a3eae68c666ef4e0d242d326b4720c9da6554ca5f5caa881863d151513a";
    const investorTag40 = "ft1al93qwhnh1bds8r2crxpxftq9h9lr4twirbslp6rp8t1z05wi4y338yk7ij8hc";

    expect(formatTag40(advisoryRaw, 4314, advisory4314)).toBe(advisoryTag40);
    expect(formatTag40(investorRaw, 4314, investor4314)).toBe(investorTag40);

    const authBytes = decodeTag40Base36(daoAuthTag40, 4314, dao4314);
    expect(authBytes.length).toBe(40);
    expect(encodeTag40Base36(authBytes)).toBe(daoAuthTag40);
    expect(verifyTag40NonZero(authBytes, 4314, dao4314)).toBe(true);
    expect(verifyTag40(authBytes, 4314, advisory4314)).toBe(false);
    expect(verifyTag40(authBytes, 4134, dao4314)).toBe(false);

    expect(encodeTag40Base36(decodeTag40Base36(daoAuthTag40.toUpperCase(), 4314, dao4314))).toBe(
      daoAuthTag40
    );

    expect(() => decodeTag40Base36(advisoryTag40, 4314, investor4314)).toThrow(/checksum mismatch/i);
    expect(() => decodeTag40Base36(advisoryTag40, 4134, advisory4314)).toThrow(/checksum mismatch/i);
    const flipped = `${daoAuthTag40.slice(0, 20)}${daoAuthTag40[20] === "a" ? "b" : "a"}${daoAuthTag40.slice(21)}`;
    expect(() => decodeTag40Base36(flipped, 4314, dao4314)).toThrow(/checksum mismatch/i);

    const z = deriveTag40(new Uint8Array(32), 4314, dao4314);
    expect(encodeTag40Base36(z)).toBe(ZERO_TAG40_STR);
    expect(verifyTag40(z, 4314, dao4314)).toBe(true);
    expect(verifyTag40NonZero(z, 4314, dao4314)).toBe(false);
    const badZero = new Uint8Array(40);
    badZero[39] = 1;
    expect(verifyTag40(badZero, 4314, dao4314)).toBe(false);
    expect(() => decodeTag40Base36Unchecked(`ft1${"z".repeat(62)}`)).toThrow(/overflows 40 bytes/i);

    // v0.9.5 4-field disclosure scheduled calldata encoders
    expect(encodeAuthorityAwardGrantCalldata(1, SAMPLE_DISCLOSURE).slice(0, 10)).toBe("0x5b0aae01");
    expect(encodeRevokeGrantCalldata(1, true, SAMPLE_DISCLOSURE).slice(0, 10)).toBe("0x94facdc1");
    expect(
      encodeSetReputationCalldata({
        accountTagHex: daoAuthTag40,
        validatorBps: 10000,
        storageUnits: 2,
        reviewerBps: 5000,
        disclosure: SAMPLE_DISCLOSURE,
        chainId: 4314,
        daoContract: dao4314,
      }).slice(0, 10)
    ).toBe("0x958a2be4");
    expect(
      encodeSlashValidatorStandingCalldata(daoAuthTag40, SAMPLE_DISCLOSURE, 4314, dao4314).slice(
        0,
        10
      )
    ).toBe("0x31f7cffc");
    expect(
      encodeSetPoolQuarterlyCapCalldata(1, 350_000n * ONE_FORT, SAMPLE_DISCLOSURE).slice(0, 10)
    ).toBe("0x8c33b65f");
    expect(
      encodeSetGovernanceParamsCalldata({
        votingPeriodMs: 604_800_000,
        timelockMs: 259_200_000,
        quorumBps: 1500,
        approvalBps: 5500,
        disclosure: SAMPLE_DISCLOSURE,
      }).slice(0, 10)
    ).toBe("0xc0df4181");
    expect(
      encodeScheduleSetModeratorCalldata(daoAuthTag40, SAMPLE_DISCLOSURE, 4314, dao4314).slice(
        0,
        10
      )
    ).toBe("0x2a0ad14e");
    expect(
      encodeScheduleUnblacklistCalldata({
        accountTag40: daoAuthTag40,
        disclosure: SAMPLE_DISCLOSURE,
        chainId: 4314,
        daoContract: dao4314,
      }).slice(0, 10)
    ).toBe("0xd62e0d1e");
    expect(
      encodeScheduleTransferGrantAuthorityCalldata(
        daoAuthTag40,
        SAMPLE_DISCLOSURE,
        4314,
        dao4314
      ).slice(0, 10)
    ).toBe("0xdac5d53e");

    // v0.9.5 public/participant/DAO lifecycle encoders
    expect(encodeAcceptGrantAuthorityCalldata(1).slice(0, 10)).toBe("0x267f5290");
    expect(encodeAdvanceBootstrapSnapshotCalldata(1, 128).slice(0, 10)).toBe("0x80036fd4");
    expect(encodeExecuteBootstrapActionCalldata(1).slice(0, 10)).toBe("0xcfbc9c57");
    expect(encodeCancelBootstrapActionCalldata(1).slice(0, 10)).toBe("0xdf2c94d2");
    expect(encodeAuthorityVetoBootstrapActionCalldata(1, "Cancelled").slice(0, 10)).toBe(
      "0xc1426118"
    );
    expect(encodeExpireBootstrapActionCalldata(1).slice(0, 10)).toBe("0x85f66b5a");
    expect(encodePublicVetoBootstrapActionCalldata(1).slice(0, 10)).toBe("0x413b7a30");
    expect(encodeAuthorityVetoProposalCalldata(2, "Security issue").slice(0, 10)).toBe("0x569551b1");
    expect(encodeLinkAliasCalldata({ shortAddr: `0x${"11".repeat(32)}` }).slice(0, 10)).toBe(
      "0x84100c97"
    );
    expect(encodeAdvanceProposalSnapshotCalldata(1, 128).slice(0, 10)).toBe("0x7f6e5a4b");
    expect(encodeAdvanceProposalTallyCalldata(1, 128).slice(0, 10)).toBe("0x86b7c49f");
    expect(encodeExpireProposalCalldata(1).slice(0, 10)).toBe("0xce363d80");
    expect(encodeAdvanceMilestoneSnapshotCalldata(1, 128).slice(0, 10)).toBe("0x5d8e628c");
    expect(encodeFinalizeMilestoneCalldata(1).slice(0, 10)).toBe("0x2c9dfd25");
    expect(encodeReclaimExpiredGrantCalldata(1).slice(0, 10)).toBe("0xcba6c7bb");

    const bondRefund = encodeClaimChallengeBondRefundCalldata(3, 1, 25n * ONE_FORT);
    expect(bondRefund.dataHex.slice(0, 10)).toBe("0xb654e831");
    expect(bondRefund.payoutSlots[0].byte_offset).toBe(15);
    expect(hexToBytes(bondRefund.dataHex).length).toBe(15 + SEALED_ENVELOPE_BYTES);

    expect(encodeSyncDecayedReputationCalldata(daoAuthTag40, 4314, dao4314).slice(0, 10)).toBe(
      "0x987e3d74"
    );
    expect(encodeTransferGrantAuthorityCalldata(daoAuthTag40, 4314, dao4314).slice(0, 10)).toBe(
      "0xb8e1ea4e"
    );
    expect(encodeSetModeratorCalldata(daoAuthTag40, false, 4314, dao4314).slice(0, 10)).toBe(
      "0x730e879e"
    );
    expect(encodeSetProposalBlacklistCalldata(daoAuthTag40, true, 4314, dao4314).slice(0, 10)).toBe(
      "0xd5da03cb"
    );
    const govUpgrade = encodeProposeGovActionCalldata({
      kind: 5,
      targetTag40OrAddr: "fort1rfxt8h372nyfnrt8r80hx9r2t24qhvtjxmst2f5zzm8l0muzx8wq860xnh",
      validatorBps: 0,
      storageUnits: 0,
      reviewerBps: 0,
      chainId: 4314,
      daoContract: dao4314,
    });
    expect(govUpgrade.slice(0, 10)).toBe("0xdb64b790");
    expect(hexToBytes(govUpgrade).length).toBe(4 + 1 + 40 + 2 + 8 + 2);
    expect(() => encodeSyncDecayedReputationCalldata(advisoryTag40, 4314, dao4314)).toThrow(
      /checksum mismatch/i
    );
  });

  it("[DAO-006] only allowlists v0.9.5 public/participant/DAO selectors and blocks dropped immediate selectors", () => {
    const mustAllow = [
      "registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)",
      "linkDisplayAddress(bytes32,bytes,bytes)",
      "linkAlias(bytes32,bytes,bytes)",
      "updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)",
      "syncDecayedReputation(tag40)",
      "refreshMyActivity()",
      "proposeGovAction(u8,tag40,u16,u64,u16)",
      "proposeBountyTopUp(u8,uint128,u8)",
      "govUpdateReputation(u64)",
      "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
      "submitProposalWithSplit(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128,address,u16,bytes)",
      "castVote(u64,u8)",
      "advanceProposalSnapshot(u64,u64)",
      "advanceProposalTally(u64,u64)",
      "queueProposal(u64)",
      "vetoProposal(u64)",
      "finalizeAndAward(u64)",
      "expireProposal(u64)",
      "approveMilestone(u64)",
      "advanceMilestoneSnapshot(u64,u64)",
      "challengeMilestone(u64)",
      "finalizeMilestone(u64)",
      "claimChallengeBondRefund(u64,u8,bytes)",
      "claimGrantVested(u64,uint128,bytes)",
      "reclaimExpiredGrant(u64)",
      "voteRevokeGrant(u64,bool)",
      "bridgePool4ToL1(bytes32,bytes32,bytes,bytes)",
      "reclaimExpiredSponsorship(bytes32)",
      "recoveryCancelBootstrapAction(u64,string,bytes,bytes)",
      "advanceBootstrapSnapshot(u64,u64)",
      "executeBootstrapAction(u64)",
      "cancelBootstrapAction(u64)",
      "authorityVetoBootstrapAction(u64,string)",
      "expireBootstrapAction(u64)",
      "publicVetoBootstrapAction(u64)",
      "authorityVetoProposal(u64,string)",
    ];
    for (const sig of mustAllow) {
      expect(isSponsorAllowlistedCalldata(fip4SelectorHex(sig)), sig).toBe(true);
    }

    const mustBlock = [
      // All 8 dropped unbounded immediate selectors
      "authorityAwardGrant(u64)",
      "revokeGrant(u64,bool)",
      "setReputation(tag40,u16,u64,u16)",
      "slashValidatorStanding(tag40)",
      "setPoolQuarterlyCap(u8,uint128)",
      "setGovernanceParams(u64,u64,u16,u16)",
      "executeGovernanceParams()",
      "recordSponsoredUsage(bytes32,uint128)",
      // Privileged v0.9.5 4-field bootstrap scheduling & admin/init calls + retired pure stubs
      "initAuthorityConfig(address,address)",
      "acceptGrantAuthority(u64)",
      "authorityAwardGrant(u64,string,string,string,bytes32)",
      "revokeGrant(u64,bool,string,string,string,bytes32)",
      "setReputation(tag40,u16,u64,u16,string,string,string,bytes32)",
      "fundPool(u8)",
      "setModerator(tag40,bool)",
      // Legacy v0.8.10 / tag32 selectors
      "registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)",
      "updateReceivingAddress(bytes32,bytes,bytes4)",
      "bridgePool4ToL1(bytes32,bytes32)",
      "syncDecayedReputation(tag32)",
    ];
    for (const sig of mustBlock) {
      expect(isSponsorAllowlistedCalldata(fip4SelectorHex(sig)), sig).toBe(false);
    }
    expect(isSponsorAllowlistedCalldata("0x00000000")).toBe(false);
    expect(isSponsorAllowlistedCalldata("0x1234")).toBe(false);
  });

  it("computes live L1 paymaster usage telemetry without mutating DAO settled accounting", () => {
    const daoAddr = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
    const cap = 10_000n * ONE_FORT;
    const spent = 1_153_131_000_000n;
    const rem = cap - spent;
    const t = computeL1SponsorTelemetry(
      cap,
      {
        active: true,
        chain_id: 4314,
        dao_contract: daoAddr,
        remaining_budget: rem.toString(),
        epoch_spent: spent.toString(),
      },
      daoAddr,
      4314
    );
    expect(t).not.toBeNull();
    expect(t!.l1Spent).toBe(spent);
    expect(t!.l1Remaining).toBe(rem);
    expect(formatFortMetric(t!.l1Spent)).toBe("1.2 μFORT");
    expect(formatFortRemaining(t!.l1Remaining, cap)).toBe("9,999.99999884 FORT");
    expect(
      computeL1SponsorTelemetry(
        cap,
        { active: true, chain_id: 4134, dao_contract: daoAddr, remaining_budget: rem.toString() },
        daoAddr,
        4314
      )
    ).toBeNull();
  });

  it("[DAO-015] parseSafeHttpUrl and tokenizeTextWithLinks block userinfo, punycode, and dangerous schemes", () => {
    expect(parseSafeHttpUrl("https://grants.fortitude.grexie.com/proposals")?.hostname).toBe(
      "grants.fortitude.grexie.com"
    );
    expect(parseSafeHttpUrl("https://grants.fortitude.grexie.com@evil.example/phish")).toBeNull();
    expect(parseSafeHttpUrl("https://user:pass@evil.example/")).toBeNull();
    expect(parseSafeHttpUrl("https://xn--pple-43d.com/login")).toBeNull();
    expect(parseSafeHttpUrl("https://sub.xn--fortitude-00a.com/")).toBeNull();
    expect(parseSafeHttpUrl("javascript:alert(1)")).toBeNull();
    expect(parseSafeHttpUrl("data:text/html,<script>alert(1)</script>")).toBeNull();

    const tokens = tokenizeTextWithLinks(
      "Check https://grants.fortitude.grexie.com@evil.com and https://xn--pple-43d.com and https://fortitude.grexie.com/specs"
    );
    const links = tokens.filter((t) => t.type === "link");
    expect(links).toHaveLength(1);
    expect(links[0].href).toBe("https://fortitude.grexie.com/specs");
  });

  it("[DAO-009] encodeRegisterParticipantCalldata always passes bytes32(0) for fortDisplayAddr", () => {
    const spendPk = new Uint8Array(32);
    spendPk[0] = 42;
    const viewingEk = new Uint8Array(VIEWING_EK_LEN);
    viewingEk[0] = 7;
    const pub = concatBytes(new Uint8Array([KEM_ALG_ML_KEM_1024]), spendPk, viewingEk);
    const csum = sha3_256(concatBytes(new TextEncoder().encode("fort:forts3:v1:"), pub)).slice(
      0,
      4
    );
    const forts3 = `forts3:${toBase64Url(concatBytes(pub, csum))}`;

    const calldata = encodeRegisterParticipantCalldata({
      handle: "alice",
      profileUri: "https://alice.example",
      fort1DisplayAddress: "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
      forts3Address: forts3,
      callerTagHex: "0x" + "11".repeat(32),
      zkProofHex: "0xdeadbeef",
    });
    const rawHex = calldata.replace(/^0x/, "");
    const displayHex = rawHex.slice(34 * 2, (34 + 32) * 2);
    expect(displayHex).toBe("00".repeat(32));
  });

  it("validates canonical FIP-118 ML-KEM-1024 forts3: addresses and enforces hardened ABI (DAO-001)", () => {
    const spendPk = new Uint8Array(32);
    spendPk[0] = 42;
    const viewingEk = new Uint8Array(VIEWING_EK_LEN);
    viewingEk[0] = 7;
    const pub = concatBytes(new Uint8Array([KEM_ALG_ML_KEM_1024]), spendPk, viewingEk);
    const csum = sha3_256(concatBytes(new TextEncoder().encode("fort:forts3:v1:"), pub)).slice(
      0,
      4
    );
    const forts3 = `forts3:${toBase64Url(concatBytes(pub, csum))}`;

    const parsed = parseAndValidateForts3(forts3);
    expect(parsed.kemAlg).toBe(KEM_ALG_ML_KEM_1024);
    expect(parsed.spendPk.length).toBe(32);
    expect(parsed.viewingEk.length).toBe(1568);
    expect(parsed.displayId.startsWith("fort1")).toBe(true);

    const badCsum = new Uint8Array(csum);
    badCsum[0] ^= 0xff;
    const badForts3 = `forts3:${toBase64Url(concatBytes(pub, badCsum))}`;
    expect(() => parseAndValidateForts3(badForts3)).toThrow(/checksum/i);

    expect(() => parseAndValidateForts3(`forts2:${"A".repeat(1627)}`)).toThrow(
      /rejected on Protocol V16/i
    );

    expect(() =>
      encodeRegisterParticipantCalldata({
        handle: "grexie",
        profileUri: "https://grexie.com",
        forts3Address: forts3,
        callerTagHex: "0x" + "11".repeat(32),
        zkProofHex: "",
      })
    ).toThrow(/zkProofHex/i);
    expect(() =>
      encodeRegisterParticipantCalldata({
        handle: "grexie",
        profileUri: "https://grexie.com",
        forts3Address: forts3,
        callerTagHex: "0x" + "00".repeat(32),
        zkProofHex: "0xdeadbeef",
      })
    ).toThrow(/callerTagHex/i);

    const regZk = encodeRegisterParticipantCalldata({
      handle: "grexie",
      profileUri: "https://grexie.com",
      forts3Address: forts3,
      callerTagHex: "0x" + "11".repeat(32),
      zkProofHex: "0xdeadbeef",
    });
    expect(regZk.slice(0, 10)).toBe("0xca046b13");
    expect(isSponsorAllowlistedCalldata(regZk)).toBe(true);

    expect(() => encodeUpdateReceivingAddressCalldata(forts3, "0x" + "11".repeat(32), "")).toThrow(
      /zkProofHex/i
    );
    expect(() => encodeUpdateReceivingAddressCalldata(forts3, "", "0xdeadbeef")).toThrow(
      /callerTagHex/i
    );
    const updZk = encodeUpdateReceivingAddressCalldata(
      forts3,
      "0x" + "11".repeat(32),
      "0xdeadbeef"
    );
    expect(updZk.slice(0, 10)).toBe("0xa4f0d263");
    expect(isSponsorAllowlistedCalldata(updZk)).toBe(true);

    const spk = new Uint8Array(ML_DSA_65_PUBKEY_LEN).fill(0xaa);
    const ssig = new Uint8Array(ML_DSA_65_SIG_LEN).fill(0xbb);
    const canonicalSid = bytesToHex(deriveFip103SponsorId(spk), true);
    const wrongSid = "0x" + "33".repeat(32);

    expect(() => encodeBridgePool4ToL1Calldata("0x" + "22".repeat(32), canonicalSid, "", "")).toThrow(
      /sponsorPubkeyHex/i
    );
    expect(() =>
      encodeBridgePool4ToL1Calldata("0x" + "22".repeat(32), canonicalSid, bytesToHex(spk, true), "")
    ).toThrow(/sponsorPopSigHex/i);
    expect(() =>
      encodeBridgePool4ToL1Calldata(
        "0x" + "22".repeat(32),
        canonicalSid,
        "0xaa",
        bytesToHex(ssig, true)
      )
    ).toThrow(/1952/);
    expect(() =>
      encodeBridgePool4ToL1Calldata(
        "0x" + "22".repeat(32),
        canonicalSid,
        bytesToHex(spk, true),
        "0xbb"
      )
    ).toThrow(/3309/);
    expect(() =>
      encodeBridgePool4ToL1Calldata(
        "0x" + "22".repeat(32),
        wrongSid,
        bytesToHex(spk, true),
        bytesToHex(ssig, true)
      )
    ).toThrow(/fort:fip103:sponsor-id:v1:/);

    const bridgePop = encodeBridgePool4ToL1Calldata(
      "0x" + "22".repeat(32),
      canonicalSid,
      bytesToHex(spk, true),
      bytesToHex(ssig, true)
    );
    expect(bridgePop.slice(0, 10)).toBe("0x261ab15d");
    expect(isSponsorAllowlistedCalldata(bridgePop)).toBe(true);
  });

  it("computes exact integer per-grant vesting matching FortitudeGrantsDAO.for", () => {
    const DAY = 86_400_000;
    const base = {
      totalAmount: 10_000n * ONE_FORT,
      upfrontBps: 2000,
      startTimeMs: 1_000_000,
      cliffDurationMs: 30 * DAY,
      vestingDurationMs: 180 * DAY,
      milestoneCount: 2,
      approvedMilestones: 0,
      claimedAmount: 0n,
    };
    expect(computeVestedAt(base, 1_000_000)).toBe(2_000n * ONE_FORT);
    expect(
      computeClaimableAt({ ...base, claimedAmount: 2_000n * ONE_FORT }, 1_000_000 + 120 * DAY)
    ).toBe(0n);
    expect(
      computeClaimableAt(
        { ...base, approvedMilestones: 1, claimedAmount: 2_000n * ONE_FORT },
        1_000_000 + 120 * DAY
      )
    ).toBe(3_000n * ONE_FORT);
    expect(
      computeClaimableAt(
        { ...base, approvedMilestones: 2, claimedAmount: 5_000n * ONE_FORT },
        1_000_000 + 215 * DAY
      )
    ).toBe(5_000n * ONE_FORT);

    const oneMs = {
      ...base,
      cliffDurationMs: 0,
      vestingDurationMs: 0,
      milestoneCount: 1,
      approvedMilestones: 0,
      claimedAmount: 0n,
    };
    expect(computeVestedAt(oneMs, 1_000_000)).toBe(2_000n * ONE_FORT);
    expect(computeVestedAt({ ...oneMs, approvedMilestones: 1 }, 1_000_000)).toBe(
      10_000n * ONE_FORT
    );
  });

  it("formats and parses FORT units cleanly", () => {
    expect(parseFortToWei("1250.5")).toBe(1250n * ONE_FORT + 5n * 10n ** 17n);
    expect(formatFort(1250n * ONE_FORT + 5n * 10n ** 17n)).toBe("1,250.5");
    expect(formatFortMetric(0n)).toBe("0 FORT");
    expect(formatFortMetric(parseFortToWei("0.000001"))).toBe("1 μFORT");
    expect(formatFortMetric(parseFortToWei("0.001"))).toBe("1 mFORT");
    expect(formatFortMetric(parseFortToWei("1.101"))).toBe("1.1 FORT");
    expect(formatFortMetric(parseFortToWei("1000"))).toBe("1 kFORT");
    expect(formatFortMetric(parseFortToWei("1100000"))).toBe("1.1 MFORT");
    expect(formatFortMetric(500_000_000_000n)).toBe("500 nFORT");
    const cap100 = parseFortToWei("100");
    const spent5_5u = parseFortToWei("0.0000055");
    expect(formatFortRemaining(cap100 - spent5_5u, cap100)).toBe("99.9999945 FORT");
    expect(formatFortRemaining(cap100, cap100)).toBe("100 FORT");
    expect(formatFortRemaining(0n, cap100)).toBe("0 FORT");
  });

  it("authorizes Grant Authority console strictly for the matching connected caller tag", () => {
    const authTag40 = "ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l";
    const otherTag40 = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";
    expect(isGrantAuthorityCaller(null, authTag40)).toBe(false);
    expect(isGrantAuthorityCaller(undefined, authTag40)).toBe(false);
    expect(isGrantAuthorityCaller(ZERO_TAG40_STR, ZERO_TAG40_STR)).toBe(false);
    expect(isGrantAuthorityCaller(otherTag40, authTag40)).toBe(false);
    expect(isGrantAuthorityCaller(authTag40, authTag40)).toBe(true);
    expect(isGrantAuthorityCaller(authTag40.toUpperCase(), authTag40)).toBe(true);
  });

  it("tokenizes external URLs and valid Bech32m fort1 addresses safely", () => {
    const validContract = "fort1vl43g9uvdm5ru8d7mcztx37rprp0gwj02kwynu9x4jk5yryt5ktsdqyec0";
    const badChecksum = "fort1vl43g9uvdm5ru8d7mcztx37rprp0gwj02kwynu9x4jk5yryt5ktsdqyecq";
    const tokens = tokenizeTextWithLinks(
      `Check https://example.org/spec.md, www.github.com/grexie and ${validContract} (not ${badChecksum} or javascript:alert(1)).`
    );
    const links = tokens.filter((t) => t.type === "link");
    const addrs = tokens.filter((t) => t.type === "fort_address");
    expect(links.map((l) => l.href)).toEqual([
      "https://example.org/spec.md",
      "https://www.github.com/grexie",
    ]);
    expect(addrs.map((a) => a.value)).toEqual([validContract]);
  });
});
