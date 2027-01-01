import { describe, expect, it } from "vitest";
import { sha3_256 } from "@noble/hashes/sha3";
import {
  encodeBridgePool4ToL1Calldata,
  encodeProposeGovActionCalldata,
  encodeRegisterParticipantCalldata,
  encodeSetModeratorCalldata,
  encodeSetProposalBlacklistCalldata,
  encodeSetReputationCalldata,
  encodeSlashValidatorStandingCalldata,
  encodeSyncDecayedReputationCalldata,
  encodeTransferGrantAuthorityCalldata,
  encodeUpdateReceivingAddressCalldata,
  isGrantAuthorityCaller,
} from "../api/daoClient";
import { parseSafeHttpUrl, tokenizeTextWithLinks } from "../components/ExternalLinkGuard";
import {
  KEM_ALG_ML_KEM_1024,
  ML_DSA_65_PUBKEY_LEN,
  ML_DSA_65_SIG_LEN,
  ONE_FORT,
  VIEWING_EK_LEN,
  ZERO_TAG40_STR,
  bytesToHex,
  computeClaimableAt,
  computeL1SponsorTelemetry,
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
  parseAndValidateForts3,
  parseFortToWei,
  toBase64Url,
  verifyTag40,
  verifyTag40NonZero,
} from "./fip4";

describe("FIP-4 FortitudeGrantsDAO selectors & forts3 validation", () => {
  it("matches exact forc selectors for FortitudeGrantsDAO.for", () => {
    expect(fip4SelectorHex("init(u64,u64,u64,u16,u16)")).toBe("0x00000000");
    expect(isSponsorAllowlistedCalldata(fip4SelectorHex("initWithGenesis(u64,bytes32,u64,u64,u16,u16)"))).toBe(
      false
    );
    expect(fip4SelectorHex("fundPool(u8)")).toBe("0x8d08d739");
    expect(
      fip4SelectorHex("registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)")
    ).toMatch(/^0x[0-9a-f]{8}$/);
    expect(
      isSponsorAllowlistedCalldata(
        fip4SelectorHex("updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)")
      )
    ).toBe(true);
    expect(fip4SelectorHex("tagByDisplayAddr(bytes32)")).toBe("0x3e653716");
    expect(fip4SelectorHex("grantAuthority()")).toBe("0xc38292e6");
    expect(fip4SelectorHex("participantAt(u64)")).toBe("0xc1167b1f");
    expect(fip4SelectorHex("getParticipant(tag40)")).toBe("0xc2957ece");
    expect(fip4SelectorHex("getProposal(u64)")).toBe("0xc94720e8");
    expect(fip4SelectorHex("transferGrantAuthority(tag40)")).toBe("0xb8e1ea4e");
    expect(fip4SelectorHex("setReputation(tag40,u16,u64,u16)")).toBe("0xc5191f97");
    expect(fip4SelectorHex("slashValidatorStanding(tag40)")).toBe("0x39beeb69");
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
    expect(fip4SelectorHex("authorityAwardGrant(u64)")).toBe("0x3cda9d8a");
    expect(fip4SelectorHex("approveMilestone(u64)")).toBe("0x27c22b2a");
    expect(fip4SelectorHex("claimableGrant(u64)")).toBe("0x96684dc9");
    expect(fip4SelectorHex("claimGrantVested(u64,uint128,bytes)")).toBe("0xe1903aa4");
    expect(isSponsorAllowlistedCalldata(fip4SelectorHex("claimGrantVested(u64,uint128,bytes)"))).toBe(
      true
    );
    expect(fip4SelectorHex("getSponsoredContract(bytes32)")).toBe("0x13daa511");
    expect(fip4SelectorHex("getProposalSponsorship(u64)")).toBe("0xd26f57ef");
    expect(fip4SelectorHex("isModerator(tag40)")).toBe("0xf8583e26");
    expect(fip4SelectorHex("setModerator(tag40,bool)")).toBe("0x730e879e");
    expect(fip4SelectorHex("setProposalBlacklist(tag40,bool)")).toBe("0xd5da03cb");
    expect(fip4SelectorHex("setDisplayAddrProposalBlacklist(bytes32,bool)")).toBe("0x34bb24d4");
    expect(fip4SelectorHex("isProposalBlacklisted(tag40)")).toBe("0xbeffbfdd");
    // v0.8.7+ security remediation selectors
    expect(fip4SelectorHex("bootstrapSunsetMs()")).toBe("0xc6bcada1");
    expect(fip4SelectorHex("executeGovernanceParams()")).toBe("0xe1b1cf1b");
    expect(fip4SelectorHex("renounceGrantAuthority()")).toBe("0x0f9f6d74");
    expect(fip4SelectorHex("linkDisplayAddress(bytes32,bytes,bytes)")).toBe("0x2d6e3c38");
    expect(fip4SelectorHex("challengeMilestone(u64)")).toBe("0x6e7c72da");
    expect(fip4SelectorHex("voteRevokeGrant(u64,bool)")).toBe("0xecdea539");
    expect(fip4SelectorHex("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)")).toBe("0x261ab15d");
  });

  it("matches v0.9.4 tag40 (ft1... Base36) ground-truth vectors byte-for-byte", () => {
    const dao4314 = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
    const daoAuthTag40 = "ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l";
    const advisory4314 = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
    const advisoryRaw = "789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b";
    const advisoryTag40 = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";
    const investor4314 = "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu";
    const investorRaw = "6d252a3eae68c666ef4e0d242d326b4720c9da6554ca5f5caa881863d151513a";
    const investorTag40 = "ft1al93qwhnh1bds8r2crxpxftq9h9lr4twirbslp6rp8t1z05wi4y338yk7ij8hc";

    // Ground-truth derivation parity with crates/fort-crypto/src/tag40.rs
    expect(formatTag40(advisoryRaw, 4314, advisory4314)).toBe(advisoryTag40);
    expect(formatTag40(investorRaw, 4314, investor4314)).toBe(investorTag40);

    // 4314 DAO Authority tag40 roundtrip & contract/chain binding
    const authBytes = decodeTag40Base36(daoAuthTag40, 4314, dao4314);
    expect(authBytes.length).toBe(40);
    expect(encodeTag40Base36(authBytes)).toBe(daoAuthTag40);
    expect(verifyTag40NonZero(authBytes, 4314, dao4314)).toBe(true);
    expect(verifyTag40(authBytes, 4314, advisory4314)).toBe(false);
    expect(verifyTag40(authBytes, 4134, dao4314)).toBe(false);

    // Case-insensitive Base36 decode
    expect(encodeTag40Base36(decodeTag40Base36(daoAuthTag40.toUpperCase(), 4314, dao4314))).toBe(
      daoAuthTag40
    );

    // Cross-contract / cross-chain / single-char-flip rejection
    expect(() => decodeTag40Base36(advisoryTag40, 4314, investor4314)).toThrow(/checksum mismatch/i);
    expect(() => decodeTag40Base36(advisoryTag40, 4134, advisory4314)).toThrow(/checksum mismatch/i);
    const flipped = `${daoAuthTag40.slice(0, 20)}${daoAuthTag40[20] === "a" ? "b" : "a"}${daoAuthTag40.slice(21)}`;
    expect(() => decodeTag40Base36(flipped, 4314, dao4314)).toThrow(/checksum mismatch/i);

    // Zero sentinel & malformed zero rejection & overflow rejection
    const z = deriveTag40(new Uint8Array(32), 4314, dao4314);
    expect(encodeTag40Base36(z)).toBe(ZERO_TAG40_STR);
    expect(verifyTag40(z, 4314, dao4314)).toBe(true);
    expect(verifyTag40NonZero(z, 4314, dao4314)).toBe(false);
    const badZero = new Uint8Array(40);
    badZero[39] = 1;
    expect(verifyTag40(badZero, 4314, dao4314)).toBe(false);
    expect(() => decodeTag40Base36Unchecked(`ft1${"z".repeat(62)}`)).toThrow(/overflows 40 bytes/i);

    // Calldata encoding with 40B tag40 arguments matches exact v0.9.4 selectors and lengths
    const setRep = encodeSetReputationCalldata({
      accountTagHex: daoAuthTag40,
      validatorBps: 10000,
      storageUnits: 2,
      reviewerBps: 5000,
      chainId: 4314,
      daoContract: dao4314,
    });
    expect(setRep.slice(0, 10)).toBe("0xc5191f97");
    expect(hexToBytes(setRep).length).toBe(4 + 40 + 2 + 8 + 2);

    expect(encodeSyncDecayedReputationCalldata(daoAuthTag40, 4314, dao4314).slice(0, 10)).toBe("0x987e3d74");
    expect(encodeTransferGrantAuthorityCalldata(daoAuthTag40, 4314, dao4314).slice(0, 10)).toBe("0xb8e1ea4e");
    expect(encodeSlashValidatorStandingCalldata(daoAuthTag40, 4314, dao4314).slice(0, 10)).toBe("0x39beeb69");
    expect(encodeSetModeratorCalldata(daoAuthTag40, true, 4314, dao4314).slice(0, 10)).toBe("0x730e879e");
    expect(encodeSetProposalBlacklistCalldata(daoAuthTag40, true, 4314, dao4314).slice(0, 10)).toBe("0xd5da03cb");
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
    // Rejects wrong-contract tag40 at encode time
    expect(() => encodeSyncDecayedReputationCalldata(advisoryTag40, 4314, dao4314)).toThrow(
      /checksum mismatch/i
    );
  });

  it("[DAO-006] only allowlists user-facing DAO selectors for FIP-103 gas sponsorship", () => {
    // Public community methods: sponsored
    expect(
      isSponsorAllowlistedCalldata(
        fip4SelectorHex("registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)")
      )
    ).toBe(true); // registerParticipant
    expect(isSponsorAllowlistedCalldata("0x181cef6b010000000000000001")).toBe(true); // castVote
    expect(
      isSponsorAllowlistedCalldata(fip4SelectorHex("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)"))
    ).toBe(true); // bridgePool4ToL1
    // Legacy v0.8.10 selectors MUST NOT be allowlisted (DAO-001)
    expect(
      isSponsorAllowlistedCalldata(
        fip4SelectorHex("registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)")
      )
    ).toBe(false);
    expect(
      isSponsorAllowlistedCalldata(
        fip4SelectorHex("updateReceivingAddress(bytes32,bytes,bytes4)")
      )
    ).toBe(false);
    expect(
      isSponsorAllowlistedCalldata(fip4SelectorHex("bridgePool4ToL1(bytes32,bytes32)"))
    ).toBe(false);
    expect(
      isSponsorAllowlistedCalldata(fip4SelectorHex("syncDecayedReputation(tag40)"))
    ).toBe(true);
    expect(
      isSponsorAllowlistedCalldata(fip4SelectorHex("proposeGovAction(u8,tag40,u16,u64,u16)"))
    ).toBe(true);
    expect(
      isSponsorAllowlistedCalldata(fip4SelectorHex("syncDecayedReputation(tag32)"))
    ).toBe(false);
    // Privileged authority / admin methods and init: must NOT request paymaster sponsorship
    expect(isSponsorAllowlistedCalldata(fip4SelectorHex("setReputation(tag40,u16,u64,u16)"))).toBe(false);
    expect(isSponsorAllowlistedCalldata("0x3cda9d8a01")).toBe(false); // authorityAwardGrant
    expect(isSponsorAllowlistedCalldata("0x8d08d73904")).toBe(false); // fundPool
    expect(isSponsorAllowlistedCalldata(fip4SelectorHex("setModerator(tag40,bool)"))).toBe(false);
    expect(isSponsorAllowlistedCalldata("0x00000000")).toBe(false); // init
    expect(isSponsorAllowlistedCalldata("0x1234")).toBe(false); // too short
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
    // Unmatched contract or chain returns null
    expect(
      computeL1SponsorTelemetry(cap, { active: true, chain_id: 4134, dao_contract: daoAddr, remaining_budget: rem.toString() }, daoAddr, 4314)
    ).toBeNull();
  });

  it("[DAO-015] parseSafeHttpUrl and tokenizeTextWithLinks block userinfo, punycode, and dangerous schemes", () => {
    expect(parseSafeHttpUrl("https://grants.fortitude.grexie.com/proposals")?.hostname).toBe(
      "grants.fortitude.grexie.com"
    );
    // Reject credential-spoofing userinfo URLs
    expect(parseSafeHttpUrl("https://grants.fortitude.grexie.com@evil.example/phish")).toBeNull();
    expect(parseSafeHttpUrl("https://user:pass@evil.example/")).toBeNull();
    // Reject Punycode / IDN homograph URLs
    expect(parseSafeHttpUrl("https://xn--pple-43d.com/login")).toBeNull();
    expect(parseSafeHttpUrl("https://sub.xn--fortitude-00a.com/")).toBeNull();
    // Reject non-HTTP(S) schemes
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
    const csum = sha3_256(concatBytes(new TextEncoder().encode("fort:forts3:v1:"), pub)).slice(0, 4);
    const forts3 = `forts3:${toBase64Url(concatBytes(pub, csum))}`;

    const calldata = encodeRegisterParticipantCalldata({
      handle: "alice",
      profileUri: "https://alice.example",
      fort1DisplayAddress: "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
      forts3Address: forts3,
      callerTagHex: "0x" + "11".repeat(32),
      zkProofHex: "0xdeadbeef",
    });
    // Selector (4B) + handle (2+5=7B) + profileUri (2+21=23B) = offset 34B -> next 32B MUST be all zeros
    const rawHex = calldata.replace(/^0x/, "");
    const displayHex = rawHex.slice(34 * 2, (34 + 32) * 2);
    expect(displayHex).toBe("00".repeat(32));
  });

  it("validates canonical FIP-118 ML-KEM-1024 forts3: addresses and enforces hardened v0.9.3+ ABI (DAO-001)", () => {
    const spendPk = new Uint8Array(32);
    spendPk[0] = 42; // < KOALABEAR_PRIME
    const viewingEk = new Uint8Array(VIEWING_EK_LEN);
    viewingEk[0] = 7;
    const pub = concatBytes(new Uint8Array([KEM_ALG_ML_KEM_1024]), spendPk, viewingEk);
    const csum = sha3_256(concatBytes(new TextEncoder().encode("fort:forts3:v1:"), pub)).slice(0, 4);
    const forts3 = `forts3:${toBase64Url(concatBytes(pub, csum))}`;

    const parsed = parseAndValidateForts3(forts3);
    expect(parsed.kemAlg).toBe(KEM_ALG_ML_KEM_1024);
    expect(parsed.spendPk.length).toBe(32);
    expect(parsed.viewingEk.length).toBe(1568);
    expect(parsed.displayId.startsWith("fort1")).toBe(true);

    // Tampered checksum must throw
    const badCsum = new Uint8Array(csum);
    badCsum[0] ^= 0xff;
    const badForts3 = `forts3:${toBase64Url(concatBytes(pub, badCsum))}`;
    expect(() => parseAndValidateForts3(badForts3)).toThrow(/checksum/i);

    // Legacy forts2: must be rejected on Protocol V16
    expect(() => parseAndValidateForts3(`forts2:${"A".repeat(1627)}`)).toThrow(/rejected on Protocol V16/i);

    // `[DAO-001]` Hardened v0.9.3+ registerParticipant MUST fail closed when zkProofHex or callerTagHex is missing/zero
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

    // `[DAO-001]` Hardened v0.9.3+ updateReceivingAddress MUST fail closed without callerTagHex + zkProofHex
    expect(() => encodeUpdateReceivingAddressCalldata(forts3, "0x" + "11".repeat(32), "")).toThrow(
      /zkProofHex/i
    );
    expect(() => encodeUpdateReceivingAddressCalldata(forts3, "", "0xdeadbeef")).toThrow(
      /callerTagHex/i
    );
    const updZk = encodeUpdateReceivingAddressCalldata(forts3, "0x" + "11".repeat(32), "0xdeadbeef");
    expect(updZk.slice(0, 10)).toBe("0xa4f0d263");
    expect(isSponsorAllowlistedCalldata(updZk)).toBe(true);

    // `[DAO-001]` Hardened v0.9.3+ bridgePool4ToL1 MUST require 1,952B ML-DSA-65 pubkey matching canonical
    // `fort:fip103:sponsor-id:v1:` sponsor_id AND 3,309B ML-DSA-65 PoP sig (never fall back to 2-arg legacy!)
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
      encodeBridgePool4ToL1Calldata("0x" + "22".repeat(32), canonicalSid, "0xaa", bytesToHex(ssig, true))
    ).toThrow(/1952/);
    expect(() =>
      encodeBridgePool4ToL1Calldata("0x" + "22".repeat(32), canonicalSid, bytesToHex(spk, true), "0xbb")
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
      upfrontBps: 2000, // 20% = 2,000 FORT
      startTimeMs: 1_000_000,
      cliffDurationMs: 30 * DAY,
      vestingDurationMs: 180 * DAY,
      milestoneCount: 2,
      approvedMilestones: 0,
      claimedAmount: 0n,
    };
    // At start: 20% upfront unlocked
    expect(computeVestedAt(base, 1_000_000)).toBe(2_000n * ONE_FORT);
    // At midpoint without milestone 1 approved: capped at upfront (2,000)
    expect(computeClaimableAt({ ...base, claimedAmount: 2_000n * ONE_FORT }, 1_000_000 + 120 * DAY)).toBe(0n);
    // Once milestone 1 (1/2) approved: capped at 5,000 total -> 3,000 newly claimable!
    expect(
      computeClaimableAt(
        { ...base, approvedMilestones: 1, claimedAmount: 2_000n * ONE_FORT },
        1_000_000 + 120 * DAY
      )
    ).toBe(3_000n * ONE_FORT);
    // Fully vested + all milestones approved
    expect(
      computeClaimableAt(
        { ...base, approvedMilestones: 2, claimedAmount: 5_000n * ONE_FORT },
        1_000_000 + 215 * DAY
      )
    ).toBe(5_000n * ONE_FORT);
    // DAO-003: 1-milestone grant with 0 vesting MUST still require milestone approval beyond upfront!
    const oneMs = {
      ...base,
      cliffDurationMs: 0,
      vestingDurationMs: 0,
      milestoneCount: 1,
      approvedMilestones: 0,
      claimedAmount: 0n,
    };
    expect(computeVestedAt(oneMs, 1_000_000)).toBe(2_000n * ONE_FORT);
    expect(computeVestedAt({ ...oneMs, approvedMilestones: 1 }, 1_000_000)).toBe(10_000n * ONE_FORT);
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
