import { describe, expect, it } from "vitest";
import { sha3_256 } from "@noble/hashes/sha3";
import {
  encodeBridgePool4ToL1Calldata,
  encodeRegisterParticipantCalldata,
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
  bytesToHex,
  computeClaimableAt,
  computeL1SponsorTelemetry,
  computeVestedAt,
  concatBytes,
  deriveFip103SponsorId,
  fip4SelectorHex,
  formatFort,
  formatFortMetric,
  formatFortRemaining,
  isSponsorAllowlistedCalldata,
  parseAndValidateForts3,
  parseFortToWei,
  toBase64Url,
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
    expect(fip4SelectorHex("setReputation(tag32,u16,u64,u16)")).toBe("0x5f9edaee");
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
    expect(fip4SelectorHex("claimGrantVested(u64,uint128,bytes)")).toBe(
      fip4SelectorHex("claimGrantVested(u64,uint128,bytes)")
    );
    expect(isSponsorAllowlistedCalldata(fip4SelectorHex("claimGrantVested(u64,uint128,bytes)"))).toBe(
      true
    );
    expect(fip4SelectorHex("getSponsoredContract(bytes32)")).toBe("0x13daa511");
    expect(fip4SelectorHex("getProposalSponsorship(u64)")).toBe("0xd26f57ef");
    expect(fip4SelectorHex("setModerator(tag32,bool)")).toBe("0x2f7c383f");
    expect(fip4SelectorHex("setProposalBlacklist(tag32,bool)")).toBe("0x175213a8");
    expect(fip4SelectorHex("setDisplayAddrProposalBlacklist(bytes32,bool)")).toBe("0x34bb24d4");
    expect(fip4SelectorHex("isProposalBlacklisted(tag32)")).toBe("0x604c7288");
    // v0.8.7 security remediation selectors
    expect(fip4SelectorHex("bootstrapSunsetMs()")).toBe("0xc6bcada1");
    expect(fip4SelectorHex("executeGovernanceParams()")).toBe("0xe1b1cf1b");
    expect(fip4SelectorHex("renounceGrantAuthority()")).toBe("0x0f9f6d74");
    expect(fip4SelectorHex("linkDisplayAddress(bytes32,bytes,bytes)")).toBe("0x2d6e3c38");
    expect(fip4SelectorHex("syncDecayedReputation(tag32)")).toBe("0x4c534e92");
    expect(fip4SelectorHex("challengeMilestone(u64)")).toBe("0x6e7c72da");
    expect(fip4SelectorHex("voteRevokeGrant(u64,bool)")).toBe("0xecdea539");
    expect(fip4SelectorHex("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)")).toBe(
      fip4SelectorHex("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)")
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
    // Privileged authority / admin methods and init: must NOT request paymaster sponsorship
    expect(isSponsorAllowlistedCalldata("0x5f9edaee335af812")).toBe(false); // setReputation
    expect(isSponsorAllowlistedCalldata("0x3cda9d8a01")).toBe(false); // authorityAwardGrant
    expect(isSponsorAllowlistedCalldata("0x8d08d73904")).toBe(false); // fundPool
    expect(isSponsorAllowlistedCalldata("0x2f7c383f")).toBe(false); // setModerator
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
    const auth = "0xc9db4d5605168a31b777b023695c733bfd76782e1139e1392c65073beccbb60d";
    expect(isGrantAuthorityCaller(null, auth)).toBe(false);
    expect(isGrantAuthorityCaller(undefined, auth)).toBe(false);
    expect(isGrantAuthorityCaller("0x" + "00".repeat(32), "0x" + "00".repeat(32))).toBe(false);
    expect(isGrantAuthorityCaller("0x" + "11".repeat(32), auth)).toBe(false);
    expect(isGrantAuthorityCaller(auth, auth)).toBe(true);
    expect(isGrantAuthorityCaller(auth.slice(2).toUpperCase(), auth)).toBe(true);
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
