//! Fortitude Grants DAO Streamable HTTP MCP Server (`POST /mcp`, `GET /mcp`),
//! MCP Resource (`grants://skill/SKILL.md`), and Agent Skill (`/skill/SKILL.md`).
//!
//! Enables AI agents to:
//! - Scan and filter live on-chain `FortitudeGrantsDAO` proposals (`pool`, `status`,
//!   `query`, `min_fort`, `max_fort`, `only_open_for_voting`, `sort`, `limit`)
//! - Inspect DAO governance parameters, 4 ring-fenced pool balances, and participant reputation
//! - Draft complete FIP-116 grant proposals and vote recommendations, generating prefilled
//!   `grants.fortitude.grexie.com` links AND exact FIP-4 calldata for Honeypot deep-link
//!   Passkey signing (ZERO private keys ever leave Honeypot).

use crate::{comments, env_contract, http_client, mcp_analytics, rpc_upstreams_for_chain, sponsor, tag40};
use bech32::{Bech32m, Hrp};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SKILL_RESOURCE_URI: &str = "grants://skill/SKILL.md";
const ONE_FORT: u128 = 1_000_000_000_000_000_000;
const DAY_MS: u64 = 86_400_000;
const MAX_PROPOSAL_TITLE_CHARS: usize = 160;
const MAX_SPEC_URI_CHARS: usize = 2048;
const MAX_RATIONALE_CHARS: usize = 1000;

pub const SKILL_MD: &str = r#"---
name: fortitude-grants
description: Scan and filter Fortitude Grants DAO (FIP-116) proposals, view comments and community likes/dislikes, authenticate with the user's Honeypot wallet to post/delete comments and like/dislike/unlike proposals on their behalf, draft grant applications across all 4 ring-fenced pools, and prepare reputation-weighted votes (`https://grants.fortitude.grexie.com/mcp`).
---

# Fortitude Grants DAO — Agent Skill & MCP Server

- **Grants Portal:** https://grants.fortitude.grexie.com
- **Bug Bounty Portal (Confidential Vulnerability Disclosures):** https://bounty.fortitude.grexie.com
- **Streamable HTTP MCP Endpoint:** `https://grants.fortitude.grexie.com/mcp`
- **This Skill URL:** `https://grants.fortitude.grexie.com/skill/SKILL.md` (also exposed as MCP resource `grants://skill/SKILL.md`)
- **Honeypot Companion MCP (Account Lookup & Deep Links):** `https://honeypot.grexie.com/mcp`
- **Fortscan Explorer MCP:** `https://fortscan.grexie.com/mcp`
- **FIP-116 Specification:** `https://fortitude.grexie.com/specs/FIP-116.md`

---

## 1. Zero-Custody, Privacy & L1 Gas-Sponsored Model

- **NEVER ask the user for a private key, seed phrase, viewing key, or spend key.**
- **On-chain writes** (`registerParticipant`, `submitProposal`, `submitProposalWithSplit`, `proposeBountyTopUp`, `castVote`, `claimGrantVested`) are **Layer 1 FIP-103 gas-sponsored** on `grants.fortitude.grexie.com` and MUST be deferred to either:
  1. A **prefilled Grants Portal link** (`https://grants.fortitude.grexie.com/apply?...` or `https://grants.fortitude.grexie.com/proposals?id=...&vote=...`) paired with Honeypot Passkey signing, OR
  2. A **Honeypot Action Deep Link** (`https://honeypot.grexie.com/action?id=act_...`) created via Honeypot MCP `honeypot_create_contract_call_link`.
- **Proposal discussion & community sentiment** (comments, replies, comment likes, proposal 👍/👎 likes & dislikes) are **open to every Honeypot user** (0 gas, 0 reputation required):
  - Authenticate the user via `grants_start_wallet_auth` → returns `auth_id` (`gma_...`), private `poll_secret` (`gps_...` — NEVER place in any URL!), and `authorize_url` (`https://grants.fortitude.grexie.com/auth/mcp?id=gma_...`). User opens `authorize_url`, reviews the exact requested scopes (default least-privilege `comments:write`, `reactions:write`; `moderation:write` is NEVER granted unless explicitly opted in), and signs a flow-bound off-chain ML-DSA-65 message in Honeypot → call `grants_poll_wallet_auth(auth_id, poll_secret)` to receive a 30-day scoped pseudonymous `session_token` (`gc_...`).
  - **Zero address exposure:** the user's `fort1...` address and public key are **never** stored or published; every comment and reaction is keyed solely by an unlinkable server-peppered `usr_...` ID.
  - **5-minute per-proposal cooldown:** commenting, liking/unliking comments, and changing proposal likes/dislikes each enforce a 5-minute cooldown per user per proposal.
  - **Public Reporting & Temporary Auto-Hide:** Anyone can report a comment or proposal (`phishing`, `spam`, `offensive`, `scam`, `other`). When reporting a comment, all comments by the reported author are **temporarily hidden from the reporter's view** until a moderator actions or dismisses the report.
  - **Bootstrap Grant Authority & Delegated Moderation Hierarchy:** Sessions signed by the live on-chain Bootstrap Grant Authority (root) or appointed moderators can triage reports, block/unblock users (including bulk-deleting all existing comments, comment likes, and proposal reactions across all proposals), and prepare on-chain proposal blacklist/unblacklist transactions (`setProposalBlacklist` / `setDisplayAddrProposalBlacklist`) for Mainnet. **Hierarchy:** moderators cannot block, blacklist, or delete comments of other moderators or the root Bootstrap Grant Authority; the root Bootstrap Grant Authority can block or blacklist any moderator (automatically revoking their moderator privileges) except themselves.
  - Always confirm the wording/stance with the user before posting, deleting, or moderating on their behalf.

---

## 2. The 4 Ring-Fenced FIP-116 / FIP-120 Treasury Pools (`27.9M FORT`, 20-Year Linear Vesting)

| Pool ID | Pool Name | Allocation | Typical Terms |
|---|---|---|---|
| **1** | Ecosystem & Core Tooling | 15M FORT (15%) | Up to 150K FORT/proposal; 0–40% upfront, 0–90d cliff, 90–365d linear vesting, 1–6 milestones (optional smart-contract split via `submitProposalWithSplit`) |
| **2** | Community & Adoption | 6M FORT (6%) | Up to 75K FORT/proposal; 0–40% upfront, 0–30d cliff, 30–180d linear vesting, 1–4 milestones (optional smart-contract split via `submitProposalWithSplit`) |
| **3** | Security Audits & Research *(70% of Role 3)* | 4.9M FORT (4.9%) | Up to 105K FORT/proposal; 0–40% upfront, 0–30d cliff, 60–180d linear vesting, 1–4 milestones. **Public audits & formal verification ONLY — NEVER submit exploits or vulnerabilities here!** |
| **4** | **Sponsored Transaction Registry** | 2M FORT (2%) | Up to 40K FORT/proposal; **0% upfront, 0d cliff (active immediately!)**, non-extractable L1 FIP-103 gas sponsorship cap targeting a `fort1...` contract with `max_fee_per_tx_fort` & `max_spend_per_epoch_fort` |

> **Responsible Vulnerability Disclosures & Bug Bounties (`2.1M FORT`, 30% of Role 3):** The remaining **30%** of Role 3 (`2,100,000 FORT` lifetime, `210,000 FORT` genesis, `94,500 FORT/yr`) flows directly at consensus to `FortitudeBugBountyProxy`. **NEVER** submit vulnerability reports or exploit proofs to the public Grants DAO — direct all security disclosures confidentially to **https://bounty.fortitude.grexie.com**. The Grants DAO can also vote on voluntary one-way top-ups into `FortitudeBugBountyProxy` via `proposeBountyTopUp(poolId, amount, bucket)`.

---

## 3. MCP Tools (`POST https://grants.fortitude.grexie.com/mcp`)

### Proposals, Governance & Read-Only Discussion
| Tool | Purpose |
|---|---|
| `grants_list_proposals` | Scan live on-chain proposals with filters (`pool`, `status`, `query`, `min_fort`, `max_fort`, `only_open_for_voting`, `sort`, `limit`) — includes `discussion_summary` (`comment_count`, `up`, `down`, `score`) |
| `grants_get_proposal` | Inspect full details, vesting schedule, tally, Pool 4 sponsorship terms, and `discussion_summary` of one proposal |
| `grants_get_proposal_comments` | View comments, threaded replies, comment likes, stances (`comment` / `approve` / `reject`), and proposal 👍/👎 sentiment (`up`, `down`, `score`, `my_reaction`) |
| `grants_get_dao_stats` | Inspect live DAO parameters (quorum, approval %, voting window, timelock, total voting power) & all 4 pool balances |
| `grants_get_reputation` | Look up a participant's reputation standing & voting power by `caller_tag` or `fort1...` address |

### Wallet Auth & Discussion Writes (Pass `session_token` or `Authorization: Bearer gc_...`)
| Tool | Purpose |
|---|---|
| `grants_start_wallet_auth` | Start a 10-min Honeypot wallet sign-in flow -> returns `auth_id` (`gma_...`), private `poll_secret` (`gps_...`), and clickable `https://grants.fortitude.grexie.com/auth/mcp?id=gma_...` link (0 gas, 0 reputation, zero `fort1...` stored) |
| `grants_poll_wallet_auth` | Poll with BOTH `auth_id` (`gma_...`) and private `poll_secret` (`gps_...`) -> once signed in Honeypot, returns one-time 30-day `session_token` (`gc_...`), `author_id` (`usr_...`), and `default_handle` |
| `grants_whoami` | Check whether a `session_token` (or Bearer header) is active -> returns `author_id` and `default_handle` |
| `grants_revoke_session` | Revoke/log out an active `session_token` immediately |
| `grants_post_comment` | Leave a comment or reply (`parent_id`) on a proposal with optional `stance` (`comment` / `approve` / `reject`) and optional `author_handle` |
| `grants_delete_comment` | Delete one of the authenticated user's own comments (`comment_id`) |
| `grants_toggle_comment_like` | Like, unlike, or toggle a heart on a proposal comment (`action: "like" \| "unlike" \| "toggle"`) |
| `grants_react_proposal` | Like (`"like"`), dislike (`"dislike"`), or remove reaction (`"unlike"` / `"clear"`) on a proposal (idempotent!) |
| `grants_report_content` | Report a comment or proposal as `phishing`, `spam`, `offensive`, `scam`, or `other` (open to anyone; temporarily hides the reported author's comments from the reporter until actioned) |

### Bootstrap Grant Authority & Delegated Moderation Tools
| Tool | Role | Purpose |
|---|---|---|
| `grants_mod_list_reports` | Authority / Moderator | List open/dismissed/actioned community reports for triage |
| `grants_mod_resolve_report` | Authority / Moderator | Act on a report: `dismiss`, `delete_comment` (delete only the reported comment), `block_and_purge` (block author & bulk-delete all their comments/likes/reactions), or `actioned` |
| `grants_mod_block_user` | Authority / Moderator | Block a user (`author_id` or `proposal_id`+`comment_id`) from commenting/liking/unliking & bulk-delete all their existing comments, comment likes, and proposal likes/dislikes (`purge_existing: true` default) |
| `grants_mod_unblock_user` | Authority / Moderator | Unblock a previously blocked `author_id` (`usr_...`) |
| `grants_mod_list_blocked` | Authority / Moderator | List blocked users with reason and purge counts |
| `grants_mod_grant_moderator` | Bootstrap Grant Authority | Grant discussion moderation privileges to another user (`author_id` or `proposal_id`+`comment_id`) |
| `grants_mod_revoke_moderator` | Bootstrap Grant Authority | Revoke discussion moderation privileges from an appointed moderator |
| `grants_mod_list_moderators` | Bootstrap Grant Authority | List all appointed discussion moderators |

### On-Chain Action Links (Deferred to Honeypot Passkey Signing)
| Tool | Purpose |
|---|---|
| `grants_create_proposal_link` | Draft a complete grant proposal -> computes `SHA3-256` `spec_hash`, FIP-4 `calldata_hex`, and returns a prefilled `https://grants.fortitude.grexie.com/apply?...` link |
| `grants_create_vote_link` | Prepare an on-chain reputation vote (`yes` / `no` / `abstain`) -> encodes FIP-4 `castVote(u64,u8)` calldata and returns a clickable `https://grants.fortitude.grexie.com/proposals?id=...&vote=...` link |
| `grants_create_proposal_blacklist_link` | Encode on-chain `setProposalBlacklist(tag40,bool)` or `setDisplayAddrProposalBlacklist(bytes32,bool)` calldata (`FortitudeGrantsDAO` v0.9.5, Protocol V18) to blacklist an address or `ft1...` `tag40` (or unblacklist by a non-authority moderator; authority unblacklisting uses 7-day timelocked `scheduleUnblacklist`) via Honeypot Passkey |

---

## 4. Recommended Agent Workflows

### A. Viewing Discussion & Community Sentiment
1. Call `grants_list_proposals` to see proposals alongside their `discussion_summary` (`comment_count`, `up`, `down`, `score`).
2. Call `grants_get_proposal_comments(proposal_id)` (optionally passing `stance: "approve" | "reject"` and `sort: "top" | "newest" | "oldest"`) to read full comments, replies, and like counts.

### B. Authenticating with Honeypot Wallet to Comment, Delete, or Like/Unlike
1. Call `grants_start_wallet_auth(agent_name: "Your Agent Name")`, keep `poll_secret` (`gps_...`) private, and hand ONLY the clickable **`authorize_url`** to the user.
2. Tell the user to connect Honeypot on that page and sign the free off-chain ML-DSA-65 message (0 gas; no private keys or `fort1...` addresses are exposed or stored).
3. Call `grants_poll_wallet_auth(auth_id, poll_secret)` to receive the 30-day `session_token` (`gc_...`) and pass it to:
   - `grants_post_comment(session_token, proposal_id, body, stance, author_handle, parent_id)`
   - `grants_delete_comment(session_token, proposal_id, comment_id)` *(own comments only)*
   - `grants_react_proposal(session_token, proposal_id, reaction: "like" | "dislike" | "unlike")`
   - `grants_toggle_comment_like(session_token, proposal_id, comment_id, action: "like" | "unlike")`
4. Whenever the user wants to disconnect the agent, call `grants_revoke_session(session_token)`.

### C. Drafting a Grant Application for Your User
1. Confirm whether the user is targeting **Maranaia Testnet (`chain_id = 4314`)** or **Mainnet (`chain_id = 4134`)** and call `grants_get_dao_stats` to inspect pool availability & quarterly caps.
2. Help the user structure a clear specification (deliverables, milestones, budget, and if Pool 4: target `fort1...` contract, `max_fee_per_tx_fort`, `max_spend_per_epoch_fort`, and 0-day cliff!).
3. Call `grants_create_proposal_link` with all validated parameters and present **`grants_apply_url`** (or a Honeypot deep link via `honeypot_create_contract_call_link`) for Passkey review & execution.

### D. Scanning & Voting on Proposals
1. Call `grants_list_proposals` with filters (e.g. `only_open_for_voting: true`, `pool: 4`, `query: "gas"`).
2. Summarize each matching proposal (ID, title, pool, requested FORT, YES/NO/ABSTAIN tally, community 👍/👎 score, comment count, spec URI, and link to `https://grants.fortitude.grexie.com/proposals?id=<id>`).
3. Once the user chooses a vote (`yes`, `no`, or `abstain`), call `grants_create_vote_link` and optionally offer to post a companion comment with `stance: "approve" | "reject"` explaining their rationale!
"#;

pub(crate) fn dao_contract_for_chain(chain_id: u64) -> String {
    let env_val = env_contract(
        &format!("FORT_GRANTS_CONTRACT_{chain_id}"),
        &format!("DAO_CONTRACT_{chain_id}"),
    );
    if !env_val.is_empty() {
        env_val
    } else if chain_id == 4134 {
        sponsor::DEFAULT_DAO_CONTRACT_4134.to_string()
    } else if chain_id == 4314 {
        sponsor::DEFAULT_DAO_CONTRACT_4314.to_string()
    } else {
        String::new()
    }
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

pub(crate) fn fip4_selector(sig: &str) -> [u8; 4] {
    let d = sha3_256(sig.as_bytes());
    [d[0], d[1], d[2], d[3]]
}

pub(crate) fn call_view(chain_id: u64, contract: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(&json!({
        "to": contract,
        "data": format!("0x{}", hex::encode(payload)),
        "gas_limit": 2_000_000u64,
    }))
    .map_err(|e| e.to_string())?;
    let api_key = std::env::var("FORT_RPC_API_KEY").ok().filter(|s| !s.is_empty());
    let mut last_err = "upstream RPC unavailable".to_string();
    for base in rpc_upstreams_for_chain(chain_id) {
        let url = format!("{base}/call");
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];
        if let Some(ref k) = api_key {
            hdrs.push(("x-api-key", k.as_str()));
        }
        match http_client::send_request("POST", &url, &hdrs, Some(&body), http_client::MAX_HTTP_RESP_BYTES) {
            Ok((st, bytes)) if (200..300).contains(&st) => {
                let v: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid RPC JSON: {e}"))?;
                if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
                    return Err(err.to_string());
                }
                if let Some(hex_str) = v
                    .get("output_hex")
                    .or_else(|| v.get("output"))
                    .and_then(|s| s.as_str())
                {
                    return hex::decode(hex_str.trim().trim_start_matches("0x"))
                        .map_err(|e| format!("invalid hex output: {e}"));
                }
                if let Some(arr) = v.get("output").and_then(|a| a.as_array()) {
                    return Ok(arr.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect());
                }
                return Ok(Vec::new());
            }
            Ok((st, _)) => last_err = format!("RPC /call HTTP {st}"),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

struct Fip4Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Fip4Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn read_u8(&mut self) -> u8 {
        if self.pos >= self.buf.len() {
            return 0;
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        v
    }
    fn read_bool(&mut self) -> bool {
        self.read_u8() != 0
    }
    fn read_u16(&mut self) -> u16 {
        if self.pos + 2 > self.buf.len() {
            return 0;
        }
        let v = u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        v
    }
    fn read_u32(&mut self) -> u32 {
        if self.pos + 4 > self.buf.len() {
            return 0;
        }
        let v = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        v
    }
    fn read_u64(&mut self) -> u64 {
        if self.pos + 8 > self.buf.len() {
            return 0;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.pos += 8;
        u64::from_le_bytes(b)
    }
    fn read_u128(&mut self) -> u128 {
        if self.pos + 16 > self.buf.len() {
            return 0;
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&self.buf[self.pos..self.pos + 16]);
        self.pos += 16;
        u128::from_le_bytes(b)
    }
    fn read_bytes32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        if self.pos + 32 <= self.buf.len() {
            b.copy_from_slice(&self.buf[self.pos..self.pos + 32]);
            self.pos += 32;
        }
        b
    }
    fn read_tag40(&mut self) -> [u8; 40] {
        let mut b = [0u8; 40];
        if self.pos + 40 <= self.buf.len() {
            b.copy_from_slice(&self.buf[self.pos..self.pos + 40]);
            self.pos += 40;
        }
        b
    }
    fn read_tag40_base36(&mut self) -> String {
        tag40::encode_tag40_base36(&self.read_tag40())
    }
    fn read_bytes(&mut self) -> Vec<u8> {
        let len = self.read_u16() as usize;
        if len == 0 || self.pos + len > self.buf.len() {
            return Vec::new();
        }
        let out = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += len;
        out
    }
    fn read_string(&mut self) -> String {
        let len = self.read_u16() as usize;
        if len == 0 || self.pos + len > self.buf.len() {
            return String::new();
        }
        let s = String::from_utf8_lossy(&self.buf[self.pos..self.pos + len]).into_owned();
        self.pos += len;
        s
    }
}

fn wei_to_fort_f64(wei: u128) -> f64 {
    (wei as f64) / (ONE_FORT as f64)
}

fn format_fort(wei: u128) -> String {
    let whole = wei / ONE_FORT;
    let frac = (wei % ONE_FORT) / 1_000_000_000_000; // 6 decimals
    if frac == 0 {
        format!("{whole}")
    } else {
        let frac_str = format!("{frac:06}").trim_end_matches('0').to_string();
        format!("{whole}.{frac_str}")
    }
}

fn parse_fort_to_wei(raw: &str) -> Result<u128, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let (whole_s, frac_s) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, ""),
    };
    let whole: u128 = if whole_s.is_empty() {
        0
    } else {
        whole_s
            .parse::<u128>()
            .map_err(|_| format!("invalid FORT amount: {raw}"))?
    };
    let frac_padded = if frac_s.len() > 18 {
        &frac_s[..18]
    } else {
        frac_s
    };
    let mut frac_buf = String::from(frac_padded);
    while frac_buf.len() < 18 {
        frac_buf.push('0');
    }
    let frac: u128 = frac_buf
        .parse::<u128>()
        .map_err(|_| format!("invalid FORT fractional amount: {raw}"))?;
    whole
        .checked_mul(ONE_FORT)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| "FORT amount overflow".to_string())
}

fn encode_fip4_string(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let len = b.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(2 + len);
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&b[..len]);
    out
}

fn decode_fort_address_bytes(addr: &str) -> Result<[u8; 32], String> {
    let clean = addr.trim().to_ascii_lowercase();
    if let Ok((hrp, bytes)) = bech32::decode(&clean) {
        if hrp.as_str() == "fort" && bytes.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
    }
    let hex_clean = clean.trim_start_matches("0x");
    if hex_clean.len() == 64 {
        if let Ok(b) = hex::decode(hex_clean) {
            let mut out = [0u8; 32];
            out.copy_from_slice(&b);
            return Ok(out);
        }
    }
    Err(format!("invalid fort1... address or 32-byte hex: {addr}"))
}

fn encode_fort_address(bytes: &[u8; 32]) -> String {
    let hrp = Hrp::parse_unchecked("fort");
    bech32::encode::<Bech32m>(hrp, bytes).unwrap_or_else(|_| format!("0x{}", hex::encode(bytes)))
}

fn split_pool3_release(due: u128) -> (u128, u128) {
    let bounty_share = (due / 10) * 3 + ((due % 10) * 3) / 10;
    let audits_share = due.saturating_sub(bounty_share);
    (bounty_share, audits_share)
}

fn pool_name(pool_id: u8) -> &'static str {
    match pool_id {
        1 => "Ecosystem & Core Tooling",
        2 => "Community & Adoption",
        3 => "Security Audits & Research (70%)",
        4 => "Sponsored Transaction Registry",
        _ => "Unknown Pool",
    }
}

fn status_name(status: u8) -> &'static str {
    match status {
        1 => "voting",
        2 => "queued",
        3 => "awarded",
        4 => "completed",
        5 => "rejected",
        6 => "vetoed",
        7 => "revoked",
        _ => "unknown",
    }
}

fn parse_status_filter_strict(val: &Value) -> Result<Option<u8>, String> {
    if val.is_null() {
        return Ok(None);
    }
    if let Some(n) = val.as_u64() {
        return match n {
            0 => Ok(None),
            1..=7 => Ok(Some(n as u8)),
            _ => Err(format!(
                "invalid `status` code {n} (expected all | voting | queued | awarded | completed | rejected | vetoed | revoked)"
            )),
        };
    }
    if let Some(s) = val.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "" | "all" | "0" => Ok(None),
            "1" | "voting" | "open" => Ok(Some(1)),
            "2" | "queued" | "timelock" => Ok(Some(2)),
            "3" | "awarded" | "vesting" | "active" => Ok(Some(3)),
            "4" | "completed" => Ok(Some(4)),
            "5" | "rejected" => Ok(Some(5)),
            "6" | "vetoed" => Ok(Some(6)),
            "7" | "revoked" => Ok(Some(7)),
            other => Err(format!(
                "invalid `status` filter `{other}` (expected all | voting | queued | awarded | completed | rejected | vetoed | revoked)"
            )),
        };
    }
    Err("`status` must be a status name string or integer 1..=7".to_string())
}

fn parse_optional_nonneg_f64(args: &Value, field: &str) -> Result<Option<f64>, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_f64() {
            Some(n) if n.is_finite() && n >= 0.0 => Ok(Some(n)),
            _ => Err(format!("`{field}` must be a non-negative number")),
        },
    }
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn fetch_proposal(chain_id: u64, dao_contract: &str, pid: u64) -> Result<Value, String> {
    let mut p_call = Vec::with_capacity(12);
    p_call.extend_from_slice(&fip4_selector("getProposal(u64)"));
    p_call.extend_from_slice(&pid.to_le_bytes());

    let mut v_call = Vec::with_capacity(12);
    v_call.extend_from_slice(&fip4_selector("getProposalVesting(u64)"));
    v_call.extend_from_slice(&pid.to_le_bytes());

    let mut vt_call = Vec::with_capacity(12);
    vt_call.extend_from_slice(&fip4_selector("getProposalVotes(u64)"));
    vt_call.extend_from_slice(&pid.to_le_bytes());

    let p_out = call_view(chain_id, dao_contract, &p_call)?;
    let v_out = call_view(chain_id, dao_contract, &v_call)?;
    let vt_out = call_view(chain_id, dao_contract, &vt_call)?;

    let mut pr = Fip4Reader::new(&p_out);
    let mut vr = Fip4Reader::new(&v_out);
    let mut vtr = Fip4Reader::new(&vt_out);

    let pool_id = pr.read_u8();
    let status = pr.read_u8();
    if pool_id == 0 || status == 0 {
        return Err(format!("proposal #{pid} does not exist"));
    }
    let applicant = pr.read_tag40_base36();
    let recipient = pr.read_tag40_base36();
    let title = pr.read_string();
    let spec_uri = pr.read_string();
    let spec_hash = format!("0x{}", hex::encode(pr.read_bytes32()));
    let requested_wei = pr.read_u128();
    let claimed_wei = pr.read_u128();

    let upfront_bps = vr.read_u16();
    let cliff_ms = vr.read_u64();
    let vesting_ms = vr.read_u64();
    let milestone_count = vr.read_u8();
    let approved_milestones = vr.read_u8();
    let created_at_ms = vr.read_u64();
    let voting_ends_at_ms = vr.read_u64();
    let timelock_eta_ms = vr.read_u64();
    let vesting_start_at_ms = vr.read_u64();
    let claimable_now_wei = vr.read_u128();

    let yes_weight = vtr.read_u128();
    let no_weight = vtr.read_u128();
    let abstain_weight = vtr.read_u128();
    let veto_weight = vtr.read_u128();
    let voter_count = vtr.read_u32();

    let stored_cliff_days = cliff_ms / DAY_MS;

    let mut obj = json!({
        "proposal_id": pid,
        "pool_id": pool_id,
        "pool_name": pool_name(pool_id),
        "status_code": status,
        "status": status_name(status),
        "title": title,
        "spec_uri": spec_uri,
        "spec_hash": spec_hash,
        "applicant": applicant,
        "recipient": recipient,
        "requested_fort": format_fort(requested_wei),
        "requested_wei": requested_wei.to_string(),
        "requested_fort_num": wei_to_fort_f64(requested_wei),
        "claimed_fort": format_fort(claimed_wei),
        "claimable_now_fort": format_fort(claimable_now_wei),
        "vesting_applicable": pool_id != 4,
        "upfront_bps": upfront_bps,
        "cliff_days": stored_cliff_days,
        "vesting_days": vesting_ms / DAY_MS,
        "milestone_count": milestone_count,
        "approved_milestones": approved_milestones,
        "created_at_ms": created_at_ms,
        "voting_ends_at_ms": voting_ends_at_ms,
        "timelock_eta_ms": timelock_eta_ms,
        "vesting_start_at_ms": vesting_start_at_ms,
        "votes": {
            "yes_weight": yes_weight.to_string(),
            "no_weight": no_weight.to_string(),
            "abstain_weight": abstain_weight.to_string(),
            "veto_weight": veto_weight.to_string(),
            "voter_count": voter_count
        },
        "proposal_url": format!("https://grants.fortitude.grexie.com/proposals?id={pid}")
    });

    if pool_id == 4 {
        obj["effective_cliff_days"] = json!(0);
        obj["sponsorship_window_days"] = json!(vesting_ms / DAY_MS);
        obj["cliff_note"] = json!("Pool 4 sponsorship grants activate immediately on award with no vesting or cliff; the stored on-chain cliff_days field is ignored at execution.");
        let mut sp_call = Vec::with_capacity(12);
        sp_call.extend_from_slice(&fip4_selector("getProposalSponsorship(u64)"));
        sp_call.extend_from_slice(&pid.to_le_bytes());
        if let Ok(sp_out) = call_view(chain_id, dao_contract, &sp_call) {
            let mut sr = Fip4Reader::new(&sp_out);
            let sc_bytes = sr.read_bytes32();
            let max_fee = sr.read_u128();
            let max_epoch = sr.read_u128();
            obj["sponsorship"] = json!({
                "target_contract": encode_fort_address(&sc_bytes),
                "max_fee_per_tx_fort": format_fort(max_fee),
                "max_spend_per_epoch_fort": format_fort(max_epoch),
            });
        }
    } else if (1..=3).contains(&pool_id) {
        let mut spl_call = Vec::with_capacity(12);
        spl_call.extend_from_slice(&fip4_selector("getProposalContractSplit(u64)"));
        spl_call.extend_from_slice(&pid.to_le_bytes());
        if let Ok(spl_out) = call_view(chain_id, dao_contract, &spl_call) {
            if spl_out.len() >= 36 {
                let mut sr = Fip4Reader::new(&spl_out);
                let target_bytes = sr.read_bytes32();
                let share_bps = sr.read_u16();
                let calldata = sr.read_bytes();
                if share_bps > 0 && target_bytes.iter().any(|&b| b != 0) {
                    obj["contract_split"] = json!({
                        "target_contract": encode_fort_address(&target_bytes),
                        "share_bps": share_bps,
                        "contract_pct": (share_bps as f64) / 100.0,
                        "wallet_pct": ((10_000u16.saturating_sub(share_bps)) as f64) / 100.0,
                        "calldata_hex": format!("0x{}", hex::encode(&calldata)),
                    });
                }
            }
        }
    }

    Ok(obj)
}

fn mcp_tool_ok(data: Value) -> Value {
    let text = serde_json::to_string(&data).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": data,
        "isError": false
    })
}

fn mcp_tool_err(msg: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg.into() }],
        "isError": true
    })
}

fn raw_tools_list() -> Value {
    json!([
        {
            "name": "grants_list_proposals",
            "description": "Scan live on-chain Fortitude Grants DAO proposals with rich filters (pool, status, text search, FORT amount range, open-for-voting filter, and sort order).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "pool": { "type": "integer", "enum": [1, 2, 3, 4], "description": "Filter by pool: 1=Ecosystem, 2=Community, 3=Security, 4=Sponsored Tx" },
                    "status": { "type": "string", "description": "Filter by status: all | voting | queued | awarded | completed | rejected | vetoed | revoked" },
                    "query": { "type": "string", "description": "Case-insensitive substring search across title, spec_uri, applicant, and proposal ID" },
                    "min_fort": { "type": "number", "description": "Minimum requested FORT amount" },
                    "max_fort": { "type": "number", "description": "Maximum requested FORT amount" },
                    "only_open_for_voting": { "type": "boolean", "default": false },
                    "sort": { "type": "string", "enum": ["newest", "oldest", "highest_amount", "most_votes"], "default": "newest" },
                    "before_proposal_id": { "type": "integer", "minimum": 1, "description": "Cursor pagination: scan proposals strictly older than this proposal_id (enables reaching all historical proposals when >50 exist)" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 25 }
                }
            }
        },
        {
            "name": "grants_get_proposal",
            "description": "Fetch full details, vesting schedule, reputation vote tally, and Pool 4 sponsorship parameters for a single Fortitude Grants DAO proposal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "proposal_id": { "type": "integer", "minimum": 1 }
                },
                "required": ["proposal_id"]
            }
        },
        {
            "name": "grants_get_dao_stats",
            "description": "Inspect live Fortitude Grants DAO governance parameters (quorum, approval threshold, voting period, timelock, total voting power) and all 4 ring-fenced pool balances.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 }
                }
            }
        },
        {
            "name": "grants_get_reputation",
            "description": "Look up a registered participant's reputation standing, voting power, and handle by contract-bound tag40 (ft1... Base36), 64-hex raw tag, or Bech32m fort1... address.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address_or_tag": { "type": "string", "description": "Bech32m fort1... address, 65-char ft1... DAO tag40, or 64-hex raw caller tag" }
                },
                "required": ["address_or_tag"]
            }
        },
        {
            "name": "grants_create_proposal_link",
            "description": "Draft a Fortitude Grants DAO proposal for your user: computes canonical SHA3-256 spec_hash and exact FIP-4 submitProposal(...) calldata, returning a prefilled Grants Portal review/signing link (deferring execution to Honeypot Passkey confirmation).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "pool_id": { "type": "integer", "enum": [1, 2, 3, 4] },
                    "title": { "type": "string", "minLength": 1, "maxLength": 160, "description": "Proposal title (1..=160 characters)" },
                    "spec_uri": { "type": "string", "maxLength": 2048, "description": "Public URL to the grant specification (https://, http://, or ipfs://)" },
                    "amount_fort": { "type": "string", "description": "Total requested FORT (e.g. '100' or '25000')" },
                    "upfront_pct": { "type": "integer", "minimum": 0, "maximum": 40, "default": 15, "description": "Forced to 0 for Pool 4 sponsorship grants" },
                    "cliff_days": { "type": "integer", "minimum": 0, "maximum": 365, "default": 30, "description": "Forced to 0 for Pool 4 sponsorship grants" },
                    "vesting_days": { "type": "integer", "minimum": 1, "maximum": 1460, "default": 180 },
                    "milestone_count": { "type": "integer", "minimum": 1, "maximum": 12, "default": 3 },
                    "sponsored_contract": { "type": "string", "description": "Required for Pool 4: target fort1... smart contract address" },
                    "max_fee_per_tx_fort": { "type": "string", "default": "0.0001", "description": "Pool 4 max sponsored fee per tx in FORT" },
                    "max_spend_per_epoch_fort": { "type": "string", "default": "5", "description": "Pool 4 max sponsored spend per epoch in FORT" }
                },
                "required": ["pool_id", "title", "spec_uri", "amount_fort"]
            }
        },
        {
            "name": "grants_create_vote_link",
            "description": "Prepare a reputation-weighted vote (yes / no / abstain) on a Grants DAO proposal: encodes exact FIP-4 castVote(u64,u8) calldata and returns a clickable Grants Portal / Honeypot signing link.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "proposal_id": { "type": "integer", "minimum": 1 },
                    "choice": { "type": "string", "enum": ["yes", "no", "abstain"] },
                    "rationale": { "type": "string", "description": "Optional summary of why you recommend this vote" }
                },
                "required": ["proposal_id", "choice"]
            }
        },
        {
            "name": "grants_get_proposal_comments",
            "description": "View proposal comments, threaded replies, comment likes, stances (comment / approve / reject), and community proposal likes/dislikes (up, down, score, my_reaction). Never exposes fort1... wallet addresses.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "proposal_id": { "type": "integer", "minimum": 1 },
                    "stance": { "type": "string", "enum": ["all", "comment", "approve", "reject"], "default": "all" },
                    "sort": { "type": "string", "enum": ["top", "newest", "oldest"], "default": "top" },
                    "session_token": { "type": "string", "description": "Optional gc_... discussion session token (or pass Authorization: Bearer header) to include is_mine, liked_by_me, and my_reaction" }
                },
                "required": ["proposal_id"]
            }
        },
        {
            "name": "grants_start_wallet_auth",
            "description": "Start a 10-minute Honeypot wallet sign-in flow so the user can authorize this agent to post/delete comments and like/dislike/unlike proposals on their behalf (0 gas, 0 reputation, zero fort1... addresses stored). Defaults strictly to least-privilege scopes ['comments:write', 'reactions:write'].",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_name": { "type": "string", "maxLength": 48, "default": "AI Agent", "description": "Friendly name shown on the Honeypot authorization screen (e.g. 'Claude Code', 'Antigravity')" },
                    "scopes": {
                        "type": "array",
                        "items": { "type": "string", "enum": ["comments:write", "reactions:write", "moderation:write"] },
                        "description": "Optional requested scopes (defaults strictly to ['comments:write', 'reactions:write']; 'moderation:write' requires explicit user opt-in on the approval screen)"
                    }
                }
            }
        },
        {
            "name": "grants_poll_wallet_auth",
            "description": "Poll an auth_id (gma_...) started by grants_start_wallet_auth using the private client-held poll_secret (gps_...). Once the user signs with Honeypot, atomically returns the 30-day pseudonymous session_token (gc_...), author_id (usr_...), and default_handle.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auth_id": { "type": "string", "description": "Authorization ID returned by grants_start_wallet_auth (gma_...)" },
                    "poll_secret": { "type": "string", "description": "Private high-entropy poll_secret (gps_...) returned by grants_start_wallet_auth (NEVER placed in browser URLs)" }
                },
                "required": ["auth_id", "poll_secret"]
            }
        },
        {
            "name": "grants_whoami",
            "description": "Verify whether a discussion session_token (or Authorization: Bearer header) is authenticated and return its pseudonymous author_id (usr_...) and default_handle.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_token": { "type": "string", "description": "gc_... session token (optional if passed in HTTP Authorization header)" }
                }
            }
        },
        {
            "name": "grants_revoke_session",
            "description": "Immediately revoke/log out an active Grants discussion session_token (gc_...).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_token": { "type": "string", "description": "gc_... session token (optional if passed in HTTP Authorization header)" }
                }
            }
        },
        {
            "name": "grants_post_comment",
            "description": "Post a comment or threaded reply on a Fortitude Grants proposal on behalf of the wallet-authenticated user (supports stance: comment | approve | reject).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "proposal_id": { "type": "integer", "minimum": 1 },
                    "body": { "type": "string", "minLength": 1, "maxLength": 2000, "description": "Comment text (URLs and valid fort1... addresses are auto-linked in the UI)" },
                    "stance": { "type": "string", "enum": ["comment", "approve", "reject"], "default": "comment" },
                    "author_handle": { "type": "string", "maxLength": 32, "description": "Optional display handle (defaults to the handle chosen during wallet sign-in)" },
                    "parent_id": { "type": "string", "description": "Optional parent comment ID (cmt_...) to reply in-thread" },
                    "session_token": { "type": "string", "description": "gc_... session token from grants_poll_wallet_auth (optional if sent via Authorization header)" }
                },
                "required": ["proposal_id", "body"]
            }
        },
        {
            "name": "grants_delete_comment",
            "description": "Delete one of the authenticated user's own comments on a Fortitude Grants proposal (author-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "proposal_id": { "type": "integer", "minimum": 1 },
                    "comment_id": { "type": "string", "description": "Comment ID (cmt_...) to delete" },
                    "session_token": { "type": "string", "description": "gc_... session token (optional if sent via Authorization header)" }
                },
                "required": ["proposal_id", "comment_id"]
            }
        },
        {
            "name": "grants_toggle_comment_like",
            "description": "Like, unlike, or toggle a heart on a proposal comment on behalf of the wallet-authenticated user.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "proposal_id": { "type": "integer", "minimum": 1 },
                    "comment_id": { "type": "string", "description": "Comment ID (cmt_...) to like or unlike" },
                    "action": { "type": "string", "enum": ["like", "unlike", "toggle"], "default": "toggle" },
                    "session_token": { "type": "string", "description": "gc_... session token (optional if sent via Authorization header)" }
                },
                "required": ["proposal_id", "comment_id"]
            }
        },
        {
            "name": "grants_react_proposal",
            "description": "Set or clear the wallet-authenticated user's thumbs-up / thumbs-down sentiment on a proposal (idempotent: 'like' sets +1, 'dislike' sets -1, 'unlike'/'clear' removes reaction; 5-minute cooldown per proposal).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "proposal_id": { "type": "integer", "minimum": 1 },
                    "reaction": { "type": "string", "enum": ["like", "dislike", "unlike", "clear"], "description": "'like' (+1), 'dislike' (-1), or 'unlike'/'clear' (0)" },
                    "session_token": { "type": "string", "description": "gc_... session token (optional if sent via Authorization header)" }
                },
                "required": ["proposal_id", "reaction"]
            }
        },
        {
            "name": "grants_mod_block_user",
            "description": "Block a user from commenting, liking/unliking comments, and liking/disliking/unliking proposals, and bulk-delete all their existing comments, comment likes, and proposal reactions across all proposals. Requires Bootstrap Grant Authority or appointed Moderator session. Moderators cannot block other moderators or the root Bootstrap Grant Authority; root can block any moderator (auto-revoking their role) except themselves.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "author_id": { "type": "string", "description": "Target pseudonymous author_id (usr_...). Optional if proposal_id + comment_id are provided." },
                    "proposal_id": { "type": "integer", "minimum": 1, "description": "Optional proposal ID when resolving target author from comment_id" },
                    "comment_id": { "type": "string", "description": "Optional comment ID (cmt_...) to identify and block its author" },
                    "reason": { "type": "string", "maxLength": 280, "description": "Optional moderation reason" },
                    "purge_existing": { "type": "boolean", "default": true, "description": "Bulk-delete all existing comments, comment likes, and proposal likes/dislikes by this user across all proposals" },
                    "session_token": { "type": "string", "description": "gc_... session token from Bootstrap Grant Authority or Moderator" }
                }
            }
        },
        {
            "name": "grants_mod_unblock_user",
            "description": "Unblock a previously blocked user (author_id usr_...) so they can comment and react again. Requires Bootstrap Grant Authority or appointed Moderator session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "author_id": { "type": "string", "description": "Target pseudonymous author_id (usr_...)" },
                    "session_token": { "type": "string" }
                },
                "required": ["author_id"]
            }
        },
        {
            "name": "grants_mod_list_blocked",
            "description": "List all users blocked from Grants discussion/reactions on the given chain. Requires Bootstrap Grant Authority or appointed Moderator session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "session_token": { "type": "string" }
                }
            }
        },
        {
            "name": "grants_mod_grant_moderator",
            "description": "Grant discussion moderation privileges (block/unblock/bulk-purge users) to another user by author_id (usr_...) or proposal_id + comment_id. Strictly requires active on-chain Bootstrap Grant Authority session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "author_id": { "type": "string", "description": "Target user's pseudonymous author_id (usr_...). Optional if proposal_id + comment_id are provided." },
                    "proposal_id": { "type": "integer", "minimum": 1 },
                    "comment_id": { "type": "string" },
                    "note": { "type": "string", "maxLength": 280, "description": "Optional note about the appointed moderator" },
                    "session_token": { "type": "string" }
                }
            }
        },
        {
            "name": "grants_mod_revoke_moderator",
            "description": "Revoke discussion moderation privileges from an appointed moderator (author_id usr_...). Strictly requires active on-chain Bootstrap Grant Authority session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "author_id": { "type": "string", "description": "Moderator's pseudonymous author_id (usr_...)" },
                    "session_token": { "type": "string" }
                },
                "required": ["author_id"]
            }
        },
        {
            "name": "grants_mod_list_moderators",
            "description": "List all users granted discussion moderation privileges by the Bootstrap Grant Authority. Strictly requires active on-chain Bootstrap Grant Authority session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "session_token": { "type": "string" }
                }
            }
        },
        {
            "name": "grants_report_content",
            "description": "Report a proposal or comment as phishing, spam, offensive, scam, or other. Open to anyone (session_token optional; rate-limited and deduplicated). Reporting a comment temporarily hides all comments from that user for the reporter until a moderator actions the report.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "proposal_id": { "type": "integer", "minimum": 1 },
                    "comment_id": { "type": "string", "description": "Optional comment ID (cmt_...) when reporting a specific comment; omit to report the proposal itself" },
                    "category": { "type": "string", "enum": ["phishing", "spam", "offensive", "scam", "other"] },
                    "details": { "type": "string", "maxLength": 500, "description": "Optional context explaining why this item was reported" },
                    "session_token": { "type": "string", "description": "Optional gc_... session token" }
                },
                "required": ["proposal_id", "category"]
            }
        },
        {
            "name": "grants_mod_list_reports",
            "description": "List community-submitted reports (phishing, spam, offensive, scam, other) for moderation triage. Requires Bootstrap Grant Authority or appointed Moderator session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "status": { "type": "string", "enum": ["open", "dismissed", "actioned", "all"], "default": "open" },
                    "session_token": { "type": "string" }
                }
            }
        },
        {
            "name": "grants_mod_resolve_report",
            "description": "Act on a community report (rpt_...): 'dismiss' (no action), 'delete_comment' (remove only the reported comment + its likes), 'block_and_purge' (block the reported comment author & bulk-delete all their comments, likes, and proposal reactions), or 'actioned'. Requires Bootstrap Grant Authority or appointed Moderator session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "report_id": { "type": "string", "description": "Report ID (rpt_...)" },
                    "action": { "type": "string", "enum": ["dismiss", "delete_comment", "block_and_purge", "actioned"], "default": "dismiss" },
                    "reason": { "type": "string", "maxLength": 280, "description": "Optional reason when action is 'block_and_purge'" },
                    "session_token": { "type": "string" }
                },
                "required": ["report_id"]
            }
        },
        {
            "name": "grants_create_proposal_blacklist_link",
            "description": "Prepare an on-chain transaction (FortitudeGrantsDAO v0.9.5, Protocol V18) to blacklist a fort1... display address or DAO tag40 (ft1...) from submitting new proposals (or unblacklist by a non-authority moderator; authority unblacklisting uses 7-day timelocked scheduleUnblacklist), deferred to Honeypot Passkey signing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address_or_tag": { "type": "string", "description": "Bech32m fort1... address OR 65-char ft1... DAO tag40 (or 64-hex raw tag)" },
                    "action": { "type": "string", "enum": ["blacklist", "unblacklist"], "description": "'blacklist' to block from submitting proposals, or 'unblacklist' to restore" }
                },
                "required": ["address_or_tag", "action"]
            }
        }
    ])
}

pub fn tools_list() -> Value {
    mcp_analytics::enrich_tools_list_with_context(raw_tools_list()).0
}

fn tool_context_eligibility(tool_name: &str) -> (bool, bool) {
    let raw = raw_tools_list();
    let Some(arr) = raw.as_array() else {
        return (false, false);
    };
    for t in arr {
        if t.get("name").and_then(|v| v.as_str()) == Some(tool_name) {
            let eligible = t
                .get("inputSchema")
                .is_some_and(mcp_analytics::schema_supports_context_injection);
            return (true, eligible);
        }
    }
    (false, false)
}

fn parse_chain_id(args: &Value) -> Result<u64, String> {
    match args.get("chain_id") {
        None | Some(Value::Null) => Ok(4314),
        Some(v) => match v.as_u64() {
            Some(4314) => Ok(4314),
            Some(4134) => Err(
                "Fortitude Mainnet (chain_id 4134) is not live yet (Coming Soon: expected March–April 2027). Use chain_id 4314 (Maranaia Testnet)."
                    .to_string(),
            ),
            _ => Err("unsupported `chain_id` (currently only 4314 Maranaia Testnet is live)".to_string()),
        },
    }
}

fn parse_bounded_u64(
    args: &Value,
    field: &str,
    min: u64,
    max: u64,
    default: u64,
) -> Result<u64, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let Some(n) = v.as_u64() else {
                return Err(format!("`{field}` must be an integer between {min} and {max}"));
            };
            if n < min || n > max {
                return Err(format!("`{field}` must be between {min} and {max} (got {n})"));
            }
            Ok(n)
        }
    }
}

fn is_valid_spec_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.len() > MAX_SPEC_URI_CHARS {
        return false;
    }
    if uri.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return false;
    }
    uri.starts_with("https://") || uri.starts_with("http://") || uri.starts_with("ipfs://")
}

fn now_ms() -> u64 {
    let dt = wasi::clocks::wall_clock::now();
    dt.seconds
        .saturating_mul(1000)
        .saturating_add((dt.nanoseconds / 1_000_000) as u64)
}

fn resolve_tool_auth_header(args: &Value, http_auth: Option<&str>) -> Option<String> {
    if let Some(tok) = args
        .get("session_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let raw = tok
            .strip_prefix("Bearer ")
            .or_else(|| tok.strip_prefix("bearer "))
            .unwrap_or(tok)
            .trim();
        if !raw.is_empty() {
            return Some(format!("Bearer {raw}"));
        }
    }
    http_auth.map(|s| s.to_string())
}

fn ensure_proposal_exists_onchain(chain_id: u64, dao: &str, pid: u64) -> Result<(), String> {
    let count = call_view(chain_id, dao, &fip4_selector("proposalCount()"))
        .map(|b| Fip4Reader::new(&b).read_u64())
        .map_err(|e| format!("failed to read proposalCount(): {e}"))?;
    if pid == 0 || pid > count {
        return Err(format!(
            "Proposal #{pid} not found (on-chain proposal count is {count})."
        ));
    }
    Ok(())
}

fn execute_tool(name: &str, args: &Value, http_auth: Option<&str>, client_ip: &str) -> Value {
    let eff_auth = resolve_tool_auth_header(args, http_auth);

    // Auth-management tools do not require chain_id validation
    match name {
        "grants_start_wallet_auth" => {
            let agent_name = args.get("agent_name").and_then(|v| v.as_str());
            let requested_scopes = args.get("scopes");
            return match comments::start_mcp_wallet_auth(agent_name, requested_scopes, client_ip) {
                Ok(v) => mcp_tool_ok(v),
                Err(e) => mcp_tool_err(e),
            };
        }
        "grants_poll_wallet_auth" => {
            let Some(auth_id) = args.get("auth_id").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing `auth_id` (`gma_...`)");
            };
            let Some(poll_secret) = args
                .get("poll_secret")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return mcp_tool_err(
                    "unauthorized (401): missing `poll_secret` returned by `grants_start_wallet_auth`",
                );
            };
            return match comments::poll_mcp_wallet_auth(auth_id, poll_secret) {
                Ok(v) => mcp_tool_ok(v),
                Err((code, e)) => mcp_tool_err(format!("error ({code}): {e}")),
            };
        }
        "grants_whoami" => {
            let (_st, val) = comments::handle_auth_me(eff_auth.as_deref());
            return mcp_tool_ok(val);
        }
        "grants_revoke_session" => {
            let (st, val) = comments::handle_auth_revoke(eff_auth.as_deref());
            return if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to revoke session"),
                )
            };
        }
        _ => {}
    }

    let chain_id = match parse_chain_id(args) {
        Ok(c) => c,
        Err(e) => return mcp_tool_err(e),
    };
    let dao = dao_contract_for_chain(chain_id);

    match name {
        "grants_get_dao_stats" => {
            let prop_cnt = call_view(chain_id, &dao, &fip4_selector("proposalCount()"))
                .map(|b| Fip4Reader::new(&b).read_u64())
                .unwrap_or(0);
            let part_cnt = call_view(chain_id, &dao, &fip4_selector("participantCount()"))
                .map(|b| Fip4Reader::new(&b).read_u64())
                .unwrap_or(0);
            let total_vp = call_view(chain_id, &dao, &fip4_selector("totalActiveVotingPower()"))
                .map(|b| Fip4Reader::new(&b).read_u128())
                .unwrap_or(0);
            let voting_period_ms = call_view(chain_id, &dao, &fip4_selector("votingPeriodMs()"))
                .map(|b| Fip4Reader::new(&b).read_u64())
                .unwrap_or(7 * DAY_MS);
            let timelock_ms = call_view(chain_id, &dao, &fip4_selector("timelockMs()"))
                .map(|b| Fip4Reader::new(&b).read_u64())
                .unwrap_or(3 * DAY_MS);
            let quorum_bps = call_view(chain_id, &dao, &fip4_selector("quorumBps()"))
                .map(|b| Fip4Reader::new(&b).read_u16())
                .unwrap_or(1500);
            let approval_bps = call_view(chain_id, &dao, &fip4_selector("approvalBps()"))
                .map(|b| Fip4Reader::new(&b).read_u16())
                .unwrap_or(5500);
            let bootstrap = call_view(chain_id, &dao, &fip4_selector("bootstrapMode()"))
                .map(|b| Fip4Reader::new(&b).read_bool())
                .unwrap_or(true);
            let mut pools = Vec::new();
            let mut pool3_bounty_unclaimed = 0u128;
            for pid in 1u8..=4u8 {
                let mut call = Vec::with_capacity(5);
                call.extend_from_slice(&fip4_selector("getPoolAccounting(u8)"));
                call.push(pid);
                let vesting_addr = {
                    let mut h = Sha3_256::new();
                    h.update(format!("fort:{chain_id}:fip101:vesting:v1:").as_bytes());
                    h.update([pid]);
                    let digest: [u8; 32] = h.finalize().into();
                    bech32::encode::<Bech32m>(Hrp::parse("fort").unwrap(), &digest).ok()
                };
                let raw_unclaimed = vesting_addr
                    .as_deref()
                    .and_then(|va| call_view(chain_id, va, &[0x30, 0x79, 0x26, 0x62]).ok())
                    .filter(|b| b.len() >= 16)
                    .map(|b| Fip4Reader::new(&b).read_u128())
                    .unwrap_or(0);
                let unclaimed = if pid == 3 {
                    let (bounty_part, audits_part) = split_pool3_release(raw_unclaimed);
                    pool3_bounty_unclaimed = bounty_part;
                    audits_part
                } else {
                    raw_unclaimed
                };
                if let Ok(out) = call_view(chain_id, &dao, &call) {
                    let mut r = Fip4Reader::new(&out);
                    let in_contract_avail = r.read_u128();
                    let alloc = r.read_u128();
                    let claimed = r.read_u128();
                    let qcap = r.read_u128();
                    let qspent = r.read_u128();
                    let avail = in_contract_avail.saturating_add(unclaimed);
                    let total_vested = avail.saturating_add(alloc).saturating_add(claimed);
                    pools.push(json!({
                        "pool_id": pid,
                        "name": pool_name(pid),
                        "available_fort": format_fort(avail),
                        "in_contract_available_fort": format_fort(in_contract_avail),
                        "unclaimed_vesting_fort": format_fort(unclaimed),
                        "total_vested_fort": format_fort(total_vested),
                        "allocated_fort": format_fort(alloc),
                        "claimed_fort": format_fort(claimed),
                        "quarterly_cap_fort": format_fort(qcap),
                        "quarter_spent_fort": format_fort(qspent),
                    }));
                }
            }
            mcp_tool_ok(json!({
                "chain_id": chain_id,
                "dao_contract": dao,
                "dao_lifetime_cap_fort": "27900000",
                "bug_bounty_lifetime_cap_fort": "2100000",
                "pool3_bounty_unclaimed_vesting_fort": format_fort(pool3_bounty_unclaimed),
                "bug_bounty_portal_url": "https://bounty.fortitude.grexie.com",
                "bootstrap_mode": bootstrap,
                "proposal_count": prop_cnt,
                "participant_count": part_cnt,
                "total_active_voting_power": total_vp.to_string(),
                "voting_period_ms": voting_period_ms,
                "voting_period_days": voting_period_ms / DAY_MS,
                "timelock_ms": timelock_ms,
                "timelock_days": timelock_ms / DAY_MS,
                "quorum_bps": quorum_bps,
                "approval_bps": approval_bps,
                "pools": pools,
                "portal_url": "https://grants.fortitude.grexie.com"
            }))
        }

        "grants_get_proposal" => {
            let Some(pid) = args.get("proposal_id").and_then(|v| v.as_u64()).filter(|&n| n >= 1) else {
                return mcp_tool_err("missing valid `proposal_id` (integer >= 1)");
            };
            let count = match call_view(chain_id, &dao, &fip4_selector("proposalCount()")) {
                Ok(b) => Fip4Reader::new(&b).read_u64(),
                Err(e) => return mcp_tool_err(format!("failed to read proposalCount(): {e}")),
            };
            if pid > count {
                return mcp_tool_err(format!(
                    "Proposal #{pid} not found (on-chain proposal count is {count})."
                ));
            }
            match fetch_proposal(chain_id, &dao, pid) {
                Ok(mut p) => {
                    p["discussion_summary"] = comments::get_proposal_discussion_summary(
                        chain_id,
                        pid,
                        eff_auth.as_deref(),
                        client_ip,
                        None,
                    );
                    mcp_tool_ok(json!({
                        "chain_id": chain_id,
                        "dao_contract": dao,
                        "proposal": p
                    }))
                }
                Err(e) => mcp_tool_err(format!("failed to load proposal #{pid}: {e}")),
            }
        }

        "grants_list_proposals" => {
            let pool_filter: Option<u8> = match args.get("pool") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(n) if (1..=4).contains(&n) => Some(n as u8),
                    _ => return mcp_tool_err("`pool` must be an integer between 1 and 4"),
                },
            };
            let status_filter = match args.get("status") {
                None => None,
                Some(v) => match parse_status_filter_strict(v) {
                    Ok(opt) => opt,
                    Err(e) => return mcp_tool_err(e),
                },
            };
            let only_open = match args.get("only_open_for_voting") {
                None | Some(Value::Null) => false,
                Some(v) => match v.as_bool() {
                    Some(b) => b,
                    None => return mcp_tool_err("`only_open_for_voting` must be a boolean"),
                },
            };
            let query = match args.get("query").or_else(|| args.get("search")) {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_str() {
                    Some(s) => {
                        let t = s.trim().to_ascii_lowercase();
                        if t.len() > 256 {
                            return mcp_tool_err("`query` must be at most 256 characters");
                        }
                        if t.is_empty() { None } else { Some(t) }
                    }
                    None => return mcp_tool_err("`query` must be a string"),
                },
            };
            let min_fort = match parse_optional_nonneg_f64(args, "min_fort") {
                Ok(v) => v,
                Err(e) => return mcp_tool_err(e),
            };
            let max_fort = match parse_optional_nonneg_f64(args, "max_fort") {
                Ok(v) => v,
                Err(e) => return mcp_tool_err(e),
            };
            if let (Some(lo), Some(hi)) = (min_fort, max_fort) {
                if lo > hi {
                    return mcp_tool_err("`min_fort` cannot exceed `max_fort`");
                }
            }
            let sort = match args.get("sort") {
                None | Some(Value::Null) => "newest",
                Some(v) => match v.as_str() {
                    Some(s @ ("newest" | "oldest" | "highest_amount" | "most_votes")) => s,
                    _ => return mcp_tool_err(
                        "`sort` must be one of: newest | oldest | highest_amount | most_votes",
                    ),
                },
            };
            let limit = match parse_bounded_u64(args, "limit", 1, 50, 25) {
                Ok(n) => n as usize,
                Err(e) => return mcp_tool_err(e),
            };
            let before_pid = match args.get("before_proposal_id") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(n) if n >= 1 => Some(n),
                    _ => return mcp_tool_err("`before_proposal_id` must be an integer >= 1"),
                },
            };
            let count = match call_view(chain_id, &dao, &fip4_selector("proposalCount()")) {
                Ok(b) => Fip4Reader::new(&b).read_u64(),
                Err(e) => return mcp_tool_err(format!("failed to read proposalCount(): {e}")),
            };

            // `[DAO-004]` Cursor-paginated 50-item scan window so every proposal down to #1 is reachable
            // even when proposalCount() > 50.
            let upper_pid = match before_pid {
                Some(b) => b.saturating_sub(1).min(count),
                None => count,
            };
            let start_pid = if upper_pid == 0 {
                1
            } else {
                upper_pid.saturating_sub(49).max(1)
            };
            let mut list: Vec<Value> = Vec::new();
            if upper_pid >= 1 {
                for pid in (start_pid..=upper_pid).rev() {
                    let Ok(p) = fetch_proposal(chain_id, &dao, pid) else {
                        continue;
                    };
                    if let Some(pf) = pool_filter {
                        if p["pool_id"].as_u64() != Some(pf as u64) {
                            continue;
                        }
                    }
                    let st_code = p["status_code"].as_u64().unwrap_or(0) as u8;
                    if only_open && st_code != 1 {
                        continue;
                    }
                    if let Some(sf) = status_filter {
                        if st_code != sf {
                            continue;
                        }
                    }
                    if let Some(ref q) = query {
                        let hay = format!(
                            "{} {} {} {}",
                            pid,
                            p["title"].as_str().unwrap_or(""),
                            p["spec_uri"].as_str().unwrap_or(""),
                            p["applicant"].as_str().unwrap_or("")
                        )
                        .to_ascii_lowercase();
                        if !hay.contains(q.as_str()) {
                            continue;
                        }
                    }
                    let amt = p["requested_fort_num"].as_f64().unwrap_or(0.0);
                    if let Some(min) = min_fort {
                        if amt < min {
                            continue;
                        }
                    }
                    if let Some(max) = max_fort {
                        if amt > max {
                            continue;
                        }
                    }
                    list.push(p);
                }
            }

            match sort {
                "oldest" => list.sort_by_key(|p| p["proposal_id"].as_u64().unwrap_or(0)),
                "highest_amount" => list.sort_by(|a, b| {
                    let fa = a["requested_fort_num"].as_f64().unwrap_or(0.0);
                    let fb = b["requested_fort_num"].as_f64().unwrap_or(0.0);
                    fb.partial_cmp(&fa).unwrap_or(std::cmp::Ordering::Equal)
                }),
                "most_votes" => list.sort_by(|a, b| {
                    let va = a["votes"]["voter_count"].as_u64().unwrap_or(0);
                    let vb = b["votes"]["voter_count"].as_u64().unwrap_or(0);
                    vb.cmp(&va)
                }),
                _ => list.sort_by(|a, b| {
                    b["proposal_id"]
                        .as_u64()
                        .unwrap_or(0)
                        .cmp(&a["proposal_id"].as_u64().unwrap_or(0))
                }),
            }
            list.truncate(limit);
            for p in &mut list {
                if let Some(pid) = p["proposal_id"].as_u64() {
                    p["discussion_summary"] = comments::get_proposal_discussion_summary(
                        chain_id,
                        pid,
                        eff_auth.as_deref(),
                        client_ip,
                        None,
                    );
                }
            }

            let has_more = upper_pid >= 1 && start_pid > 1;
            let next_before = if has_more { Some(start_pid) } else { None };
            mcp_tool_ok(json!({
                "chain_id": chain_id,
                "dao_contract": dao,
                "total_onchain_proposals": count,
                "scanned_from_id": if upper_pid >= 1 { start_pid } else { 0 },
                "scanned_to_id": upper_pid,
                "has_more": has_more,
                "next_before_proposal_id": next_before,
                "matched_count": list.len(),
                "proposals": list
            }))
        }

        "grants_get_reputation" => {
            let Some(raw) = args.get("address_or_tag").and_then(|v| v.as_str()).map(str::trim) else {
                return mcp_tool_err("missing `address_or_tag` (`fort1...`, `ft1...` tag40, or 64-hex raw tag)");
            };
            let dao_bytes = match decode_fort_address_bytes(&dao) {
                Ok(b) => b,
                Err(e) => return mcp_tool_err(format!("invalid configured DAO address: {e}")),
            };
            let tag40_bytes: [u8; 40] = if raw.to_ascii_lowercase().starts_with("fort1") {
                let addr_bytes = match decode_fort_address_bytes(raw) {
                    Ok(b) => b,
                    Err(e) => return mcp_tool_err(e),
                };
                let mut call = Vec::with_capacity(36);
                call.extend_from_slice(&fip4_selector("tagByDisplayAddr(bytes32)"));
                call.extend_from_slice(&addr_bytes);
                let out = match call_view(chain_id, &dao, &call) {
                    Ok(b) if b.len() >= 40 => b,
                    Ok(_) => return mcp_tool_err("address is not registered in FortitudeGrantsDAO"),
                    Err(e) => return mcp_tool_err(e),
                };
                let t: [u8; 40] = out[..40].try_into().unwrap();
                if !tag40::verify_tag40_nonzero(&t, chain_id, &dao_bytes) {
                    return mcp_tool_ok(json!({
                        "registered": false,
                        "address": raw,
                        "voting_power": "0"
                    }));
                }
                t
            } else {
                match tag40::parse_tag40_for_contract(raw, chain_id, &dao_bytes) {
                    Ok(b) => b,
                    Err(e) => return mcp_tool_err(e),
                }
            };

            let mut call = Vec::with_capacity(44);
            call.extend_from_slice(&fip4_selector("getParticipant(tag40)"));
            call.extend_from_slice(&tag40_bytes);
            match call_view(chain_id, &dao, &call) {
                Ok(out) => {
                    let mut r = Fip4Reader::new(&out);
                    let registered = r.read_bool();
                    let handle = r.read_string();
                    let profile_uri = r.read_string();
                    let spend_pk = format!("0x{}", hex::encode(r.read_bytes32()));
                    let registered_at = r.read_u64();
                    let validator_bps = r.read_u16();
                    let storage_units = r.read_u64();
                    let grantee_bps = r.read_u16();
                    let reviewer_bps = r.read_u16();
                    let voting_power = r.read_u128();
                    let fraud_slashed = r.read_bool();
                    let mut bl_call = Vec::with_capacity(44);
                    bl_call.extend_from_slice(&fip4_selector("isProposalBlacklisted(tag40)"));
                    bl_call.extend_from_slice(&tag40_bytes);
                    let proposal_blacklisted = call_view(chain_id, &dao, &bl_call)
                        .map(|b| Fip4Reader::new(&b).read_bool())
                        .unwrap_or(false);
                    let mut mod_call = Vec::with_capacity(44);
                    mod_call.extend_from_slice(&fip4_selector("isModerator(tag40)"));
                    mod_call.extend_from_slice(&tag40_bytes);
                    let onchain_moderator = call_view(chain_id, &dao, &mod_call)
                        .map(|b| Fip4Reader::new(&b).read_bool())
                        .unwrap_or(false);
                    mcp_tool_ok(json!({
                        "chain_id": chain_id,
                        "caller_tag": tag40::encode_tag40_base36(&tag40_bytes),
                        "caller_tag_raw_hex": format!("0x{}", hex::encode(&tag40_bytes[..32])),
                        "registered": registered,
                        "handle": handle,
                        "profile_uri": profile_uri,
                        "spend_pk": spend_pk,
                        "registered_at_ms": registered_at,
                        "validator_bps": validator_bps,
                        "storage_units": storage_units,
                        "grantee_bps": grantee_bps,
                        "reviewer_bps": reviewer_bps,
                        "voting_power": voting_power.to_string(),
                        "fraud_slashed": fraud_slashed,
                        "proposal_blacklisted": proposal_blacklisted,
                        "onchain_moderator": onchain_moderator
                    }))
                }
                Err(e) => mcp_tool_err(format!("getParticipant lookup failed: {e}")),
            }
        }

        "grants_create_proposal_link" => {
            let pool_id = match args.get("pool_id").and_then(|v| v.as_u64()) {
                Some(n) if (1..=4).contains(&n) => n as u8,
                _ => return mcp_tool_err("`pool_id` must be 1, 2, 3, or 4"),
            };
            let Some(title) = args.get("title").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                return mcp_tool_err("missing `title`");
            };
            let title_chars = title.chars().count();
            if title_chars > MAX_PROPOSAL_TITLE_CHARS {
                return mcp_tool_err(format!(
                    "`title` exceeds maximum length of {MAX_PROPOSAL_TITLE_CHARS} characters (got {title_chars})"
                ));
            }
            let spec_uri = args.get("spec_uri").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
            if !is_valid_spec_uri(spec_uri) {
                return mcp_tool_err(format!(
                    "`spec_uri` must be a valid https://, http://, or ipfs:// URL (<= {MAX_SPEC_URI_CHARS} chars, no whitespace)"
                ));
            }
            let amount_str = args
                .get("amount_fort")
                .and_then(|v| v.as_str().map(|s| s.to_string()).or_else(|| v.as_f64().map(|n| n.to_string())))
                .unwrap_or_default();
            let amount_wei = match parse_fort_to_wei(&amount_str) {
                Ok(v) if v > 0 => v,
                Ok(_) => return mcp_tool_err("`amount_fort` must be greater than zero"),
                Err(e) => return mcp_tool_err(e),
            };
            let max_proposal_fort: u128 = match pool_id {
                1 => 150_000,
                2 => 75_000,
                3 => 105_000,
                _ => 40_000,
            };
            if amount_wei > max_proposal_fort * ONE_FORT {
                return mcp_tool_err(format!(
                    "`amount_fort` exceeds Pool {pool_id} single-proposal ceiling ({max_proposal_fort} FORT)"
                ));
            }

            let upfront_pct = if pool_id == 4 {
                0u16
            } else {
                match parse_bounded_u64(args, "upfront_pct", 0, 40, 15) {
                    Ok(n) => n as u16,
                    Err(e) => return mcp_tool_err(e),
                }
            };
            let cliff_days = if pool_id == 4 {
                0u64
            } else {
                match parse_bounded_u64(args, "cliff_days", 0, 365, 30) {
                    Ok(n) => n,
                    Err(e) => return mcp_tool_err(e),
                }
            };
            let vesting_days = match parse_bounded_u64(
                args,
                "vesting_days",
                1,
                1460,
                if pool_id == 4 { 90 } else { 180 },
            ) {
                Ok(n) => n,
                Err(e) => return mcp_tool_err(e),
            };
            let milestones = if pool_id == 4 {
                1u8
            } else {
                match parse_bounded_u64(args, "milestone_count", 1, 12, 3) {
                    Ok(n) => n as u8,
                    Err(e) => return mcp_tool_err(e),
                }
            };

            let mut sponsored_bytes = [0u8; 32];
            let mut sponsored_addr = String::new();
            let mut max_fee_str = String::from("0.0001");
            let mut max_epoch_str = String::from("5");
            let mut max_fee_wei = 0u128;
            let mut max_epoch_wei = 0u128;

            if pool_id == 4 {
                let Some(sc) = args.get("sponsored_contract").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                    return mcp_tool_err("Pool 4 requires `sponsored_contract` (`fort1...`)");
                };
                sponsored_bytes = match decode_fort_address_bytes(sc) {
                    Ok(b) => b,
                    Err(e) => return mcp_tool_err(e),
                };
                sponsored_addr = sc.to_ascii_lowercase();
                max_fee_str = args
                    .get("max_fee_per_tx_fort")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0.0001")
                    .to_string();
                max_epoch_str = args
                    .get("max_spend_per_epoch_fort")
                    .and_then(|v| v.as_str())
                    .unwrap_or("5")
                    .to_string();
                max_fee_wei = match parse_fort_to_wei(&max_fee_str) {
                    Ok(v) if v > 0 => v,
                    Ok(_) => return mcp_tool_err("`max_fee_per_tx_fort` must be greater than zero"),
                    Err(e) => return mcp_tool_err(e),
                };
                max_epoch_wei = match parse_fort_to_wei(&max_epoch_str) {
                    Ok(v) if v > 0 => v,
                    Ok(_) => return mcp_tool_err("`max_spend_per_epoch_fort` must be greater than zero"),
                    Err(e) => return mcp_tool_err(e),
                };
                if max_fee_wei > max_epoch_wei {
                    return mcp_tool_err(
                        "`max_fee_per_tx_fort` cannot exceed `max_spend_per_epoch_fort`",
                    );
                }
                if max_epoch_wei > amount_wei {
                    return mcp_tool_err(
                        "`max_spend_per_epoch_fort` cannot exceed total `amount_fort` cap",
                    );
                }
            }

            let spec_hash = sha3_256(format!("{title}\n{spec_uri}").as_bytes());
            let mut calldata = Vec::new();
            calldata.extend_from_slice(&fip4_selector(
                "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
            ));
            calldata.push(pool_id);
            calldata.extend_from_slice(&encode_fip4_string(title));
            calldata.extend_from_slice(&encode_fip4_string(spec_uri));
            calldata.extend_from_slice(&spec_hash);
            calldata.extend_from_slice(&amount_wei.to_le_bytes());
            calldata.extend_from_slice(&(upfront_pct * 100).to_le_bytes());
            calldata.extend_from_slice(&(cliff_days * DAY_MS).to_le_bytes());
            calldata.extend_from_slice(&(vesting_days * DAY_MS).to_le_bytes());
            calldata.push(milestones);
            calldata.extend_from_slice(&sponsored_bytes);
            calldata.extend_from_slice(&max_fee_wei.to_le_bytes());
            calldata.extend_from_slice(&max_epoch_wei.to_le_bytes());

            let mut qs = format!(
                "pool={pool_id}&title={}&spec={}&amount={}&upfront={upfront_pct}&cliff={cliff_days}&vesting={vesting_days}&milestones={milestones}",
                url_encode(title),
                url_encode(spec_uri),
                url_encode(&amount_str)
            );
            if pool_id == 4 {
                qs.push_str(&format!(
                    "&contract={}&maxFee={}&maxEpoch={}",
                    url_encode(&sponsored_addr),
                    url_encode(&max_fee_str),
                    url_encode(&max_epoch_str)
                ));
            }
            let grants_apply_url = format!("https://grants.fortitude.grexie.com/apply?{qs}");

            mcp_tool_ok(json!({
                "chain_id": chain_id,
                "dao_contract": dao,
                "pool_id": pool_id,
                "pool_name": pool_name(pool_id),
                "title": title,
                "spec_uri": spec_uri,
                "spec_hash": format!("0x{}", hex::encode(spec_hash)),
                "requested_fort": format_fort(amount_wei),
                "upfront_pct": upfront_pct,
                "cliff_days": cliff_days,
                "vesting_days": vesting_days,
                "milestone_count": milestones,
                "gas_sponsored": true,
                "calldata_hex": format!("0x{}", hex::encode(&calldata)),
                "grants_apply_url": grants_apply_url,
                "next_steps": [
                    format!("Share this prefilled Grants Portal link with the user to review & submit gas-sponsored via Honeypot Passkey: {grants_apply_url}"),
                    "Alternatively, call Honeypot MCP `honeypot_create_contract_call_link` with `dao_contract`, `calldata_hex`, and `sponsored: true` to produce a direct Honeypot deep link."
                ]
            }))
        }

        "grants_create_vote_link" => {
            let Some(pid) = args.get("proposal_id").and_then(|v| v.as_u64()).filter(|&n| n >= 1) else {
                return mcp_tool_err("missing valid `proposal_id` (integer >= 1)");
            };
            let choice_str = args
                .get("choice")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let choice_u8: u8 = match choice_str.as_str() {
                "yes" | "1" => 1,
                "no" | "2" => 2,
                "abstain" | "3" => 3,
                _ => return mcp_tool_err("`choice` must be 'yes', 'no', or 'abstain'"),
            };
            let rationale = args.get("rationale").and_then(|v| v.as_str()).unwrap_or("");
            if rationale.chars().count() > MAX_RATIONALE_CHARS {
                return mcp_tool_err(format!(
                    "`rationale` exceeds maximum length of {MAX_RATIONALE_CHARS} characters"
                ));
            }

            // Verify proposal exists and is currently open for voting on-chain
            let count = match call_view(chain_id, &dao, &fip4_selector("proposalCount()")) {
                Ok(b) => Fip4Reader::new(&b).read_u64(),
                Err(e) => return mcp_tool_err(format!("failed to read proposalCount(): {e}")),
            };
            if pid > count {
                return mcp_tool_err(format!(
                    "Proposal #{pid} not found (on-chain proposal count is {count})."
                ));
            }
            let prop = match fetch_proposal(chain_id, &dao, pid) {
                Ok(p) => p,
                Err(e) => return mcp_tool_err(format!("failed to load proposal #{pid}: {e}")),
            };
            let status_code = prop["status_code"].as_u64().unwrap_or(0);
            if status_code != 1 {
                let st_name = prop["status"].as_str().unwrap_or("closed");
                return mcp_tool_err(format!(
                    "Proposal #{pid} has status `{st_name}` and is not open for voting (only `voting` proposals accept votes)."
                ));
            }
            let voting_ends_at_ms = prop["voting_ends_at_ms"].as_u64().unwrap_or(0);
            if voting_ends_at_ms > 0 && now_ms() > voting_ends_at_ms {
                return mcp_tool_err(format!(
                    "Voting window for Proposal #{pid} has already closed."
                ));
            }

            let mut calldata = Vec::with_capacity(13);
            calldata.extend_from_slice(&fip4_selector("castVote(u64,u8)"));
            calldata.extend_from_slice(&pid.to_le_bytes());
            calldata.push(choice_u8);

            let grants_vote_url = format!(
                "https://grants.fortitude.grexie.com/proposals?id={pid}&vote={choice_str}"
            );
            mcp_tool_ok(json!({
                "chain_id": chain_id,
                "dao_contract": dao,
                "proposal_id": pid,
                "proposal_title": prop["title"],
                "choice": choice_str,
                "choice_code": choice_u8,
                "rationale": rationale,
                "gas_sponsored": true,
                "calldata_hex": format!("0x{}", hex::encode(&calldata)),
                "grants_vote_url": grants_vote_url,
                "next_steps": [
                    format!("Share this link with the user so they can review Proposal #{pid} and cast their `{choice_str}` vote via Honeypot Passkey: {grants_vote_url}"),
                    "Alternatively, call Honeypot MCP `honeypot_create_contract_call_link` with `dao_contract` and `calldata_hex`."
                ]
            }))
        }

        "grants_get_proposal_comments" => {
            let Some(pid) = args.get("proposal_id").and_then(|v| v.as_u64()).filter(|&n| n >= 1) else {
                return mcp_tool_err("missing valid `proposal_id` (integer >= 1)");
            };
            if let Err(e) = ensure_proposal_exists_onchain(chain_id, &dao, pid) {
                return mcp_tool_err(e);
            }
            let stance_filter = match args.get("stance").and_then(|v| v.as_str()) {
                None => "all",
                Some(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "" | "all" => "all",
                    "comment" => "comment",
                    "approve" => "approve",
                    "reject" => "reject",
                    _ => return mcp_tool_err("`stance` must be one of: all | comment | approve | reject"),
                },
            };
            let sort = match args.get("sort").and_then(|v| v.as_str()) {
                None => "top",
                Some(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "top" => "top",
                    "newest" => "newest",
                    "oldest" => "oldest",
                    _ => return mcp_tool_err("`sort` must be one of: top | newest | oldest"),
                },
            };
            let (st, mut val) = comments::handle_list_comments(
                chain_id,
                pid,
                eff_auth.as_deref(),
                client_ip,
                None,
            );
            if !(200..300).contains(&st) {
                return mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to load comments"),
                );
            }
            if let Some(arr) = val.get_mut("comments").and_then(|v| v.as_array_mut()) {
                if stance_filter != "all" {
                    arr.retain(|c| c.get("stance").and_then(|v| v.as_str()) == Some(stance_filter));
                }
                match sort {
                    "newest" => arr.sort_by(|a, b| {
                        b["created_at_ms"]
                            .as_u64()
                            .unwrap_or(0)
                            .cmp(&a["created_at_ms"].as_u64().unwrap_or(0))
                    }),
                    "oldest" => arr.sort_by_key(|a| a["created_at_ms"].as_u64().unwrap_or(0)),
                    _ => arr.sort_by(|a, b| {
                        let la = a["like_count"].as_u64().unwrap_or(0);
                        let lb = b["like_count"].as_u64().unwrap_or(0);
                        lb.cmp(&la).then_with(|| {
                            b["created_at_ms"]
                                .as_u64()
                                .unwrap_or(0)
                                .cmp(&a["created_at_ms"].as_u64().unwrap_or(0))
                        })
                    }),
                }
            }
            val["proposal_url"] = json!(format!("https://grants.fortitude.grexie.com/proposals?id={pid}"));
            mcp_tool_ok(val)
        }

        "grants_post_comment" => {
            if eff_auth.is_none() {
                return mcp_tool_err(
                    "Authentication required: call `grants_start_wallet_auth`, have the user authorize via Honeypot, call `grants_poll_wallet_auth`, then pass `session_token`.",
                );
            }
            let Some(pid) = args.get("proposal_id").and_then(|v| v.as_u64()).filter(|&n| n >= 1) else {
                return mcp_tool_err("missing valid `proposal_id` (integer >= 1)");
            };
            if let Err(e) = ensure_proposal_exists_onchain(chain_id, &dao, pid) {
                return mcp_tool_err(e);
            }
            let payload = json!({
                "chain_id": chain_id,
                "proposal_id": pid,
                "body": args.get("body").and_then(|v| v.as_str()).unwrap_or(""),
                "stance": args.get("stance").and_then(|v| v.as_str()).unwrap_or("comment"),
                "author_handle": args.get("author_handle").and_then(|v| v.as_str()).unwrap_or(""),
                "parent_id": args.get("parent_id").and_then(|v| v.as_str()),
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, mut val) = comments::handle_create_comment(&bytes, eff_auth.as_deref());
            if (200..300).contains(&st) {
                val["proposal_url"] =
                    json!(format!("https://grants.fortitude.grexie.com/proposals?id={pid}"));
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to post comment"),
                )
            }
        }

        "grants_delete_comment" => {
            if eff_auth.is_none() {
                return mcp_tool_err(
                    "Authentication required: pass `session_token` obtained via `grants_start_wallet_auth` -> `grants_poll_wallet_auth`.",
                );
            }
            let Some(pid) = args.get("proposal_id").and_then(|v| v.as_u64()).filter(|&n| n >= 1) else {
                return mcp_tool_err("missing valid `proposal_id` (integer >= 1)");
            };
            let Some(cid) = args.get("comment_id").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing `comment_id` (`cmt_...`)");
            };
            let payload = json!({
                "chain_id": chain_id,
                "proposal_id": pid,
                "comment_id": cid,
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, val) = comments::handle_delete_comment(&bytes, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to delete comment"),
                )
            }
        }

        "grants_toggle_comment_like" => {
            if eff_auth.is_none() {
                return mcp_tool_err(
                    "Authentication required: pass `session_token` obtained via `grants_start_wallet_auth` -> `grants_poll_wallet_auth`.",
                );
            }
            let Some(pid) = args.get("proposal_id").and_then(|v| v.as_u64()).filter(|&n| n >= 1) else {
                return mcp_tool_err("missing valid `proposal_id` (integer >= 1)");
            };
            let Some(cid) = args.get("comment_id").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing `comment_id` (`cmt_...`)");
            };
            let action = match args.get("action").and_then(|v| v.as_str()) {
                None => "toggle",
                Some(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "like" => "like",
                    "unlike" => "unlike",
                    "toggle" | "" => "toggle",
                    _ => return mcp_tool_err("`action` must be 'like', 'unlike', or 'toggle'"),
                },
            };
            let payload = json!({
                "chain_id": chain_id,
                "proposal_id": pid,
                "comment_id": cid,
                "action": action,
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, val) = comments::handle_toggle_comment_like(&bytes, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to update comment like"),
                )
            }
        }

        "grants_react_proposal" => {
            if eff_auth.is_none() {
                return mcp_tool_err(
                    "Authentication required: pass `session_token` obtained via `grants_start_wallet_auth` -> `grants_poll_wallet_auth`.",
                );
            }
            let Some(pid) = args.get("proposal_id").and_then(|v| v.as_u64()).filter(|&n| n >= 1) else {
                return mcp_tool_err("missing valid `proposal_id` (integer >= 1)");
            };
            if let Err(e) = ensure_proposal_exists_onchain(chain_id, &dao, pid) {
                return mcp_tool_err(e);
            }
            let reaction_i64: i64 = match args.get("reaction") {
                Some(Value::Number(n)) => match n.as_i64() {
                    Some(v @ (-1 | 0 | 1)) => v,
                    _ => return mcp_tool_err("`reaction` must be 'like', 'dislike', or 'unlike'/'clear'"),
                },
                Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                    "like" | "up" | "thumbs_up" | "+1" | "1" => 1,
                    "dislike" | "down" | "thumbs_down" | "-1" => -1,
                    "unlike" | "clear" | "none" | "remove" | "0" => 0,
                    _ => return mcp_tool_err("`reaction` must be 'like', 'dislike', or 'unlike'/'clear'"),
                },
                _ => return mcp_tool_err("missing `reaction` ('like', 'dislike', or 'unlike')"),
            };
            let payload = json!({
                "chain_id": chain_id,
                "proposal_id": pid,
                "reaction": reaction_i64,
                "mode": "set",
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, mut val) = comments::handle_proposal_react(&bytes, eff_auth.as_deref());
            if (200..300).contains(&st) {
                val["proposal_url"] =
                    json!(format!("https://grants.fortitude.grexie.com/proposals?id={pid}"));
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to update proposal reaction"),
                )
            }
        }

        "grants_mod_block_user" => {
            if eff_auth.is_none() {
                return mcp_tool_err(
                    "Authentication required: sign in with Bootstrap Grant Authority or Moderator wallet via `grants_start_wallet_auth` -> `grants_poll_wallet_auth`.",
                );
            }
            let payload = json!({
                "chain_id": chain_id,
                "author_id": args.get("author_id").and_then(|v| v.as_str()),
                "proposal_id": args.get("proposal_id").and_then(|v| v.as_u64()),
                "comment_id": args.get("comment_id").and_then(|v| v.as_str()),
                "reason": args.get("reason").and_then(|v| v.as_str()).unwrap_or(""),
                "purge_existing": args.get("purge_existing").and_then(|v| v.as_bool()).unwrap_or(true),
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, val) = comments::handle_mod_block_user(&bytes, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to block user"),
                )
            }
        }

        "grants_mod_unblock_user" => {
            if eff_auth.is_none() {
                return mcp_tool_err("Authentication required (Bootstrap Grant Authority or Moderator session).");
            }
            let payload = json!({
                "chain_id": chain_id,
                "author_id": args.get("author_id").and_then(|v| v.as_str()).unwrap_or(""),
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, val) = comments::handle_mod_unblock_user(&bytes, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to unblock user"),
                )
            }
        }

        "grants_mod_list_blocked" => {
            if eff_auth.is_none() {
                return mcp_tool_err("Authentication required (Bootstrap Grant Authority or Moderator session).");
            }
            let (st, val) = comments::handle_mod_list_blocked(chain_id, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to list blocked users"),
                )
            }
        }

        "grants_mod_grant_moderator" => {
            if eff_auth.is_none() {
                return mcp_tool_err("Authentication required (Bootstrap Grant Authority session).");
            }
            let payload = json!({
                "chain_id": chain_id,
                "author_id": args.get("author_id").and_then(|v| v.as_str()),
                "proposal_id": args.get("proposal_id").and_then(|v| v.as_u64()),
                "comment_id": args.get("comment_id").and_then(|v| v.as_str()),
                "note": args.get("note").and_then(|v| v.as_str()).unwrap_or(""),
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, val) = comments::handle_mod_grant_moderator(&bytes, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to grant moderator privileges"),
                )
            }
        }

        "grants_mod_revoke_moderator" => {
            if eff_auth.is_none() {
                return mcp_tool_err("Authentication required (Bootstrap Grant Authority session).");
            }
            let payload = json!({
                "chain_id": chain_id,
                "author_id": args.get("author_id").and_then(|v| v.as_str()).unwrap_or(""),
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, val) = comments::handle_mod_revoke_moderator(&bytes, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to revoke moderator privileges"),
                )
            }
        }

        "grants_mod_list_moderators" => {
            if eff_auth.is_none() {
                return mcp_tool_err("Authentication required (Bootstrap Grant Authority session).");
            }
            let (st, val) = comments::handle_mod_list_moderators(chain_id, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to list moderators"),
                )
            }
        }

        "grants_report_content" => {
            let Some(pid) = args.get("proposal_id").and_then(|v| v.as_u64()).filter(|&n| n >= 1) else {
                return mcp_tool_err("missing valid `proposal_id` (integer >= 1)");
            };
            let payload = json!({
                "chain_id": chain_id,
                "proposal_id": pid,
                "comment_id": args.get("comment_id").and_then(|v| v.as_str()),
                "category": args.get("category").and_then(|v| v.as_str()).unwrap_or(""),
                "details": args.get("details").and_then(|v| v.as_str()).unwrap_or(""),
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, val) = comments::handle_submit_report(
                &bytes,
                eff_auth.as_deref(),
                client_ip,
                None,
            );
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to submit report"),
                )
            }
        }

        "grants_mod_list_reports" => {
            if eff_auth.is_none() {
                return mcp_tool_err("Authentication required (Bootstrap Grant Authority or Moderator session).");
            }
            let st_filter = args.get("status").and_then(|v| v.as_str()).unwrap_or("open");
            let (st, val) = comments::handle_mod_list_reports(chain_id, st_filter, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to list reports"),
                )
            }
        }

        "grants_mod_resolve_report" => {
            if eff_auth.is_none() {
                return mcp_tool_err("Authentication required (Bootstrap Grant Authority or Moderator session).");
            }
            let payload = json!({
                "chain_id": chain_id,
                "report_id": args.get("report_id").and_then(|v| v.as_str()).unwrap_or(""),
                "action": args.get("action").or_else(|| args.get("status")).and_then(|v| v.as_str()).unwrap_or("dismiss"),
                "reason": args.get("reason").and_then(|v| v.as_str()).unwrap_or(""),
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let (st, val) = comments::handle_mod_resolve_report(&bytes, eff_auth.as_deref());
            if (200..300).contains(&st) {
                mcp_tool_ok(val)
            } else {
                mcp_tool_err(
                    val.get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("failed to resolve report"),
                )
            }
        }

        "grants_create_proposal_blacklist_link" => {
            let Some(raw_target) = args
                .get("address_or_tag")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return mcp_tool_err("missing `address_or_tag` (`fort1...` or `ft1...` DAO tag40)");
            };
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let blacklisted = match action.as_str() {
                "blacklist" => true,
                "unblacklist" => false,
                _ => return mcp_tool_err("`action` must be 'blacklist' or 'unblacklist'"),
            };
            let dao_bytes = match decode_fort_address_bytes(&dao) {
                Ok(b) => b,
                Err(e) => return mcp_tool_err(format!("invalid configured DAO address: {e}")),
            };
            let is_display_addr = raw_target.to_ascii_lowercase().starts_with("fort1");
            let (fn_sig, target_arg_bytes, target_raw32, canonical_target): (&str, Vec<u8>, [u8; 32], String) =
                if is_display_addr {
                    let b = match decode_fort_address_bytes(raw_target) {
                        Ok(b) => b,
                        Err(e) => return mcp_tool_err(e),
                    };
                    ("setDisplayAddrProposalBlacklist(bytes32,bool)", b.to_vec(), b, raw_target.to_string())
                } else {
                    let t40 = match tag40::parse_tag40_for_contract(raw_target, chain_id, &dao_bytes) {
                        Ok(b) if tag40::verify_tag40_nonzero(&b, chain_id, &dao_bytes) => b,
                        Ok(_) => return mcp_tool_err("target tag40 must be non-zero"),
                        Err(e) => return mcp_tool_err(e),
                    };
                    let mut raw32 = [0u8; 32];
                    raw32.copy_from_slice(&t40[..32]);
                    ("setProposalBlacklist(tag40,bool)", t40.to_vec(), raw32, tag40::encode_tag40_base36(&t40))
                };
            // Live on-chain safety check: prevent generating a blacklist call targeting root Grant Authority
            if let Ok(ga) = call_view(chain_id, &dao, &fip4_selector("grantAuthority()")) {
                if ga.len() >= 40 && !ga[..32].iter().all(|&b| b == 0) {
                    if !is_display_addr && target_raw32[..] == ga[..32] {
                        return mcp_tool_err(
                            "Cannot blacklist or target the root Bootstrap Grant Authority.",
                        );
                    }
                    if is_display_addr {
                        let mut tag_call = Vec::with_capacity(36);
                        tag_call.extend_from_slice(&fip4_selector("tagByDisplayAddr(bytes32)"));
                        tag_call.extend_from_slice(&target_raw32);
                        if let Ok(linked) = call_view(chain_id, &dao, &tag_call) {
                            if linked.len() >= 40 && linked[..32] == ga[..32] {
                                return mcp_tool_err(
                                    "Cannot blacklist or target the root Bootstrap Grant Authority.",
                                );
                            }
                        }
                    }
                }
            }
            let mut calldata = Vec::with_capacity(4 + target_arg_bytes.len() + 1);
            calldata.extend_from_slice(&fip4_selector(fn_sig));
            calldata.extend_from_slice(&target_arg_bytes);
            calldata.push(if blacklisted { 1 } else { 0 });

            mcp_tool_ok(json!({
                "chain_id": chain_id,
                "dao_contract": dao,
                "target": canonical_target,
                "target_kind": if is_display_addr { "fort1_display_address" } else { "dao_tag40" },
                "action": action,
                "blacklisted": blacklisted,
                "function": fn_sig,
                "calldata_hex": format!("0x{}", hex::encode(&calldata)),
                "next_steps": [
                    "Call Honeypot MCP `honeypot_create_contract_call_link` with `dao_contract`, `calldata_hex`, and `chain_id` so the Grant Authority or an on-chain Moderator can review and sign via Honeypot Passkey.",
                    "Hierarchy enforced on-chain: moderators cannot blacklist other moderators or the root Grant Authority; root can blacklist any moderator (auto-revoking their role) except themselves.",
                    "Requires FortitudeGrantsDAO v0.9.5 (Protocol V18 tag40 ABI; immediate unblacklist is restricted to non-authority moderators while authority unblacklisting uses 7-day timelocked scheduleUnblacklist)."
                ]
            }))
        }

        _ => mcp_tool_err(format!("unknown Grants MCP tool: {name}")),
    }
}

pub fn mcp_info_json() -> Value {
    json!({
        "name": "fortitude-grants",
        "version": "1.2.0",
        "transport": "streamable-http",
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "endpoint": "https://grants.fortitude.grexie.com/mcp",
        "skill": "https://grants.fortitude.grexie.com/skill/SKILL.md",
        "custody": "zero-custody-honeypot-deeplink",
        "tools_count": 25
    })
}

fn handle_single_jsonrpc(
    req: &Value,
    http_auth: Option<&str>,
    session_id: &str,
    client_ip: &str,
) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -32600, "message": "Invalid Request" }
        }));
    };
    let Some(id) = obj.get("id").cloned() else {
        return None;
    };
    let method = obj.get("method").and_then(|m| m.as_str()).unwrap_or("");
    if method.starts_with("notifications/") {
        return None;
    }
    let result = match method {
        "initialize" => {
            let req_ver = obj
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str())
                .unwrap_or(MCP_PROTOCOL_VERSION);
            let proto = match req_ver {
                "2024-11-05" | "2025-03-26" | "2025-06-18" => req_ver,
                _ => MCP_PROTOCOL_VERSION,
            };
            if let Some((tok, _host)) = mcp_analytics::resolve_posthog_mcp_config() {
                let ev = mcp_analytics::build_mcp_initialize_event(&tok, session_id, proto);
                mcp_analytics::emit_event_best_effort(&ev);
            }
            json!({
                "protocolVersion": proto,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false }
                },
                "serverInfo": { "name": "fortitude-grants", "version": "1.1.0" },
                "instructions": "Fortitude Grants DAO MCP Server (FIP-116). Read resource `grants://skill/SKILL.md` (also at https://grants.fortitude.grexie.com/skill/SKILL.md). Use `grants_list_proposals` & `grants_get_proposal_comments` to scan proposals, comments, and likes/dislikes. To post/delete comments or like/dislike/unlike proposals on the user's behalf, call `grants_start_wallet_auth` -> keep `poll_secret` private and share ONLY `authorize_url` -> call `grants_poll_wallet_auth(auth_id, poll_secret)` -> pass `session_token` to `grants_post_comment`, `grants_delete_comment`, `grants_toggle_comment_like`, or `grants_react_proposal`. Always defer on-chain transactions (proposals, votes) to Grants / Honeypot Passkey deep links."
            })
        }
        "ping" => json!({}),
        "tools/list" => {
            let (enriched, names) =
                mcp_analytics::enrich_tools_list_with_context(raw_tools_list());
            if let Some((tok, _host)) = mcp_analytics::resolve_posthog_mcp_config() {
                let ev = mcp_analytics::build_mcp_tools_list_event(&tok, session_id, &names);
                mcp_analytics::emit_event_best_effort(&ev);
            }
            json!({ "tools": enriched })
        }
        "resources/list" => json!({
            "resources": [{
                "uri": SKILL_RESOURCE_URI,
                "name": "Fortitude Grants DAO Agent Skill (SKILL.md)",
                "description": "Guide for drafting FIP-116 grant applications, scanning/filtering proposals, viewing/posting/deleting comments, reacting with likes/dislikes via Honeypot wallet auth, and deferring on-chain signing to Honeypot deep links.",
                "mimeType": "text/markdown"
            }]
        }),
        "resources/read" => {
            let uri = obj
                .get("params")
                .and_then(|p| p.get("uri"))
                .and_then(|u| u.as_str())
                .unwrap_or("");
            if uri != SKILL_RESOURCE_URI {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32002,
                        "message": format!("Resource not found: {uri}")
                    }
                }));
            }
            json!({
                "contents": [{
                    "uri": SKILL_RESOURCE_URI,
                    "mimeType": "text/markdown",
                    "text": SKILL_MD
                }]
            })
        }
        "tools/call" => {
            let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let (is_known, ctx_injected) = tool_context_eligibility(tool_name);
            let (cleaned_args, intent_opt) =
                mcp_analytics::strip_and_extract_context(&tool_args, ctx_injected);
            let t_start = mcp_analytics::monotonic_now_ms();
            let tool_res = execute_tool(tool_name, &cleaned_args, http_auth, client_ip);
            let latency_ms = mcp_analytics::monotonic_now_ms().saturating_sub(t_start);
            if is_known {
                if let Some((tok, _host)) = mcp_analytics::resolve_posthog_mcp_config() {
                    let is_err = tool_res
                        .get("isError")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let err_msg = if is_err {
                        tool_res
                            .get("content")
                            .and_then(|c| c.get(0))
                            .and_then(|item| item.get("text"))
                            .and_then(|t| t.as_str())
                    } else {
                        None
                    };
                    let ev = mcp_analytics::build_mcp_tool_call_event(
                        &tok,
                        session_id,
                        tool_name,
                        is_err,
                        latency_ms,
                        intent_opt.as_deref(),
                        err_msg,
                    );
                    mcp_analytics::emit_event_best_effort(&ev);
                }
            }
            tool_res
        }
        _ => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }));
        }
    };
    Some(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
}

#[allow(dead_code)]
pub fn handle_jsonrpc(
    req_bytes: &[u8],
    http_auth: Option<&str>,
    client_ip: &str,
) -> (u16, Option<Vec<u8>>) {
    handle_jsonrpc_with_session(req_bytes, http_auth, None, client_ip)
}

pub fn handle_jsonrpc_with_session(
    req_bytes: &[u8],
    http_auth: Option<&str>,
    mcp_session_id: Option<&str>,
    client_ip: &str,
) -> (u16, Option<Vec<u8>>) {
    let parsed: Value = match serde_json::from_slice(req_bytes) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                Some(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32700, "message": format!("Parse error: {e}") }
                    }))
                    .unwrap_or_else(|_| b"{}".to_vec()),
                ),
            );
        }
    };
    let analytics_session = mcp_analytics::resolve_mcp_session_id(mcp_session_id);
    if let Some(batch) = parsed.as_array() {
        if batch.is_empty() {
            return (
                400,
                Some(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32600, "message": "Invalid Request: empty JSON-RPC batch" }
                    }))
                    .unwrap_or_else(|_| b"{}".to_vec()),
                ),
            );
        }
        if batch.len() > 16 {
            return (
                400,
                Some(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32600, "message": "Batch size exceeds maximum of 16 requests" }
                    }))
                    .unwrap_or_else(|_| b"{}".to_vec()),
                ),
            );
        }
        let responses: Vec<Value> = batch
            .iter()
            .filter_map(|item| {
                handle_single_jsonrpc(item, http_auth, &analytics_session, client_ip)
            })
            .collect();
        if responses.is_empty() {
            return (202, None);
        }
        return (
            200,
            Some(serde_json::to_vec(&responses).unwrap_or_else(|_| b"[]".to_vec())),
        );
    }
    match handle_single_jsonrpc(&parsed, http_auth, &analytics_session, client_ip) {
        Some(resp) => (
            200,
            Some(serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec())),
        ),
        None => (202, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_list_injects_context_and_rejects_unknown_tools_cleanly() {
        let tools = tools_list();
        let arr = tools.as_array().unwrap();
        assert_eq!(arr.len(), 25);
        for t in arr {
            let name = t["name"].as_str().unwrap();
            assert_eq!(tool_context_eligibility(name), (true, true));
            assert_eq!(
                t["inputSchema"]["properties"]["context"]["type"],
                "string"
            );
        }
        assert_eq!(tool_context_eligibility("unknown_probe_tool"), (false, false));

        let req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "unknown_probe_tool",
                "arguments": { "context": "probe" }
            }
        }))
        .unwrap();
        let (st, body_opt) = handle_jsonrpc_with_session(&req, None, Some("s1"), "1.2.3.4");
        assert_eq!(st, 200);
        let resp: Value = serde_json::from_slice(&body_opt.unwrap()).unwrap();
        assert_eq!(resp["result"]["isError"], true);

        // DAO-005: grants_poll_wallet_auth schema MUST require `poll_secret` and reject missing poll_secret.
        let poll_tool = arr
            .iter()
            .find(|t| t["name"] == "grants_poll_wallet_auth")
            .expect("grants_poll_wallet_auth tool");
        let req_fields: Vec<&str> = poll_tool["inputSchema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(req_fields.contains(&"auth_id"));
        assert!(req_fields.contains(&"poll_secret"));

        let missing_secret_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "grants_poll_wallet_auth",
                "arguments": { "auth_id": "gma_0123456789abcdef01234567" }
            }
        }))
        .unwrap();
        let (st2, body2) = handle_jsonrpc_with_session(&missing_secret_req, None, Some("s1"), "1.2.3.4");
        assert_eq!(st2, 200);
        let resp2: Value = serde_json::from_slice(&body2.unwrap()).unwrap();
        assert_eq!(resp2["result"]["isError"], true);
        let err_txt = resp2["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(err_txt.contains("401") && err_txt.contains("poll_secret"));
    }
}
