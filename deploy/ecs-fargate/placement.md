# Chain 4080 placement review

Use the actual ECS service names in producer, attester, attester order.
Run the check before rollout and after every replacement. A successful check
only confirms ECS placement. Require separate target health, fencing and
recovery evidence. No fault injection on the public network.

```sh
python3 placement.py --cluster "$CLUSTER" --signers "$PRIMARY" "$ROOT2" "$ROOT3" --rpc "$RPC1" "$RPC2" "$RPC3"
```

To audit a single existing RPC service, supply only that name. This reports a
redundancy failure. To prepare a review-only plan, supply an EC2
describe-subnets JSON file of approved private subnets across three zones
with `--plan-subnets subnets.json`. Preserve security groups, service
discovery, storage mounts and public IP settings. Check each selected zone
for durable storage access and capacity. Match each subnet group to its
service before applying anything. Never start a second producer.

1. Verify the pinned three identities, finalised certificate, roots and
   highest signer watermarks. Preserve Chain 4080 state and the account
   roster. Keep all observation and storage policy changes disabled.
2. Provide three RPC services with separate databases, writer leases and
   health-checked targets in independent zones. Keep the faucet single-writer
   behind separate routing. Do not copy its signing key into a standby.
3. Move one attester at a time. Retire the old task, confirm it cannot sign,
   acquire the next durable fencing token and verify rejoin and quorum before
   touching the next service. Halt on rollback of a token or signed height.
4. In an isolated replica with independent test keys, withdraw each zone
   in turn. Fence a lost producer before starting its replacement. If the
   old signer cannot be fenced, stop. Preserve its identity and signer
   journal. Verify a new two-signature checkpoint with no conflicting vote,
   RPC read and receipt recovery, restoration of the old zone and rejoin.
   Record UTC times, old and new fencing counters, last signed height, first
   finalised height and hash, RPC outage duration and rejoin roots.
5. Require a separate review of the results before deployment. Rollback
   retains the highest signer journal and fencing counters. Never restore
   an earlier writable signer snapshot.

## Interpreting the offline model

The first signer is the only producer. The loss table counts surviving
roles before any replacement. Two surviving attesters alone cannot produce
a new block. Unknown or duplicate task placements contribute no reserve.
The table assumes healthy surviving tasks and independent storage, routing
and service dependencies. The model cannot demonstrate those assumptions.

For an offline plan, pass `--zone-order Z1 Z2 Z3` with the three verified
zones in preferred signer order. The three RPCs use Z1, Z2 and Z3. Prefer
an order that retains the producer and an existing attester in their zones.
All three zones must exist in the approved subnet file. The plan makes
no infrastructure changes.

The live checker counts only stable tasks with explicit ECS health
`HEALTHY` as reserves. Missing checks and `UNKNOWN` require independent
confirmation and fail this screen. A zone-only inventory can be passed
to `zone_loss` for a placement estimate without health verification.
For offline service plans, use each entry’s normalized `role` as the key.
Check shared edge routing and regional storage separately.

## Existing testnet pool

Run exactly three public RPC tasks, one in each signer zone with one
database per task. A single RPC holds the existing faucet and its durable
database. Do not create a second faucet. The other two readers may use
private, task-local storage only when a complete cold rebuild from roots,
archive and the pinned certificate set succeeds. Never share the SQLite
file. Gate traffic on current quorum and verified history via /readyz.

Use revision.py on protected describe-task-definition JSON. The default
mode pins the image and runtime digest together and preserves the current
signer or writer configuration. On an RPC include one --proxy CIDR for
each trusted hop. Inspect the resulting command, roles, secrets, network
and storage before registering it. Keep inputs and outputs private.

```sh
umask 077
python3 revision.py --image "$PINNED" --proxy "$INGRESS" < rpc1.json > writer.json
python3 revision.py --image "$PINNED" --proxy "$INGRESS" --new-reader "$RPC2" --reader-role "$READ_ONLY" < rpc1.json > reader2.json
python3 revision.py --image "$PINNED" --proxy "$INGRESS" --new-reader "$RPC3" --reader-role "$READ_ONLY" < rpc1.json > reader3.json
```

Assign one stable target group to each ECS service. Reuse approved routing
where available. The optional templates below are alternatives. Do not
create an additional pool. For existing services render only the regional
origin with `python3 reader_stack.py --existing private`. For an external
gateway use `--existing restricted-edge` only with a TLS certificate, DNS,
and a security group restricted to the gateway egress IPs on 8541–8543.
The restricted template does not create a Route 53 record. Configure a
DNS-only CNAME at Cloudflare from the approved certificate name to the
OriginDnsName output. Verify TLS, the OriginArn, all three targets and
the restricted source rules before enabling the route. The load balancer
uses a 180-second idle timeout and 20-second deregistration delay.
Review costs and rules before provisioning. Attach A to the existing writer,
B and C to the new readers, each at container port 8545. Restrict direct
task access to the load balancer. Verify every registration by task digest,
AZ, pinned chain and health. ECS maintains membership across IP replacements.
Never persist a temporary task address in the public routing configuration.

Render the HAProxy configuration with the writer first. Reuse an existing
HTTPS ingress with an authenticated proxy hop. Only trust the last address
appended by that hop. Only isolated tests without a trusted proxy may omit --trusted-ingress.
Keep the gateway port private. Route both RPC names to the same rate
limiter. A second independent gateway must use the same origin pool.

```sh
cd edge
python3 render.py --tls --trusted-ingress "$TRAEFIK" "$ORIGIN:8541" "$ORIGIN:8542" "$ORIGIN:8543" >haproxy.cfg
docker build -t fort-edge:review .
sh test_pool.sh
```

In the public deployment keep node-1 nginx ahead of HAProxy. Preserve its
per-client limits of 20 requests/s with burst 40 for general RPC and 10
requests/min with burst 6 for /faucet. Use 429 for limit rejection with
Retry-After (at least one second, six seconds for a faucet slot), expose
Retry-After to browsers, and return CORS on errors and OPTIONS. Preserve
upstream cooldowns. Replace incoming forwarding headers with the verified
client address using X-Forwarded-For $remote_addr. Trust the immediate
TLS proxy only if it overwrites untrusted input. Never expose the inner
proxy, ALB or task ports as a less restricted public route.

HAProxy tracks a second ceiling of 120 requests per client IP per second. A rolling limit of
40 on each task independently bounds the total across gateways, dropping
to 80 with two survivors. Eight simultaneous requests per client and 128
total are allowed on each task. HTTP 429 includes Retry-After. A public edge
also limits health requests. The internal probes do not spend node quotas.
The gateway never retries writes or rate-limit errors. Both faucet paths
use only A and return unavailable if it fails. Readiness requires two
healthy origins. Independently check the legacy and canonical URL.

Bring B and C online and compare their signed heads and receipts with the
existing service before shifting reads. Keep the sole faucet available on
the previous route until A is ready. Replace one task at a time. Wait for
/readyz and all identity checks after every change. Roll back the ingress
route if either reader diverges. Preserve all journals and writer fences.
Do not withdraw live zones for testing. Loss of a single external ingress
remains an outage until a second path is independently verified.

## Alternative private RPC origins

Run `python3 reader_stack.py > readers.json` and validate offline with
`cfn-lint -r eu-west-2 -t readers.json`. Rendering is offline. Creating the
stack would provision billable resources and private DNS records. Use a
new test origin in an approved private zone, a matching ACM certificate,
a reviewed immutable ARM64 image digest, the existing public roster and
three separate root sync URLs. Supply the verified archive bucket and
prefix, a reader role limited to archive reads and the three reader EFS
access points, and a task execution role. Require three independent regional
filesystems with provisioned mount targets and UID 65532 access points.
Preflight the subnet IDs against EC2 to verify separate zones in one VPC.
Check EFS locking and crash recovery on those mounts before routing traffic.

Use private subnets with outbound service access. Restrict ALB ingress
to the redundant HTTPS proxies and restrict RPC ingress to the ALB group
on port 8545. Keep the existing single-writer faucet on its separate
`/faucet` and `/faucet/info` paths. The private readers have no faucet,
validator seed or archive upload worker. Their local DBs are never shared.
The public edge must have two independent routes, refresh DNS after TTL
expiry and reconnect subscriptions. Never automatically resubmit a write.
Cutover is separate. Verify using all three origins directly and through the
edge. Check TLS, client rate limits, receipts, read continuity, cached DNS
and recovery with each isolated zone unavailable. Stop if either read path
depends on a single public proxy, storage mount or network exit.

Each service uses its own [IP target group](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb.html).
A [load balancer may still forward when all targets fail](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/target-group-health-checks.html).
The readers enforce readiness for ordinary RPC and subscriptions too.
The probe requires complete history and matching current and finalised
tips observed from two pinned identities within 15 seconds of poll start.
A repeated certified tip is valid for reads on a quiet chain. Check new
block production separately. Container liveness alone is insufficient.

Run `cargo test --release -p fort-acceptance-tests --test availability -- --nocapture`
with the default 15-second lease on an isolated host. This local test removes
each zone's processes, exits a child holding the primary store, checks lease
expiry, signs a new shielded block after fencing, and verifies both receipts
and rejoin. Record actual multi-zone and independent edge results separately.

Supply `TrustedProxyCidrs` as a comma-separated list of CIDRs reserved
for the ALB interfaces and the authorised edge hops. Use dedicated ingress
subnets or individual /32 and /128 addresses. Never trust arbitrary clients,
an entire shared VPC or a default route. The first public proxy must discard
untrusted forwarding headers and set the client IP from its connection.
Each subsequent proxy must append the peer IP without a port. Restrict
network access to each hop. The ALB uses append mode. The reader walks
the chain from the right through trusted hops only. Ambiguous inputs fall
back to the immediate peer. The bounded connection limit still covers the
two probes, which do not consume client transaction quotas.

## Replacing a Chain 4080 RPC task

Use the pinned image and its full historical certificate directory for
every replacement. Compare each target directly to the pinned roster,
genesis, finality statement, checkpoints 3, 10 and 20–38 and all state
roots. Keep two healthy targets while replacing the third. Confirm
the listener ports, health check and per-client budget on each target.
Keep the existing gateway limits and single-attempt writes.

Use a distinct read-only task role for the archive prefix. For an
ephemeral reader that can still restore all blocks from peers,
`revision.py --new-reader FAMILY --reader-role none` removes the task
role, archive settings and secrets. This mode cannot fetch private
archive history after the root retention horizon. Check cold restore
before switching and provision scoped reads before that horizon.
The ECS execution role remains separate.

Check the writer mount, existing journal and funded identity before
first adoption. Replace the writer last, stop before start, and retain
the original volume throughout rollback. Never use the retired one-shot
mint command. Keep both readers serving while the faucet is draining.
Recheck cooldown continuity, readiness, one healthy writer and shared
routing after the replacement. Record writer interruption separately
from read availability. A second DNS name on the same gateway does not
demonstrate independent ingress. Rehearse gateway and producer loss in
isolation before claiming availability through either failure.

## Checking a rejected 4080 checkpoint

Start with a cold reader. Match each `4080 source audit` slot to the
configured bootstrap order. Check height 20, signatures and the
`4080 source coverage` totals for all three sources. A single producer
vote may suffice for state transfer on a follower. It cannot certify the
three-validator network's history. Investigate any missing statement,
unreachable peer, inconsistent root or valid conflicting manifest separately.

Only for a confirmed affected validator, compare the expected roster,
mounted database, canonical tip, durable signing decisions and lock
before proceeding. Require all 21 checkpoints to lie within local
finality. Preserve the original command, role and signer volume and
add `--repair-4080-history /etc/fortitude/historical-certs` with
`--require-durable-signer` on the reviewed node image. Do not combine
with generic import. Stop before starting, one affected root at a time,
with the other two healthy. Never use an HTTP import for this operation.
The repair is idempotent and checks the whole directory before the first
write. A crash between rows requires a repeat with the same bundle.

Stop on a failed check. Never lower quorum, replace a journal, regenerate
a signature, or start two copies of a signer. Confirm the original signer
and fencing, unchanged decisions and roots, and a fresh cold reader's
per-source observations before reporting a repair. A good public copy
alone cannot prove the original upstream row has been corrected.
