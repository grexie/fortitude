"""Render an isolated Chain 4080 RPC origin stack. Never calls AWS or edits DNS."""
import json


def ref(key):
    return {"Ref": key}


def attr(key, field):
    return {"Fn::GetAtt": [key, field]}


def resource(kind, **props):
    return {"Type": "AWS::" + kind, "Properties": props}


def template():
    params = {p: {"Type": "String", "MinLength": 1} for p in (
        "Cluster TrustedProxyCidrs ExecutionRole ReaderRole Image ArchiveBucket ArchivePrefix Peers Roster "
        "Certificate PrivateZone OriginName IngressGroup ReaderGroup SubnetA SubnetB Vpc "
        "FileSystemA FileSystemB AccessPointA AccessPointB").split()}
    for name, typ in {"SubnetA": "Subnet", "SubnetB": "Subnet", "Vpc": "VPC",
                      "IngressGroup": "SecurityGroup", "ReaderGroup": "SecurityGroup"}.items():
        params[name] = {"Type": "AWS::EC2::" + typ + "::Id"}
    params["Image"]["AllowedPattern"] = r"[^\s@]+@sha256:[0-9a-f]{64}"
    rules = {}
    for name in ("Subnet", "FileSystem", "AccessPoint"):
        eq = {"Fn::Equals": [ref(name + "A"), ref(name + "B")]}
        rules[name + "Isolation"] = {"Assertions": [{"Assert": {"Fn::Not": [eq]},
                                                     "AssertDescription": "Use distinct " + name + " IDs"}]}
    resources = {"Logs": resource("Logs::LogGroup", RetentionInDays=14)}
    for zone, failover in (("A", "PRIMARY"), ("B", "SECONDARY")):
        # One target group per ECS service, with an independent internal ALB.
        lb, tg, listener, task = (prefix + zone for prefix in ("Origin", "Targets", "Https", "Task"))
        resources[lb] = resource("ElasticLoadBalancingV2::LoadBalancer",
                                 Scheme="internal", Type="application",
                                 LoadBalancerAttributes=[dict(Key="routing.http.xff_header_processing.mode", Value="append"),
                                                         dict(Key="routing.http.xff_client_port.enabled", Value="false")],
                                 SecurityGroups=[ref("IngressGroup")],
                                 Subnets=[ref("SubnetA"), ref("SubnetB")])
        resources[tg] = resource("ElasticLoadBalancingV2::TargetGroup", VpcId=ref("Vpc"),
                                 TargetType="ip", Port=8545, Protocol="HTTP",
                                 HealthCheckPath="/readyz", HealthCheckIntervalSeconds=5,
                                 HealthCheckTimeoutSeconds=3, HealthyThresholdCount=2,
                                 UnhealthyThresholdCount=2, Matcher={"HttpCode": "200"})
        resources[listener] = resource("ElasticLoadBalancingV2::Listener",
                                       LoadBalancerArn=ref(lb), Port=443, Protocol="HTTPS",
                                       SslPolicy="ELBSecurityPolicy-TLS13-1-2-2021-06",
                                       Certificates=[{"CertificateArn": ref("Certificate")}],
                                       DefaultActions=[{"Type": "forward", "TargetGroupArn": ref(tg)}])
        env = {"FORT_TRUSTED_PROXY_CIDRS": ref("TrustedProxyCidrs"),
               "FORT_BOOTSTRAP_PEERS": ref("Peers"), "FORT_TRUSTED_VALIDATORS": ref("Roster"),
               "FORT_ARCHIVE_S3_BUCKET": ref("ArchiveBucket"), "FORT_ARCHIVE_S3_PREFIX": ref("ArchivePrefix"),
               "AWS_REGION": ref("AWS::Region")}
        container = dict(Name="reader", Image=ref("Image"), Essential=True, User="65532:65532",
                         Command=["node", "--role", "rpc", "--db", "/data/fort.sqlite",
                                  "--chain-id", "4080", "--min-quorum", "2", "--require-quorum-readiness",
                                  "--import-certificates", "/etc/fortitude/historical-certs"],
                         Environment=[dict(Name=k, Value=v) for k, v in env.items()],
                         MountPoints=[dict(ContainerPath="/data", SourceVolume="reader")],
                         PortMappings=[dict(ContainerPort=8545, Protocol="tcp")],
                         HealthCheck=dict(Command=["CMD", "curl", "-fsS", "http://127.0.0.1:8545/healthz"],
                                          Interval=30, Timeout=5, Retries=5, StartPeriod=300),
                         LogConfiguration=dict(LogDriver="awslogs", Options={
                             "awslogs-group": ref("Logs"), "awslogs-region": ref("AWS::Region"),
                             "awslogs-stream-prefix": "reader-" + zone}))
        volume = dict(FilesystemId=ref("FileSystem" + zone), TransitEncryption="ENABLED",
                      AuthorizationConfig=dict(AccessPointId=ref("AccessPoint" + zone), IAM="ENABLED"))
        resources[task] = resource("ECS::TaskDefinition", NetworkMode="awsvpc",
                                   RequiresCompatibilities=["FARGATE"], Cpu="1024", Memory="2048",
                                   RuntimePlatform=dict(CpuArchitecture="ARM64", OperatingSystemFamily="LINUX"),
                                   TaskRoleArn=ref("ReaderRole"), ExecutionRoleArn=ref("ExecutionRole"),
                                   ContainerDefinitions=[container],
                                   Volumes=[dict(Name="reader", EFSVolumeConfiguration=volume)])
        network = dict(AssignPublicIp="DISABLED", SecurityGroups=[ref("ReaderGroup")],
                       Subnets=[ref("Subnet" + zone)])
        service = resource("ECS::Service", Cluster=ref("Cluster"), TaskDefinition=ref(task),
                           LaunchType="FARGATE", DesiredCount=1, HealthCheckGracePeriodSeconds=900,
                           DeploymentConfiguration=dict(MaximumPercent=100, MinimumHealthyPercent=0,
                                                        DeploymentCircuitBreaker=dict(Enable=True, Rollback=True)),
                           LoadBalancers=[dict(ContainerName="reader", ContainerPort=8545, TargetGroupArn=ref(tg))],
                           NetworkConfiguration=dict(AwsvpcConfiguration=network))
        service["DependsOn"] = [listener] + (["ReaderA"] if zone == "B" else [])
        resources["Reader" + zone] = service
        dns = resource("Route53::RecordSet", HostedZoneId=ref("PrivateZone"), Name=ref("OriginName"),
                       Type="A", SetIdentifier="reader-" + zone, Failover=failover,
                       AliasTarget=dict(DNSName=attr(lb, "DNSName"), HostedZoneId=attr(lb, "CanonicalHostedZoneID"),
                                        EvaluateTargetHealth=True))
        dns["DependsOn"] = ["ReaderB"]
        resources["Record" + zone] = dns
    return {"AWSTemplateFormatVersion": "2010-09-09", "Parameters": params, "Rules": rules,
            "Resources": resources, "Outputs": {"Reader" + z: {"Value": attr("Reader" + z, "Name")}
                                                 for z in "AB"}}


if __name__ == "__main__":
    print(json.dumps(template(), indent=2))
