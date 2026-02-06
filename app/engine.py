from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import db
from .utils import (
    MappingResult,
    Status,
    apply_fm_prefix,
    determine_dstintf,
    determine_srcaddr_for_interface,
    determine_srcintf,
    parse_ipmask,
)

ADDRESS_ENDPOINT = "/api/v2/cmdb/firewall/address"
ADDRGRP_ENDPOINT = "/api/v2/cmdb/firewall/addrgrp"
SERVICE_ENDPOINT = "/api/v2/cmdb/firewall/service/custom"
SERVICE_GRP_ENDPOINT = "/api/v2/cmdb/firewall.service/group"
POLICY_ENDPOINT = "/api/v2/cmdb/firewall/policy"
INTERFACE_ENDPOINT = "/api/v2/cmdb/system/interface"
ROUTE_ENDPOINT = "/api/v2/cmdb/router/static"


@dataclass
class ObjectPlan:
    name: str
    action: str
    reason: Optional[str]


@dataclass
class PolicyPlan:
    name: str
    action: str
    reason: Optional[str]
    insert_before: Optional[int]


@dataclass
class DevicePlan:
    device_id: int
    status: str
    reason: Optional[str]
    mapping: MappingResult
    objects: List[ObjectPlan]
    groups: List[ObjectPlan]
    policy: Optional[PolicyPlan]


def _normalize_subnet(value: str) -> Optional[str]:
    network = parse_ipmask(value)
    if not network:
        return None
    return str(network)


def _address_matches(expected: Dict[str, Any], actual: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    addr_type = expected.get("type")
    if addr_type == "ipmask":
        expected_subnet = expected.get("subnet") or expected.get("ipmask")
        actual_subnet = actual.get("subnet")
        if isinstance(actual_subnet, list):
            actual_subnet = " ".join(actual_subnet)
        if actual_subnet and " " in actual_subnet:
            ip, mask = actual_subnet.split(" ")
            actual_subnet = f"{ip}/{ipaddress.ip_network(f'{ip}/{mask}', strict=False).prefixlen}"
        expected_norm = _normalize_subnet(expected_subnet) if expected_subnet else None
        actual_norm = _normalize_subnet(actual_subnet) if actual_subnet else None
        if expected_norm and actual_norm:
            return expected_norm == actual_norm, None
        return False, "BLOCKED: cannot compare ipmask"
    if addr_type == "iprange":
        return (
            expected.get("start-ip") == actual.get("start-ip")
            and expected.get("end-ip") == actual.get("end-ip"),
            None,
        )
    if addr_type in {"fqdn", "wildcard-fqdn"}:
        return expected.get("fqdn") == actual.get("fqdn"), None
    return False, "BLOCKED: unknown address type"


def _service_matches(expected: Dict[str, Any], actual: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    fields = ["tcp-portrange", "udp-portrange", "protocol", "icmp-type", "icmp-code"]
    for field in fields:
        if expected.get(field) != actual.get(field):
            return False, None
    return True, None


def _get_default_deny_policy(policies: List[Dict[str, Any]]) -> Optional[int]:
    deny_policies = [p for p in policies if p.get("action") == "deny"]
    if not deny_policies:
        return None
    deny_policies.sort(key=lambda p: p.get("policyid", 0))
    return deny_policies[-1].get("policyid")


def _apply_reference(name: str) -> str:
    return name


async def plan_device(device: Dict[str, Any], template: Dict[str, Any], overrides: Optional[Dict[str, Any]] = None) -> DevicePlan:
    from .fortigate import DeviceAuth, FortiGateClient

    auth = DeviceAuth(device["username"], device["password_or_token"], device["auth_type"])
    client = FortiGateClient(device["host"], device["port"], auth)

    interfaces = (await client.get_json(INTERFACE_ENDPOINT)).get("results", [])
    routes = (await client.get_json(ROUTE_ENDPOINT)).get("results", [])

    srcintf, src_reason = determine_srcintf(interfaces)
    dstintf, dst_reason = determine_dstintf(routes)
    srcaddr = determine_srcaddr_for_interface(interfaces, srcintf) if srcintf else None

    if overrides:
        if overrides.get("srcintf"):
            srcintf = overrides["srcintf"]
            src_reason = None
        if overrides.get("dstintf"):
            dstintf = overrides["dstintf"]
            dst_reason = None
        if overrides.get("srcaddr"):
            srcaddr = overrides["srcaddr"]

    if srcintf and not srcaddr:
        srcaddr = determine_srcaddr_for_interface(interfaces, srcintf)

    reasons = [r for r in [src_reason, dst_reason] if r]
    if not srcaddr:
        reasons.append("BLOCKED: srcaddr unresolved")
    status = Status.READY if not reasons else Status.BLOCKED
    mapping = MappingResult(srcintf=srcintf, dstintf=dstintf, srcaddr=srcaddr, status=status, reason="; ".join(reasons) if reasons else None)

    objects: List[ObjectPlan] = []
    groups: List[ObjectPlan] = []
    policy_plan: Optional[PolicyPlan] = None

    if status == Status.BLOCKED:
        return DevicePlan(device_id=device["id"], status=status, reason=mapping.reason, mapping=mapping, objects=objects, groups=groups, policy=policy_plan)

    for item in template.get("managed_addresses", []):
        final_name = apply_fm_prefix(item["name"])
        existing = await client.get_json(f"{ADDRESS_ENDPOINT}/{final_name}")
        if existing.get("http_status") == 404:
            objects.append(ObjectPlan(name=final_name, action="CREATE", reason=None))
            continue
        if existing.get("results"):
            actual = existing["results"][0]
            match, reason = _address_matches(item, actual)
            if match:
                objects.append(ObjectPlan(name=final_name, action="REUSE", reason=None))
            else:
                objects.append(ObjectPlan(name=final_name, action="BLOCKED", reason=reason or "BLOCKED: value mismatch"))
        else:
            objects.append(ObjectPlan(name=final_name, action="BLOCKED", reason="BLOCKED: unexpected response"))

    for item in template.get("managed_services", []):
        final_name = apply_fm_prefix(item["name"])
        existing = await client.get_json(f"{SERVICE_ENDPOINT}/{final_name}")
        if existing.get("http_status") == 404:
            objects.append(ObjectPlan(name=final_name, action="CREATE", reason=None))
            continue
        if existing.get("results"):
            actual = existing["results"][0]
            match, reason = _service_matches(item, actual)
            if match:
                objects.append(ObjectPlan(name=final_name, action="REUSE", reason=None))
            else:
                objects.append(ObjectPlan(name=final_name, action="BLOCKED", reason=reason or "BLOCKED: value mismatch"))
        else:
            objects.append(ObjectPlan(name=final_name, action="BLOCKED", reason="BLOCKED: unexpected response"))

    for item in template.get("reference_objects", []):
        ref_name = _apply_reference(item["name"])
        existing = await client.get_json(f"{ADDRESS_ENDPOINT}/{ref_name}")
        if existing.get("http_status") == 404:
            objects.append(ObjectPlan(name=ref_name, action="BLOCKED", reason="BLOCKED: reference not found"))
        else:
            objects.append(ObjectPlan(name=ref_name, action="REUSE", reason=None))

    for item in template.get("reference_services", []):
        ref_name = _apply_reference(item["name"])
        existing = await client.get_json(f"{SERVICE_ENDPOINT}/{ref_name}")
        if existing.get("http_status") == 404:
            objects.append(ObjectPlan(name=ref_name, action="BLOCKED", reason="BLOCKED: reference service not found"))
        else:
            objects.append(ObjectPlan(name=ref_name, action="REUSE", reason=None))

    for group in template.get("managed_addr_groups", []):
        final_name = apply_fm_prefix(group["name"])
        groups.append(ObjectPlan(name=final_name, action="MERGE", reason=None))

    policies = (await client.get_json(POLICY_ENDPOINT)).get("results", [])
    deny_before = _get_default_deny_policy(policies)
    policy_template = template.get("policy")
    if policy_template:
        policy_name = apply_fm_prefix(policy_template["name"])
        policy_plan = PolicyPlan(name=policy_name, action="CREATE", reason=None, insert_before=deny_before)

    for obj in objects:
        if obj.action == "BLOCKED":
            status = Status.BLOCKED
            mapping.reason = obj.reason
            break

    return DevicePlan(device_id=device["id"], status=status, reason=mapping.reason, mapping=mapping, objects=objects, groups=groups, policy=policy_plan)


async def execute_device(device: Dict[str, Any], template: Dict[str, Any], overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from .fortigate import DeviceAuth, FortiGateClient

    auth = DeviceAuth(device["username"], device["password_or_token"], device["auth_type"])
    client = FortiGateClient(device["host"], device["port"], auth)
    logs: List[str] = []
    result: Dict[str, Any] = {"device_id": device["id"], "status": Status.SUCCESS, "steps": []}

    try:
        Path("backups").mkdir(exist_ok=True)
        backup = await client.download_backup()
        backup_path = f"backups/{device['device_name']}_{dt.datetime.utcnow().strftime('%Y%m%d%H%M%S')}.conf"
        with open(backup_path, "wb") as handle:
            handle.write(backup)
        logs.append(f"backup saved to {backup_path}")
    except Exception as exc:  # noqa: BLE001
        logs.append(f"backup failed: {exc}")

    plan = await plan_device(device, template, overrides)
    if plan.status == Status.BLOCKED:
        return {"device_id": device["id"], "status": Status.BLOCKED, "reason": plan.reason, "logs": logs}

    for item in template.get("managed_addresses", []):
        final_name = apply_fm_prefix(item["name"])
        if any(obj.name == final_name and obj.action == "CREATE" for obj in plan.objects):
            logs.append(f"create address {final_name}")
            payload = item.copy()
            payload["name"] = final_name
            await client.post_json(ADDRESS_ENDPOINT, payload)

    for item in template.get("managed_services", []):
        final_name = apply_fm_prefix(item["name"])
        if any(obj.name == final_name and obj.action == "CREATE" for obj in plan.objects):
            logs.append(f"create service {final_name}")
            payload = item.copy()
            payload["name"] = final_name
            await client.post_json(SERVICE_ENDPOINT, payload)

    for group in template.get("managed_addr_groups", []):
        group_name = apply_fm_prefix(group["name"])
        existing = await client.get_json(f"{ADDRGRP_ENDPOINT}/{group_name}")
        members = [apply_fm_prefix(m) for m in group.get("members", [])]
        if existing.get("http_status") == 404:
            payload = {"name": group_name, "member": [{"name": m} for m in members]}
            await client.post_json(ADDRGRP_ENDPOINT, payload)
            logs.append(f"create group {group_name}")
        else:
            actual = existing.get("results", [{}])[0]
            current = {m["name"] for m in actual.get("member", [])}
            missing = [m for m in members if m not in current]
            if missing:
                payload = {"member": [{"name": m} for m in sorted(current | set(missing))]}
                await client.put_json(f"{ADDRGRP_ENDPOINT}/{group_name}", payload)
                logs.append(f"merge group {group_name}: add {missing}")

    for group in template.get("managed_service_groups", []):
        group_name = apply_fm_prefix(group["name"])
        existing = await client.get_json(f"{SERVICE_GRP_ENDPOINT}/{group_name}")
        members = [apply_fm_prefix(m) for m in group.get("members", [])]
        if existing.get("http_status") == 404:
            payload = {"name": group_name, "member": [{"name": m} for m in members]}
            await client.post_json(SERVICE_GRP_ENDPOINT, payload)
            logs.append(f"create service group {group_name}")
        else:
            actual = existing.get("results", [{}])[0]
            current = {m["name"] for m in actual.get("member", [])}
            missing = [m for m in members if m not in current]
            if missing:
                payload = {"member": [{"name": m} for m in sorted(current | set(missing))]}
                await client.put_json(f"{SERVICE_GRP_ENDPOINT}/{group_name}", payload)
                logs.append(f"merge service group {group_name}: add {missing}")

    policy_template = template.get("policy")
    if policy_template and plan.policy:
        payload = {
            "name": plan.policy.name,
            "action": policy_template.get("action", "accept"),
            "schedule": policy_template.get("schedule", "always"),
            "service": [{"name": svc} for svc in policy_template.get("service", [])],
            "nat": policy_template.get("nat", "enable"),
            "logtraffic": policy_template.get("logtraffic", "all"),
            "srcintf": [{"name": plan.mapping.srcintf}],
            "dstintf": [{"name": plan.mapping.dstintf}],
            "srcaddr": [{"name": plan.mapping.srcaddr}] if plan.mapping.srcaddr else [],
            "dstaddr": [{"name": apply_fm_prefix(policy_template.get("dstaddr"))}],
        }
        await client.post_json(POLICY_ENDPOINT, payload)
        logs.append(f"create policy {plan.policy.name}")
        if plan.policy.insert_before:
            try:
                await client.put_json(f"{POLICY_ENDPOINT}/{plan.policy.name}", {"before": plan.policy.insert_before})
                logs.append(f"move policy {plan.policy.name} before {plan.policy.insert_before}")
            except Exception as exc:  # noqa: BLE001
                return {"device_id": device["id"], "status": Status.FAILED, "reason": f"policy move failed: {exc}", "logs": logs}

    for item in template.get("managed_addresses", []):
        final_name = apply_fm_prefix(item["name"])
        existing = await client.get_json(f"{ADDRESS_ENDPOINT}/{final_name}")
        if existing.get("http_status") == 404:
            return {"device_id": device["id"], "status": Status.FAILED, "reason": f"verify failed: address {final_name} missing", "logs": logs}
        actual = existing.get("results", [{}])[0]
        match, reason = _address_matches(item, actual)
        if not match:
            return {"device_id": device["id"], "status": Status.FAILED, "reason": reason or f"verify failed: address {final_name} mismatch", "logs": logs}

    if policy_template and plan.policy:
        policies = (await client.get_json(POLICY_ENDPOINT)).get("results", [])
        if not any(policy.get("name") == plan.policy.name for policy in policies):
            return {"device_id": device["id"], "status": Status.FAILED, "reason": "verify failed: policy missing", "logs": logs}
    result["logs"] = logs
    return result


async def preflight_rtt(device: Dict[str, Any]) -> float:
    from .fortigate import DeviceAuth, FortiGateClient

    auth = DeviceAuth(device["username"], device["password_or_token"], device["auth_type"])
    client = FortiGateClient(device["host"], device["port"], auth)
    return await client.timed_get("/api/v2/monitor/system/status")


def classify_run_status(device_results: List[Dict[str, Any]]) -> Dict[str, int]:
    totals = {Status.SUCCESS: 0, Status.FAILED: 0, Status.BLOCKED: 0, Status.POSTPONED: 0}
    for result in device_results:
        status = result.get("status")
        if status in totals:
            totals[status] += 1
    return totals


def serialize_plan(plan: DevicePlan) -> Dict[str, Any]:
    return {
        "device_id": plan.device_id,
        "status": plan.status,
        "reason": plan.reason,
        "mapping": plan.mapping.__dict__,
        "objects": [obj.__dict__ for obj in plan.objects],
        "groups": [grp.__dict__ for grp in plan.groups],
        "policy": plan.policy.__dict__ if plan.policy else None,
    }
