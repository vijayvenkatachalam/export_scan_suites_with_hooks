#!/usr/bin/env python3
import os
import sys
import csv
import time
import argparse
from typing import Dict, List, Any, Iterable
import requests

# ----------------------------
# CLI args
# ----------------------------
def get_args():
    p = argparse.ArgumentParser(description="Export scan suites with hook details to CSV")
    p.add_argument("--endpoint", default=os.getenv("GRAPHQL_ENDPOINT", "").strip(),
                   help="GraphQL endpoint URL (or set GRAPHQL_ENDPOINT)")
    p.add_argument("--token", default=os.getenv("GRAPHQL_TOKEN", "").strip(),
                   help="Bearer token (or set GRAPHQL_TOKEN)")
    p.add_argument("--out", default="scan_suites_with_hooks.csv",
                   help="Output CSV filename")
    p.add_argument("--batch-size", type=int, default=50,
                   help="Batch size for Query 3")
    p.add_argument("--timeout", type=int, default=60,
                   help="HTTP timeout seconds")
    p.add_argument("--insecure-skip-verify", action="store_true",
                   help="Disable TLS verification")
    return p.parse_args()

# ----------------------------
# Queries
# ----------------------------
QUERY_1_ALL_HOOKS = r"""
{
  allAstHooksV2 {
    results {
      astHookV2 {
        id
        name
        description
        hookMode
        role
        authMechanismV2
      }
    }
  }
}
"""

# ✅ Added limit: 1000 here to avoid default 25 max
QUERY_2_SCAN_SUITE_IDS = r"""
query searchAst {
  searchAst(
    astDataSource: SCANS
    limit: 1000
    groupBy: [{ key: SCAN_SUITE_NAME }, { key: SCAN_SUITE_ID }]
  ) {
    total
    results {
      SCAN_SUITE_ID: selection(key: SCAN_SUITE_ID) { value }
      SCAN_SUITE_NAME: selection(key: SCAN_SUITE_NAME) { value }
    }
  }
}
"""

def make_query3(ids: List[str]) -> str:
    id_list = ",".join(f"\"{i}\"" for i in ids)
    return f"""
    {{
      scanSuites(
        filterBy: [{{ key: SCAN_SUITE_IDS, operator: IN, value: [{id_list}] }}]
      ) {{
        results {{
          scanSuite {{
            id
            name
            description
            environment
            hookConfiguration {{
              hookDetails {{ hookId }}
            }}
            metadata {{
              createdBy
              creationTimestamp
              lastEditedBy
              lastEditTimestamp
            }}
          }}
        }}
      }}
    }}
    """


# ----------------------------
# HTTP helper
# ----------------------------
def gql(session, url, token, query, timeout=60, verify=True) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"{token}"
    resp = session.post(url, json={"query": query}, headers=headers, timeout=timeout, verify=verify)
    resp.raise_for_status()
    data = resp.json()
    if "errors" in data:
        raise RuntimeError(f"GraphQL error: {data['errors']}")
    return data["data"]

# ----------------------------
# Fetchers
# ----------------------------
def fetch_hooks(session, url, token, timeout, verify) -> Dict[str, Dict[str, Any]]:
    data = gql(session, url, token, QUERY_1_ALL_HOOKS, timeout=timeout, verify=verify)
    results = (data.get("allAstHooksV2") or {}).get("results") or []
    hooks = {}
    for item in results:
        hook = (item or {}).get("astHookV2") or {}
        hid = hook.get("id")
        if hid:
            hooks[hid] = {
                "id": hid,
                "name": hook.get("name", ""),
                "description": hook.get("description", ""),
                "authMechanismV2": hook.get("authMechanismV2", ""),
                "hookMode": hook.get("hookMode", ""),
                "role": hook.get("role", ""),
            }
    return hooks

def fetch_scan_suite_ids(session, url, token, timeout, verify) -> List[str]:
    data = gql(session, url, token, QUERY_2_SCAN_SUITE_IDS, timeout=timeout, verify=verify)
    results = (data.get("searchAst") or {}).get("results") or []
    return [((r.get("SCAN_SUITE_ID") or {}).get("value") or "").strip()
            for r in results if r.get("SCAN_SUITE_ID")]

def batched(iterable: Iterable[Any], n: int) -> Iterable[List[Any]]:
    batch = []
    for x in iterable:
        batch.append(x)
        if len(batch) >= n:
            yield batch
            batch = []
    if batch:
        yield batch

def fetch_scan_suites_details(session, url, token, suite_ids: List[str], timeout, verify, batch_size=1) -> List[Dict[str, Any]]:
    all_results = []
    for sid in suite_ids:
        q = make_query3([sid])  # just one ID per call
        data = gql(session, url, token, q, timeout=timeout, verify=verify)
        results = ((data.get("scanSuites") or {}).get("results")) or []
        all_results.extend(results)
        time.sleep(0.05)  # throttle slightly
    return all_results


# ----------------------------
# Transform
# ----------------------------
def extract_row(rec: Dict[str, Any], hook_map: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    ss = rec.get("scanSuite") or {}

    hook_details = (ss.get("hookConfiguration") or {}).get("hookDetails") or []
    if hook_details:
        hook_ids = [h.get("hookId", "") for h in hook_details]
        hook_names = [hook_map.get(hid, {}).get("name", "") for hid in hook_ids]
    else:
        hook_ids, hook_names = [], []

    adv = ss.get("advanceConfiguration") or {}
    conf = ss.get("configuration") or {}
    meta = ss.get("metadata") or {}
    sched = ss.get("scheduleJobConfiguration") or {}

    return {
        "scan_suite_id": ss.get("id", ""),
        "scan_suite_name": ss.get("name", ""),
        "description": ss.get("description", ""),
        "environment": ss.get("environment", ""),
        "policy_id": conf.get("policyId", ""),
        "target_url": conf.get("targetUrl", ""),
        "traffic_environment": conf.get("trafficEnvironment", ""),
        "delay_between_requests": adv.get("delayDurationBetweenRequests", ""),
        "idle_timeout": adv.get("idleTimeoutDuration", ""),
        "scan_timeout": adv.get("scanTimeoutDuration", ""),
        "total_threads": adv.get("totalTestExecutionThreads", ""),
        "created_by": meta.get("createdBy", ""),
        "creation_ts": meta.get("creationTimestamp", ""),
        "last_edited_by": meta.get("lastEditedBy", ""),
        "last_edit_ts": meta.get("lastEditTimestamp", ""),
        "schedule_name": sched.get("name", ""),
        "schedule_status": sched.get("status", ""),
        "scan_suite_type": (ss.get("scanSuiteTypeDetails") or {}).get("scanSuiteType", ""),
        "priority": (ss.get("priorityDetails") or {}).get("priority", ""),
        "hook_ids": ";".join(hook_ids),
        "hook_names": ";".join(hook_names),
    }

# ----------------------------
# CSV writer
# ----------------------------
CSV_FIELDS = [
    "scan_suite_id","scan_suite_name","description","environment",
    "policy_id","target_url","traffic_environment",
    "delay_between_requests","idle_timeout","scan_timeout","total_threads",
    "created_by","creation_ts","last_edited_by","last_edit_ts",
    "schedule_name","schedule_status","scan_suite_type","priority",
    "hook_ids","hook_names"
]

def write_csv(rows: List[Dict[str, Any]], out_path: str):
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)

# ----------------------------
# Main
# ----------------------------
def main():
    args = get_args()
    if not args.endpoint:
        print("ERROR: --endpoint or GRAPHQL_ENDPOINT is required", file=sys.stderr)
        sys.exit(2)
    verify_tls = not args.insecure_skip_verify
    with requests.Session() as s:
        hooks_by_id = fetch_hooks(s, args.endpoint, args.token, args.timeout, verify_tls)
        suite_ids = fetch_scan_suite_ids(s, args.endpoint, args.token, args.timeout, verify_tls)
        print(f"Found {len(suite_ids)} suite IDs")
        details = fetch_scan_suites_details(s, args.endpoint, args.token, suite_ids, args.timeout, verify_tls, args.batch_size)
        rows = [extract_row(rec, hooks_by_id) for rec in details]
        write_csv(rows, args.out)
        print(f"Wrote {len(rows)} rows → {args.out}")

if __name__ == "__main__":
    main()
