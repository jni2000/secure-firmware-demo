#!/usr/bin/env python3
"""Manual, read-only SODIACS product/version browsing and verified file download."""
import argparse
import json
import os
import sys
from sodiacs_client import APIError, Sodiacs, key_from_env_or_file, segment

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", default=os.environ.get("SODIACS_CUSTOMER_BASE"), help="Tenant WebAPI base")
    p.add_argument("--cdn-host", action="append", default=[], help="Exact approved CDN hostname (repeatable)")
    sub = p.add_subparsers(dest="command", required=True)
    def paging(parser):
        parser.add_argument("--page", type=int, default=1)
        parser.add_argument("--page-size", type=int, default=50)
    paging(sub.add_parser("products"))
    types = sub.add_parser("release-types"); types.add_argument("product_id")
    versions = sub.add_parser("versions"); versions.add_argument("product_id"); versions.add_argument("--release-type"); paging(versions)
    latest = sub.add_parser("latest"); latest.add_argument("product_id"); latest.add_argument("--release-type", required=True)
    files = sub.add_parser("files"); files.add_argument("version_id")
    download = sub.add_parser("download"); download.add_argument("version_id"); download.add_argument("file_id")
    download.add_argument("--output-dir", default=".")
    download.add_argument("--accept-license-export", action="store_true", help="Confirm acceptance of all applicable license and export-control agreements")
    a = p.parse_args()
    if not a.base:
        p.error("Set SODIACS_CUSTOMER_BASE or --base")
    if a.command == "download" and (not a.accept_license_export or not a.cdn_host):
        p.error("Read applicable agreements, explicitly accept them, and configure the approved CDN hostname(s)")
    if hasattr(a, "page") and not (a.page >= 1 and 1 <= a.page_size <= 200):
        p.error("page must be >=1 and page-size must be 1–200")
    try:
        key = key_from_env_or_file("SODIACS_CUSTOMER_KEY", "SODIACS_CUSTOMER_KEY_FILE")
        c = Sodiacs(a.base, key)
        if a.command == "download":
            result = c.download_customer(a.version_id, a.file_id, a.output_dir,
                                         cdn_hosts=a.cdn_host, accept_terms=a.accept_license_export)
        elif a.command == "products":
            _, result = c.request("GET", "/Products", query={"page": a.page, "pageSize": a.page_size})
        elif a.command == "files":
            _, result = c.request("GET", "/ProductVersions/" + segment(a.version_id) + "/files")
        else:
            route = "/Products/" + segment(a.product_id)
            query = {}
            if a.command == "release-types":
                route += "/releaseTypes"
            else:
                route += "/productVersions"
                if a.command == "latest":
                    route += "/latest"
                else:
                    query.update(page=a.page, pageSize=a.page_size)
                if a.release_type:
                    query["releaseType"] = a.release_type
            _, result = c.request("GET", route, query=query)
        print(json.dumps(result, indent=2))
    except (APIError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
