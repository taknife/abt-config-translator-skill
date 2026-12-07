# -*- coding: utf-8 -*-
"""Self-test: parse every bundled example, emit all categories, validate."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import emit_abt
import parsers
import validate_abt
from ir import finalize

EXAMPLES = os.path.join(os.path.dirname(HERE), "examples")

EXPECT = {
    "huawei_sample.conf": {"vendor": "huawei_usg", "addresses": 3, "services": 2, "policies": 2},
    "cisco_sample.conf": {"vendor": "cisco_asa", "addresses": 3, "services": 2, "policies": 2},
    "fortinet_sample.conf": {"vendor": "fortinet", "addresses": 2, "services": 1, "policies": 1},
    "paloalto_sample.conf": {"vendor": "paloalto", "addresses": 3, "services": 1, "policies": 2},
}


def main():
    failed = 0
    for name, exp in EXPECT.items():
        path = os.path.join(EXAMPLES, name)
        text = open(path, encoding="utf-8").read()
        vendor = parsers.detect_vendor(text)
        ir = finalize(parsers.parse(text, path, vendor))
        s = ir["stats"]
        addr_total = s["addresses"] + s["address_groups"]
        ok = (vendor == exp["vendor"]
              and addr_total >= exp["addresses"]
              and s["services"] + s["service_groups"] >= exp["services"]
              and s["policies"] >= exp["policies"])
        result = emit_abt.emit(ir, ["address", "service", "nat", "policy"])
        v = validate_abt.validate(result["address_lines"], result["service_lines"],
                                  result["policy_lines"], result["nat_lines"])
        print("%-22s vendor=%-10s addr=%-2d svc=%-2d nat=%-2d pol=%-2d emit(pol=%d) valid=%s"
              % (name, vendor, addr_total, s["services"] + s["service_groups"], s["nat_rules"],
                 s["policies"], result["counts"].get("policies", 0), v["ok"]))
        if not ok:
            print("  FAIL: expected vendor=%s addr>=%d svc>=%d pol>=%d"
                  % (exp["vendor"], exp["addresses"], exp["services"], exp["policies"]))
            failed += 1
        if not v["ok"]:
            print("  missing:", v["missing_addresses"], v["missing_services"], v["missing_pools"])
            failed += 1
    print("SELFTEST", "PASS" if failed == 0 else "FAIL")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
