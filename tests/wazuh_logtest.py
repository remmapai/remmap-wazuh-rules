#!/usr/bin/env python3
"""Load this pack into a Wazuh manager container and check fixture alerts with wazuh-logtest."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = sys.argv[1] if len(sys.argv) > 1 else "wazuh/wazuh-manager:4.9.2"
NAME = "remmap-wazuh-logtest"


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, **kwargs)


def main() -> int:
    run(["docker", "rm", "-f", NAME])
    started = run(["docker", "run", "-d", "--name", NAME, IMAGE])
    if started.returncode != 0:
        print(started.stderr)
        return 1
    try:
        for _ in range(60):
            probe = run(["docker", "exec", NAME, "test", "-x", "/var/ossec/bin/wazuh-logtest"])
            if probe.returncode == 0:
                break
            time.sleep(2)
        else:
            print("wazuh-logtest not available")
            return 1

        ready = False
        for _ in range(60):
            probe = run(["docker", "exec", NAME, "test", "-d", "/var/ossec/etc/decoders"])
            if probe.returncode == 0:
                ready = True
                break
            time.sleep(2)
        if not ready:
            print("decoders directory not ready")
            print(run(["docker", "logs", NAME]).stdout)
            print(run(["docker", "logs", NAME]).stderr)
            print(run(["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", NAME]).stdout)
            return 1

        for folder, dest in (("decoders", "/var/ossec/etc/decoders/"), ("rules", "/var/ossec/etc/rules/")):
            for path in sorted((ROOT / folder).glob("*.xml")):
                copied = run(["docker", "cp", str(path), f"{NAME}:{dest}{path.name}"])
                if copied.returncode != 0:
                    print(copied.stderr)
                    return 1

        started_svc = run(["docker", "exec", NAME, "/var/ossec/bin/wazuh-control", "start"])
        print("wazuh-control start", started_svc.returncode)
        print(started_svc.stdout)
        print(started_svc.stderr)
        time.sleep(8)

        listing = run(["docker", "exec", NAME, "ls", "-l", "/var/ossec/etc/rules", "/var/ossec/etc/decoders"])
        print(listing.stdout)
        print(listing.stderr)
        conf = run(["docker", "exec", NAME, "grep", "-n", "rule", "/var/ossec/etc/ossec.conf"])
        print(conf.stdout)

        check = run(["docker", "exec", NAME, "/var/ossec/bin/wazuh-analysisd", "-t"])
        print("analysisd -t exit", check.returncode)
        print(check.stdout)
        print(check.stderr)
        if check.returncode != 0:
            return 1

        fixtures = json.loads((ROOT / "tests" / "fixtures" / "log_samples.json").read_text())
        failures = 0
        for case in fixtures["positive"]:
            proc = run(
                ["docker", "exec", "-i", NAME, "/var/ossec/bin/wazuh-logtest", "-v"],
                input=case["log"] + "\n\n",
            )
            out = proc.stdout + "\n" + proc.stderr
            missing = [rid for rid in case["expect"] if f"id: '{rid}'" not in out and f"id: \"{rid}\"" not in out and f"Rule id: {rid}" not in out]
            # wazuh-logtest prints "id: '100601'"
            if missing:
                failures += 1
                print(f"FAIL positive {case['name']} missing {missing}")
                print(out)
            else:
                print(f"OK positive {case['name']}")
        for case in fixtures["negative"]:
            proc = run(
                ["docker", "exec", "-i", NAME, "/var/ossec/bin/wazuh-logtest", "-v"],
                input=case["log"] + "\n\n",
            )
            out = proc.stdout + "\n" + proc.stderr
            bad = [rid for rid in case["reject"] if f"id: '{rid}'" in out]
            if bad:
                failures += 1
                print(f"FAIL negative {case['name']} fired {bad}")
                print(out)
            else:
                print(f"OK negative {case['name']}")
        print(f"failures={failures}")
        return 1 if failures else 0
    finally:
        run(["docker", "rm", "-f", NAME])


if __name__ == "__main__":
    sys.exit(main())
