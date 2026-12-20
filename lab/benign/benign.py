"""Benign client for the CLOSED DEXAI lab (lab/README.md). Entrypoint of the `benign` container; runs
only under `docker compose up`. Two behaviours, both harmless:
  - normal lookups: a handful of real zone names (www, mail, api, app) and the wildcard cdn, at a human
    pace with pauses;
  - a wildcard-style probe: random labels under probe.lab.test, which the zone mostly answers with
    NXDOMAIN and a tiny response. This is the benign traffic that looks most like a tunnel, and the one
    the v11 wildcard target is about. It is generated, so section 1 of the protocol calls it weak evidence.
Nothing here encodes or exfiltrates data.
"""
import os
import random
import string
import subprocess
import time

RESOLVER = os.environ.get("RESOLVER", "10.53.0.2")
ZONE = os.environ.get("ZONE", "lab.test")
RUN_SECONDS = int(os.environ.get("RUN_SECONDS", "86400"))
NORMAL = ["www", "mail", "api", "app", "cdn" + str(random.randint(1, 9))]


def dig(name, qtype="A"):
    subprocess.run(["dig", f"@{RESOLVER}", "+tries=1", "+time=2", qtype, f"{name}.{ZONE}"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    end = time.time() + RUN_SECONDS
    while time.time() < end:
        for n in random.sample(NORMAL, k=random.randint(1, len(NORMAL))):
            dig(n)
            time.sleep(random.uniform(0.5, 5))
        if random.random() < 0.15:                 # now and then, a burst of random-label probes
            for _ in range(random.randint(5, 40)):
                label = "".join(random.choice(string.ascii_lowercase) for _ in range(random.randint(3, 20)))
                dig(f"{label}.probe", "A")
                time.sleep(random.uniform(0.1, 1.0))
        time.sleep(random.uniform(10, 120))


if __name__ == "__main__":
    main()
