"""Benign client for the CLOSED DexGuardDz lab (lab/README.md). Entrypoint of a `benign` container; runs only
under `docker compose up`. Lab-v2 parallel design: each benign client has its OWN DISJOINT domain pool
(DOMAINS env) so no full query name is ever shared with another source. It makes ordinary-looking
lookups (common hostnames, varied query types from QTYPES) at a human pace, plus an occasional burst of
random-label probes under its own domains (the benign traffic that most resembles a tunnel). Nothing is
encoded or exfiltrated. This traffic is a small scripted stand-in and is reported as WEAK evidence only.
"""
import os
import random
import string
import subprocess
import time

RESOLVER = os.environ.get("RESOLVER", "10.53.0.2")
DOMAINS = [d for d in os.environ.get("DOMAINS", "shop.b1.test").split(",") if d]
QTYPES = [q for q in os.environ.get("QTYPES", "A,AAAA,TXT").split(",") if q]
RUN_SECONDS = int(os.environ.get("RUN_SECONDS", "7620"))
HOSTS = ["www", "mail", "api", "app", "login", "static", "img", "chat"]


def dig(name, qtype):
    subprocess.run(["dig", f"@{RESOLVER}", "+tries=1", "+time=2", qtype, name],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    if os.environ.get("RUN") != "1":                   # idle until started deliberately (not on `up`)
        while True:
            time.sleep(3600)
    end = time.time() + RUN_SECONDS
    while time.time() < end:
        dom = random.choice(DOMAINS)
        for h in random.sample(HOSTS, k=random.randint(1, 4)):
            dig(f"{h}.{dom}", random.choice(QTYPES))
            time.sleep(random.uniform(0.5, 5))
        if random.random() < 0.15:                       # occasional random-label probe burst (own domains)
            d = random.choice(DOMAINS)
            for _ in range(random.randint(5, 40)):
                label = "".join(random.choice(string.ascii_lowercase) for _ in range(random.randint(3, 20)))
                dig(f"{label}.{d}", "A")
                time.sleep(random.uniform(0.1, 1.0))
        time.sleep(random.uniform(10, 120))


if __name__ == "__main__":
    main()
